//! This module gathers the NTCP2 transport hooks through which inbound I2NP
//! messages arrive at the router, together with the `TransportHooks`
//! implementation that gives each kind of message its proper destination.
//!
//! A `DatabaseLookup` is answered with a `DatabaseStore` or a
//! `DatabaseSearchReply`, while a `DatabaseStore` is verified and, when
//! acceptable, inserted as a `RouterInfo`. `TunnelBuild` and
//! `VariableTunnelBuild` messages pass through the transit build handlers,
//! their reply counterparts `TunnelBuildReply` and
//! `VariableTunnelBuildReply` are unwound as answers to builds we originated,
//! and `TunnelData` is either forwarded along its tunnel or delivered to a
//! local endpoint.

use crate::context::{RequestKind, RouterContext};
use crate::tunnel::{
    congestion_rejects, effective_congestion_level, ForwardOutcome, TunnelManager,
    FORWARD_QUEUE_MAX_TOTAL,
};
use i2p_core::{RouterInfo, VerifiedRouterInfo};
use i2p_i2np::garlic::{unwrap_router_garlic_all, wrap_tag_garlic};
use i2p_i2np::msg::{
    DatabaseLookup, DatabaseSearchReply, DatabaseStore, I2npMessage, I2npMessageType,
    ShortTunnelBuildMsg, TunnelBuildRecord, TunnelBuildReplyMsg, TunnelDataMsg, TunnelGatewayMsg,
    VariableTunnelBuildMsg, VariableTunnelBuildReplyMsg,
};
use i2p_i2np::tunnel_build::{
    create_build_response_with_options, decrypt_request_record, decrypt_short_request_record,
    short_reply_transform_with_options, TunnelBandwidthRequest, BUILD_RET_REJECTED,
    BUILD_RET_SUCCESS,
};
use i2p_netdb::floodfill::FloodfillDb;
use i2p_netdb::{LeaseSetStore, NetDb};
use i2p_transport_ntcp2::{I2npOutbound, TransportHooks};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, OnceLock, Weak};
use tokio::sync::mpsc;
use tracing::{debug, info};

/// The tolerance for a RouterInfo whose clock runs ahead of our own is two
/// minutes: beyond that margin the timestamp is treated as invalid, as though a
/// record from tomorrow had tried to enter the database today.
const NETDB_FROM_FUTURE_THRESHOLD_MS: u64 = 2 * 60 * 1000;
/// A new RouterInfo older than twenty-seven hours is normally turned away at
/// the door, its age having outrun the usefulness the network allows; only
/// during the first moments after the router starts is such an elderly copy
/// accepted, while the local view is still being assembled.
const NETDB_MAX_EXPIRATION_TIMEOUT_MS: u64 = 27 * 60 * 60 * 1000;
/// The age limit begins to apply only after uptime has passed a tenth of the
/// ten-minute bootstrap interval this check names; through that first minute
/// the gate remains open, and old copies may still enter while the router is
/// barely awake.
const NETDB_CHECK_FOR_EXPIRATION_UPTIME_MS: u64 = 10 * 60 * 1000;

/// This enum records the path by which one inbound I2NP message reached the router,
/// so that its handler can know what the route itself permits.
///
/// Once, every `Garlic` was handed to every hosted destination and every
/// `DatabaseStore` was treated alike, whatever road the message had taken; a
/// peer that knew only a destination's public lease set could therefore probe
/// which services this host ran by sending `New Session` directly to each
/// candidate, confirm co-hosting by sending traffic through another service's
/// tunnel, and persuade the router to answer its `reply_token` from the
/// router's own address. Carrying the origin explicitly lets each handler do
/// exactly what the path allows instead of guessing intent from the shape of
/// the message.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MessageOrigin {
    /// The message came over a transport session with this peer, whether NTCP2 or
    /// SSU2; the peer already knows our address, so an answer reveals nothing new
    /// about where we live, yet the message remains router traffic and never
    /// belongs to a hosted destination.
    DirectPeer([u8; 32]),
    /// The message emerged from one of our own inbound exploratory tunnels, a path
    /// reserved for router traffic alone.
    ExploratoryTunnel,
    /// The message arrived through an inbound tunnel of this client pool, and only
    /// the destination that owns the pool may read what it carries.
    ClientTunnel(crate::tunnel::PoolId),
}

impl MessageOrigin {
    /// Returns true when the message left one of our own inbound tunnels; that
    /// boundary is where a reply token is deemed already spent, since an answer
    /// from here would expose the router behind the service.
    fn came_from_a_tunnel(self) -> bool {
        !matches!(self, MessageOrigin::DirectPeer(_))
    }

    /// Returns the client pool that carried the message, if any; a message that
    /// arrived by any other route has no pool to name.
    fn client_pool(self) -> Option<crate::tunnel::PoolId> {
        match self {
            MessageOrigin::ClientTunnel(pool) => Some(pool),
            _ => None,
        }
    }
}

/// A host-mismatching RouterInfo is considered stale when its timestamp lies
/// more than two minutes behind the copy held in the NetDB, a narrow threshold
/// meant to separate a router that has genuinely moved from one that is merely
/// repeating an old address.
const NETDB_EXPIRATION_TIMEOUT_THRESHOLD_MS: u64 = 2 * 60 * 1000;

/// A received RouterInfo is stale when it is older than the NetDB copy by more
/// than [`NETDB_EXPIRATION_TIMEOUT_THRESHOLD_MS`], and a router with no stored
/// copy at all is never stale, since the received record would simply have
/// been adopted in the first place.
pub(crate) fn host_mismatch_is_stale(received_ts_ms: u64, stored_ts_ms: Option<u64>) -> bool {
    stored_ts_ms.is_some_and(|s| received_ts_ms + NETDB_EXPIRATION_TIMEOUT_THRESHOLD_MS < s)
}

/// These admission gates decide whether a `RouterInfo` may enter the NetDB, and
/// they are shared by the `DatabaseStore` path and the transport-level `RouterInfo`
/// path (where the latter once slipped past them).
///
/// A record is rejected when it lacks a valid NTCP2 or SSU2 address, carries
/// no `router.version`, names a foreign or missing `netId` (a RouterInfo
/// without a usable network identifier is treated as unreachable), or bears a
/// timestamp more than [`NETDB_FROM_FUTURE_THRESHOLD_MS`] ahead of the present.
pub(crate) fn router_info_admissible(ri: &RouterInfo, now_ms: u64) -> bool {
    ri.has_valid_addresses()
        && ri.version_tuple().is_some()
        && ri.net_id() == Some(2)
        && now_ms.saturating_add(NETDB_FROM_FUTURE_THRESHOLD_MS) >= ri.timestamp
}

/// Compares the host published in a peer's address with the endpoint from
/// which the peer actually connected, and when the two differ while the
/// received RouterInfo trails the stored NetDB copy by more than the two-minute
/// threshold, marks the peer's profile as duplicated; from then on
/// [`crate::profiles::PeerProfiles::is_bad`] keeps that peer out of hop
/// selection. A fresh RouterInfo is merely logged, since a temporary address
/// or a recent move deserves patience rather than suspicion.
pub async fn check_host_mismatch(
    profiles: &crate::profiles::PeerProfiles,
    ri: &RouterInfo,
    addr: std::net::SocketAddr,
    stored_ts_ms: Option<u64>,
) {
    // Dual-stack listeners report IPv4 peers with an IPv4-mapped `::ffff:` address,
    // so the comparison is performed in the canonical address family, mirroring
    // the transport-side check.
    let addr = match addr {
        std::net::SocketAddr::V6(v6) => match v6.ip().to_ipv4_mapped() {
            Some(v4) => std::net::SocketAddr::new(std::net::IpAddr::V4(v4), v6.port()),
            None => addr,
        },
        _ => addr,
    };
    let published = ri.addresses.iter().find_map(|a| {
        a.get_option("port")?;
        a.get_option("host")
            .and_then(|h| h.parse::<std::net::IpAddr>().ok())
            .filter(|ip| ip.is_ipv4() == addr.is_ipv4())
    });
    let Some(ip) = published else {
        return;
    };
    if ip == addr.ip() {
        return;
    }
    let age_ms = i2p_i2np::msg::now_ms().saturating_sub(ri.timestamp);
    let pk = *ri.identity.ident_hash();
    // Both log lines are emitted per inbound message, and one peer once produced
    // five of them inside the same millisecond (live67 recorded 709 lines from 62
    // peers over two hours); such outcomes are ordinary on a public network, so
    // they pass through the NTCP2 throttle: one line per IP every five minutes and
    // at most ten per class each minute, with repeats deferred to DEBUG and a
    // `suppressed=` count carried on the next emitted line.
    let peer = format!("{pk:?}");
    if host_mismatch_is_stale(ri.timestamp, stored_ts_ms) {
        profiles.mark_duplicated(&pk).await;
        i2p_transport_ntcp2::warn_throttled(
            "sc-host-stale",
            addr.ip(),
            &peer,
            &format!(
                "peer host mismatch with a stale RouterInfo — marked duplicated \
                 published={ip} actual={} age_ms={age_ms}",
                addr.ip()
            ),
        );
    } else {
        i2p_transport_ntcp2::info_throttled(
            "sc-host-fresh",
            addr.ip(),
            &peer,
            &format!(
                "peer host mismatch (fresh RouterInfo — logged only) \
                 published={ip} actual={} age_ms={age_ms}",
                addr.ip()
            ),
        );
    }
}

/// Routes an I2NP reply to the RouterHash named by the request's `reply_ident`
/// field rather than to the transport source, reserving the fallback only for a
/// reply that names no routable identity; the ident is already a RouterHash and is
/// passed to [`RouterContext::send_i2np`] unchanged, because sessions are keyed by
/// the same hash.
///
/// The reply is direct, not tunneled: it is delivered to `ident` unless that
/// identity is zero, our own, or absent from the NetDB, in which case the transport
/// source `fallback_peer` receives it instead. A single zero-parse
/// `contains_router` check answers the NetDB question, avoiding both a full
/// `RouterInfo` deserialization and the disturbance such a parse would cause in
/// `HotRouterCache`.
async fn send_direct_reply(
    ctx: &RouterContext,
    netdb: &NetDb,
    ident: &[u8; 32],
    fallback_peer: &[u8; 32],
    msg: I2npOutbound,
) -> bool {
    let own = *ctx.identity().ident_hash();
    let known = *ident != [0u8; 32] && *ident != own && netdb.contains_router(ident).await;
    let target = if known { *ident } else { *fallback_peer };
    ctx.send_i2np_best_effort(&target, msg).await.is_ok()
}

/// Delivers a `TunnelGateway` reply strictly to the reply-tunnel gateway named by
/// `gateway_ident`, with no allowance for a substitute.
///
/// Unlike [`send_direct_reply`], this path never falls back to the transport
/// neighbor `peer_key`, because the previous transport hop and the reply-tunnel
/// gateway need not be the same router; handing the gateway message to an
/// unrelated neighbor would misroute the reply while still marking it
/// delivered. When no direct session to `gateway_ident` is available but the
/// gateway is known in the NetDB through one zero-parse `contains_router`
/// check, the reply may travel through one of our own outbound tunnels if
/// `tunnels` is supplied.
async fn send_tunnel_gateway_reply(
    ctx: &RouterContext,
    netdb: &NetDb,
    tunnels: Option<&TunnelManager>,
    gateway_ident: &[u8; 32],
    gw: i2p_i2np::msg::I2npMessage,
) -> (bool, bool, bool) {
    let own = *ctx.identity().ident_hash();
    if *gateway_ident == [0u8; 32] || *gateway_ident == own {
        return (false, false, false);
    }
    let gateway_known = netdb.contains_router(gateway_ident).await;
    let gw_retry = (tunnels.is_some() && gateway_known).then(|| gw.clone());
    let sent = ctx
        .send_i2np_best_effort(gateway_ident, I2npOutbound::Auto(gw))
        .await
        .is_ok();
    if sent {
        return (gateway_known, true, true);
    }
    if let (Some(tunnels), Some(gw_retry)) = (tunnels, gw_retry) {
        if crate::dest::send_i2np_to_router_via_tunnel(ctx, tunnels, gateway_ident, gw_retry)
            .await
            .is_ok()
        {
            return (gateway_known, false, true);
        }
    }
    (gateway_known, false, false)
}

/// Delivers the response to a `DatabaseLookup`, sending it through the asker's
/// reply tunnel when the request asks for that path: the answer is wrapped in
/// a `TunnelGateway` addressed to the reply-tunnel gateway named by the
/// lookup's `from` field, carrying the tunnel id from the flag trailer.
/// Otherwise the reply goes to `from`, with the transport source as fallback
/// when no usable identity is named.
async fn send_lookup_reply(
    ctx: &RouterContext,
    netdb: &NetDb,
    tunnels: &TunnelManager,
    stats: &FloodfillStats,
    peer_key: &[u8; 32],
    dl: &i2p_i2np::msg::DatabaseLookup,
    reply: i2p_i2np::msg::I2npMessage,
) {
    // Every lookup answer passes through here, which makes this counter the one
    // place able to prove that one lookup produces exactly one reply; the
    // exploratory branch once sent two, first the exploratory reply and then the
    // miss reply into which it fell through. The count advances only after a send
    // has succeeded, for a reply the transport refused never reached the peer and
    // must not be reported as sent.
    if dl.flags & i2p_i2np::msg::DATABASE_LOOKUP_FLAG_REPLY_TUNNEL != 0 {
        // The request may ask for an **encrypted** answer so that the inbound
        // gateway of its reply tunnel cannot read which key was resolved. The ECIES
        // form is wrapped as a one-time `Existing Session` garlic under the
        // requested key and prefixed with the requested tag, then delivered by the
        // same path as a plain answer.
        let exp_secs = (i2p_i2np::msg::now_ms() / 1000 + 60) as u32;
        let reply = match &dl.reply {
            Some(i2p_i2np::msg::ReplyEncryption::Ecies { key, tags }) => {
                let Some(tag) = tags.first() else {
                    stats
                        .lookups_drop_encrypted_reply
                        .fetch_add(1, Ordering::Relaxed);
                    debug!(peer=?peer_key, "lookup without a reply tag dropped");
                    return;
                };
                let payload = i2p_i2np::garlic::wrap_tag_garlic(
                    reply.msg_type.clone() as u8,
                    rand::random::<u32>(),
                    exp_secs,
                    &reply.payload,
                    key,
                    tag,
                    &mut rand::rng(),
                );
                I2npMessage {
                    msg_type: I2npMessageType::Garlic,
                    payload,
                }
            }
            Some(i2p_i2np::msg::ReplyEncryption::Aes { .. }) => {
                // The legacy AES reply format belongs to ElGamal neighbours; answering it in
                // the clear would hand the gateway exactly what the requester sought to hide,
                // and the result would be discarded on arrival in any case.
                stats
                    .lookups_drop_encrypted_reply
                    .fetch_add(1, Ordering::Relaxed);
                debug!(
                    peer=?peer_key,
                    "lookup asking for an AES-encrypted reply dropped (ECIES only)"
                );
                return;
            }
            None => reply,
        };
        let exp_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64
            + 60_000;
        let inner = reply.encode_full(rand::random::<u32>(), exp_ms).to_vec();
        let gw = i2p_i2np::msg::I2npMessage {
            msg_type: i2p_i2np::msg::I2npMessageType::TunnelGateway,
            payload: i2p_i2np::msg::TunnelGatewayMsg {
                tunnel_id: dl.reply_tunnel_id,
                msg: inner,
            }
            .encode(),
        };
        // The rule requires the reply to address `dl.reply_ident` strictly, with no
        // fallback to `peer_key`; a single zero-parse `contains_router` check
        // establishes whether the gateway is known in the NetDB, allowing an
        // outbound tunnel to carry the reply when a direct session is not
        // available.
        let (gateway_known, sent, delivered) =
            send_tunnel_gateway_reply(ctx, netdb, Some(tunnels), &dl.reply_ident, gw).await;
        debug!(
            peer=?peer_key,
            tid = dl.reply_tunnel_id,
            gateway_known,
            sent,
            delivered,
            "lookup reply sent via reply tunnel"
        );
        if delivered {
            stats.lookups_replies_sent.fetch_add(1, Ordering::Relaxed);
        }
        return;
    }
    let sent = send_direct_reply(ctx, netdb, &dl.reply_ident, peer_key, I2npOutbound::Auto(reply)).await;
    if sent {
        stats.lookups_replies_sent.fetch_add(1, Ordering::Relaxed);
    }
    debug!(peer=?peer_key, sent, "lookup reply sent directly");
}

/// This constant names the number of close floodfills to which a received store
/// is forwarded, following the protocol's store-propagation rule.
const STORE_FLOOD_COUNT: usize = 3;

/// These counters describe the floodfill service this router performs, gathered
/// so that lookups and stores can be observed without reading the NetDB
/// itself.
#[derive(Default)]
pub struct FloodfillStats {
    pub lookups_received: AtomicU64,
    pub lookups_answered_ri: AtomicU64,
    pub lookups_answered_ls: AtomicU64,
    pub lookups_dsr_sent: AtomicU64,
    /// Counts every lookup reply actually handed to a live session or to our
    /// outbound tunnel, whether it carried a hit, a miss, or an exploratory answer,
    /// and advances only after the send has succeeded. One lookup must yield
    /// exactly one reply, though the exploratory branch once fell through and
    /// answered the same key twice; a refused send is not counted, since the peer
    /// never saw it.
    pub lookups_replies_sent: AtomicU64,
    /// Counts lookups whose requested encrypted reply this router cannot produce,
    /// whether because the request names a legacy AES key (`flags 0x02`) or an
    /// ECIES key without a tag. Such requests are not answered at all, since a
    /// clear-text answer would be useless to the requester and would leak the
    /// resolved key to its inbound gateway.
    pub lookups_drop_encrypted_reply: AtomicU64,
    pub ri_stored: AtomicU64,
    pub stores_reflooded: AtomicU64,
    /// Counts the DeliveryStatus messages sent for token-carrying stores, the
    /// quiet acknowledgements with which our publications are confirmed to other
    /// routers.
    pub delivery_statuses_sent: AtomicU64,
    /// Counts the DeliveryStatus messages received, each one confirming that a
    /// store we published has been accepted.
    pub delivery_statuses_received: AtomicU64,
    /// Counts LeaseSet-family `DatabaseStore` messages **that reached this
    /// handler**, before any gate is applied. Without this number a `stored` count
    /// of zero cannot be distinguished from silence on the floodfills' side: on
    /// 2026-11-26, 93 lease-set lookups for one destination over seven minutes
    /// produced no stored set even though `DatabaseSearchReply` messages did
    /// arrive, and both explanations remained open.
    pub ls_store_arrived: AtomicU64,
    /// Counts the subset of those messages that the NetDB accepted as valid,
    /// whether inserted, replaced, or already held at least as fresh
    /// (`inserted + replaced + unchanged`).
    pub ls_store_valid: AtomicU64,
    /// Counts the valid sets newly inserted into a table that held no copy
    /// before.
    pub ls_store_inserted: AtomicU64,
    /// Counts the valid sets stored over a less fresh copy already in the table.
    pub ls_store_replaced: AtomicU64,
    /// Counts valid sets for which the stored copy was already at least as fresh,
    /// so the peer merely repeated a set we hold; keeping this count apart from a
    /// real store prevents a duplicate from looking like an update.
    pub ls_store_unchanged: AtomicU64,
    /// Counts valid sets that actually changed the table (`inserted + replaced`),
    /// the only ones that count as a store and may be re-flooded.
    pub ls_store_stored: AtomicU64,
    /// Counts lease sets dropped because an unsolicited set arrived from one of
    /// our own tunnels; a set pushed to us must arrive directly over a transport
    /// session, not through a tunnel that obscures its sender.
    pub ls_store_drop_tunnel: AtomicU64,
    /// Counts sets dropped because no lookup for that key is pending and this
    /// router is not serving as a floodfill.
    pub ls_store_drop_unrequested: AtomicU64,
    /// Counts `RouterInfo` stores dropped because they emerged from a client
    /// tunnel, since a client destination publishes lease sets and never
    /// RouterInfos.
    pub ri_store_drop_client_tunnel: AtomicU64,
    /// Counts stores dropped because the store type is not one of the lease-set
    /// types this router recognizes.
    pub ls_store_drop_bad_type: AtomicU64,
    /// Counts lease-set stores that reached the NetDB and were rejected there,
    /// whether malformed, expired, or carrying a bad signature.
    pub ls_store_drop_rejected: AtomicU64,
}

/// A banned IP is refused in the accept loops until `IP_BAN_TIME_SECS` plus a
/// random grace below `IP_BAN_TIME_VARIANCE_SECS` seconds has passed, so the
/// sentence expires a little differently for each offending address and no
/// clockwork wave of reconnections is invited.
pub const IP_BAN_TIME_SECS: u64 = 1800;
/// This constant is the variance applied on top of [`IP_BAN_TIME_SECS`], adding
/// a random delay of up to this many seconds to each ban.
pub const IP_BAN_TIME_VARIANCE_SECS: u64 = 540;
/// This constant caps the number of retained ban entries; the list is fed only
/// by misbehaving peers, yet it still deserves a finite ceiling.
const MAX_BAN_ENTRIES: usize = 4096;

/// This structure is a compact IP ban list built on a `Mutex<HashMap>` and
/// shared through the NTCP2 transport hooks, with time passed explicitly to the
/// `*_at` variants so that the expiry rules can be tested without sleeping.
#[derive(Default)]
pub struct IpBanList {
    map: std::sync::Mutex<std::collections::HashMap<std::net::IpAddr, u64>>,
}

impl std::fmt::Debug for IpBanList {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("IpBanList")
            .field("len", &self.len())
            .finish()
    }
}

impl IpBanList {
    pub fn new() -> Self {
        Self::default()
    }

    fn now_secs() -> u64 {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    }

    /// Bans `ip` for the standard TTL of `1800 + rand(540)` seconds from now.
    pub fn ban(&self, ip: std::net::IpAddr) {
        self.ban_at(ip, Self::now_secs());
    }

    /// Performs [`Self::ban`] against an explicit clock, which keeps the TTL logic
    /// testable without waiting on real time.
    pub fn ban_at(&self, ip: std::net::IpAddr, now_s: u64) {
        let ip = i2p_core::net::canonical_ip(ip);
        let ttl = IP_BAN_TIME_SECS + rand::random::<u64>() % IP_BAN_TIME_VARIANCE_SECS;
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        if map.len() >= MAX_BAN_ENTRIES && !map.contains_key(&ip) {
            // Expired entries are swept first, and if the map is still full the earliest
            // expiry is evicted to make room.
            map.retain(|_, exp| *exp > now_s);
            if map.len() >= MAX_BAN_ENTRIES {
                if let Some(oldest) = map.iter().min_by_key(|(_, exp)| **exp).map(|(k, _)| *k) {
                    map.remove(&oldest);
                }
            }
        }
        map.insert(ip, now_s.saturating_add(ttl));
    }

    /// Reports whether `ip` is currently banned, sweeping expired entries lazily
    /// as the map is consulted.
    pub fn is_banned(&self, ip: std::net::IpAddr) -> bool {
        self.is_banned_at(ip, Self::now_secs())
    }

    /// Performs [`Self::is_banned`] against an explicit clock so that expiry can be
    /// exercised without sleeping.
    pub fn is_banned_at(&self, ip: std::net::IpAddr, now_s: u64) -> bool {
        let ip = i2p_core::net::canonical_ip(ip);
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        match map.get(&ip) {
            Some(&exp) if exp > now_s => true,
            Some(_) => {
                map.remove(&ip);
                false
            }
            None => false,
        }
    }

    pub fn len(&self) -> usize {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

/// This structure holds the NTCP2 transport hooks for the I2P router, together
/// with the shared context, NetDB, and tunnel manager through which inbound
/// messages are handled.
#[derive(Clone)]
pub struct Hooks {
    pub ctx: RouterContext,
    pub netdb: NetDb,
    pub floodfill: FloodfillDb,
    pub floodfill_stats: Arc<FloodfillStats>,
    pub tunnels: TunnelManager,
    /// This field holds our X25519 static secret, used to decrypt tunnel build
    /// records addressed to this hop.
    pub static_sk: x25519_dalek::StaticSecret,
    /// This field holds the dynamic registry of hosted ECIES destinations for the
    /// destination-layer data path, present when enabled and populated at runtime
    /// as SAM sessions register.
    pub destinations: crate::dest::DestinationRegistry,
    /// This field holds the application inbox into which hosted destinations deposit
    /// their DataMessage cloves.
    pub destination_app: Option<crate::dest::AppInbox>,
    /// This list holds banned peer IP addresses, filled when a peer commits an NTCP2
    /// handshake protocol violation and consulted by the accept loop before a
    /// session is allowed to begin.
    pub banned_ips: Arc<IpBanList>,
    /// This field holds the inbound dispatch lanes, split into a data plane and a
    /// control plane and created lazily upon the first message.
    pub inbound_lanes: Arc<std::sync::OnceLock<InboundLanes>>,
    #[cfg(feature = "spec-tunnels")]
    #[allow(dead_code)] // The item is kept, and its per-item verdict is recorded in the project dead-code inventory.
    pub local_hash_prefix16: [u8; 16],
}

impl Hooks {
    /// Registers an established NTCP2 session, optionally, the backlog probe tied
    /// to its writer (B).
    fn register_ntcp2_session(
        &self,
        peer_key: [u8; 32],
        tx: mpsc::Sender<I2npOutbound>,
        backlog: Option<std::sync::Arc<i2p_transport_ntcp2::SessionBacklog>>,
    ) {
        let c = self.ctx.clone();
        // Hold only a `WeakSender` outside `RouterContext::sessions`: once the
        // router evicts or replaces the route, the last strong sender drops
        // immediately so `run_session_io` sends `Termination(2)` and closes the
        // TCP socket instead of lingering as a zombie ESTAB socket.
        let tx_weak = tx.downgrade();
        tokio::spawn(async move {
            // A live session is the strongest evidence of reachability, so the peer's
            // profile is marked connected and cleared of any unreachable mark before the
            // session is recorded.
            c.profiles().connected(&peer_key).await;
            // This hook runs only on the responder side, so the session is recorded
            // as inbound in the peers monitor.
            c.note_session(
                peer_key,
                crate::context::SessionMeta::new(crate::context::SessionTransport::Ntcp2, false),
            );
            // At most one session may exist per router, so a replaced sender is dropped
            // and the old session's channel closes immediately.
            if let Some(old) = c.register_session(peer_key, tx).await {
                drop(old);
                // Replacing a session is ordinary bookkeeping rather than an anomaly: two
                // routers dialing each other always replace one session, and a public router
                // churns through roughly three replacements per second (live89 recorded 387
                // in two minutes), so this stays at debug level.
                tracing::debug!(peer=?peer_key, "replaced existing session for peer");
            }
            if let Some(backlog) = backlog {
                if let Some(tx_ref) = tx_weak.upgrade() {
                    c.set_backlog_probe(peer_key, &tx_ref, backlog);
                }
            }
            // Per-session lifecycle lines stay at debug, for a floodfill churns through
            // thousands of sessions each hour (about 34 per minute in live37) and the
            // info-level pair once dominated the log.
            tracing::debug!(peer=?peer_key, "session registered");
        });
    }
}

impl TransportHooks for Hooks {
    fn on_new_session(&self, peer_key: [u8; 32], tx: mpsc::Sender<I2npOutbound>) {
        self.register_ntcp2_session(peer_key, tx, None);
    }

    fn on_new_session_with_backlog(
        &self,
        peer_key: [u8; 32],
        tx: mpsc::Sender<I2npOutbound>,
        backlog: std::sync::Arc<i2p_transport_ntcp2::SessionBacklog>,
    ) {
        self.register_ntcp2_session(peer_key, tx, Some(backlog));
    }

    fn owns_session_sender(&self) -> bool {
        true
    }

    fn on_session_closed(&self, peer_key: [u8; 32], tx_weak: mpsc::WeakSender<I2npOutbound>) {
        let Some(tx) = tx_weak.upgrade() else {
            return;
        };
        let c = self.ctx.clone();
        tokio::spawn(async move {
            c.remove_session_if(&peer_key, &tx).await;
            tracing::debug!(peer=?peer_key, "session removed (connection closed)");
        });
    }

    /// Returns our serialized RouterInfo for the NTCP2 RouterInfo frame: the
    /// responder sends it immediately after establishment, and both sides resend it
    /// on a 25-minute interval with 25 minutes of variance.
    fn local_router_info(&self) -> Option<Vec<u8>> {
        Some(self.ctx.local_routerinfo_bytes_sync())
    }

    /// Checks the peer's host when its RouterInfo has already been validated in
    /// the incoming handshake: if the peer connects from a host other than the one
    /// it publishes and its RouterInfo is older than the stored NetDB copy, the
    /// profile is marked duplicated.
    fn on_peer_verified(&self, _peer_key: [u8; 32], ri: &RouterInfo, addr: std::net::SocketAddr) {
        let profiles = self.ctx.profiles().clone();
        let netdb = self.netdb.clone();
        let ri = ri.clone();
        tokio::spawn(async move {
            let stored_ts_ms = {
                let hash = *ri.identity.ident_hash();
                // A timestamp-only lookup avoids parsing the RouterInfo and keeps
                // the NetDB hot cache undisturbed.
                netdb.router_timestamp(&hash).await
            };
            check_host_mismatch(&profiles, &ri, addr, stored_ts_ms).await;
        });
    }

    /// Handles a RouterInfo block received in the data phase: the peer's record is
    /// stored in the NetDB without ever overwriting a newer copy, and the block's
    /// `flag` bit 0 requests a flood. On a floodfill that request re-enters the
    /// ordinary `DatabaseStore` admission and re-flood pipeline instead of being
    /// silently dropped.
    ///
    /// The transport already sealed the value after checking the signature against
    /// exactly these bytes, so this path must not verify it a second time;
    /// `router_info_admissible` still applies the same admission gates that the
    /// `DatabaseStore` path enforces.
    fn on_peer_router_info(&self, peer_key: [u8; 32], ri: &VerifiedRouterInfo, flood: bool) {
        let hooks = self.clone();
        let ctx = self.ctx.clone();
        let floodfill = self.floodfill.clone();
        let stats = self.floodfill_stats.clone();
        let netdb = self.netdb.clone();
        // Cloning the verified value into the task preserves the exact bytes
        // (`raw_canonical` is shared) and the signature that were checked.
        let verified = ri.clone();
        tokio::spawn(async move {
            let ri = verified.get();
            if !router_info_admissible(ri, i2p_i2np::msg::now_ms()) {
                tracing::debug!(
                    hash = ?ri.identity.ident_hash(),
                    "NTCP2: RouterInfo rejected by the admission gates"
                );
                return;
            }
            let hash = *ri.identity.ident_hash();
            if flood && floodfill.is_floodfill().await {
                // Re-entering the shared `DatabaseStore` pipeline keeps admission,
                // re-flooding, and request bookkeeping in one place, even though the transport
                // has already sealed and verified these bytes; the signature is checked again
                // on this rare path and can only pass.
                let store = DatabaseStore {
                    key: hash,
                    store_type: i2p_i2np::msg::STORE_TYPE_ROUTER_INFO,
                    // The value is the received bytes rather than a re-encoding, because the
                    // signature covers exactly those bytes and a publisher may order its
                    // properties differently from `serialize()`.
                    value: verified.wire_bytes(),
                    ..Default::default()
                };
                let msg = I2npMessage {
                    msg_type: I2npMessageType::DatabaseStore,
                    payload: store.encode(),
                };
                handle_database_store_with_flood(
                    &netdb,
                    &floodfill,
                    &stats,
                    &ctx,
                    &peer_key,
                    &msg,
                    0,
                    0,
                    MessageOrigin::DirectPeer(peer_key),
                    hooks.flood_queue(),
                )
                .await;
                return;
            }
            // The NetDB verdict decides whether the copy was stored; a repeat is
            // reported at debug and changes nothing.
            let outcome = floodfill.store(verified).await;
            tracing::debug!(
                hash = ?hex::encode(hash),
                ?outcome,
                "NTCP2: peer RouterInfo processed"
            );
        });
    }

    /// Admits the RouterInfo that arrived in SessionConfirmed: the record must pass
    /// the same gates as a `DatabaseStore`, and the NetDB must hold a copy
    /// afterwards, so a session whose RouterInfo is rejected is dropped just as a
    /// failed establishment terminates it.
    fn admit_peer_router_info<'a>(
        &'a self,
        ri: &'a VerifiedRouterInfo,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(async move {
            let value = ri.get();
            if !router_info_admissible(value, i2p_i2np::msg::now_ms()) {
                tracing::debug!(
                    hash = ?value.identity.ident_hash(),
                    "NTCP2: SessionConfirmed RouterInfo rejected by the admission gates"
                );
                return false;
            }
            let hash = *value.identity.ident_hash();
            self.floodfill.store(ri.clone()).await;
            // A stale copy that loses the freshness comparison still tells us the NetDB
            // knows this router, so the stored `RouterInfo` is returned and the session is
            // kept.
            self.netdb.contains_router(&hash).await
        })
    }

    /// Marks the peer unreachable immediately when SessionCreated cryptographic
    /// processing fails, the reference behaviour assuming a wrong `s` key in that
    /// case; the dial path calls this instead of waiting for two consecutive
    /// failures.
    fn on_unreachable(&self, peer_key: [u8; 32]) {
        let c = self.ctx.clone();
        tokio::spawn(async move {
            c.profiles().set_unreachable(&peer_key, true).await;
        });
    }

    /// Bans the peer's IP address after a static-key mismatch in SessionConfirmed,
    /// as the transport's ban rule requires.
    fn ban_ip(&self, ip: std::net::IpAddr) {
        self.banned_ips.ban(ip);
        tracing::warn!(%ip, "banned peer IP after NTCP2 handshake violation");
    }

    /// Reports whether the IP is banned, consulting both the NTCP2-handshake ban
    /// list and the router's blocklist before the accept loop spawns a session
    /// handler.
    fn is_ip_banned(&self, ip: std::net::IpAddr) -> bool {
        self.banned_ips.is_banned(ip) || self.ctx.blocklist().is_ip_blocked(ip)
    }

    fn on_inbound(&self, peer_key: [u8; 32], msg: I2npMessage, msg_id: u32, exp: u64) {
        // A message whose expiration has already passed never enters a dispatch
        // lane, so no handler can run on it; `exp == 0` marks transport-internal
        // re-dispatches, such as synthetic SSU2 RouterInfo blocks that carry no
        // expiration, and those are allowed through.
        if exp != 0 && exp < i2p_i2np::msg::now_ms() {
            debug!(
                peer=?peer_key,
                id=msg_id,
                exp,
                "drop expired i2np before dispatch"
            );
            return;
        }
        // Inbound bandwidth accounting records the received bytes while pacing itself
        // remains the business of the transport sockets; the operation stays
        // synchronous because it touches two atomics and never awaits.
        let size = msg.payload.len() + 16;
        self.ctx.bandwidth().note_in(size);
        self.ctx.note_session_activity(&peer_key, 1, size as u64);
        // The rule records that inbound dispatch runs through a fixed set of worker
        // lanes rather than a `tokio::spawn` per message, for the old form set no
        // bound on in-flight handlers -- a burst of tunnel cells could spawn
        // thousands of tasks at once, each holding a message of roughly a kilobyte,
        // and allowed one peer's messages to run concurrently. Lanes are keyed by
        // peer so that one peer's messages stay in order while different peers
        // proceed in parallel. The data plane (`TunnelData` and `TunnelGateway`)
        // keeps its own pool, so a control-plane handler waiting on the NetDB or a
        // limiter cannot hold up that same peer's tunnel cells.
        let class = InboundClass::of(&msg.msg_type);
        match self.inbound_lanes().enqueue(
            class,
            InboundEnvelope {
                peer_key,
                msg,
                msg_id,
                exp,
                enqueued_at: i2p_metrics::diag::is_enabled(
                    i2p_metrics::DiagGroup::DispatchLatency,
                )
                .then(|| {
                    (
                        std::time::Instant::now(),
                        i2p_metrics::diag::active_epoch(i2p_metrics::DiagGroup::DispatchLatency),
                    )
                }),
            },
        ) {
            LaneSend::Queued => {}
            LaneSend::Dropped { class_total } => {
                // The lane is saturated (performance), so the message is dropped
                // rather than spawning an unbounded chain of blocking senders.
                // Dropping one inbound I2NP message is safe, for every transport
                // retransmits or the peer asks again, and it preserves the memory
                // bound for which the lanes exist; a data-plane drop loses one
                // tunnel cell, while a control-plane drop loses one NetDB, build,
                // or garlic message, and the per-class counters tell the two apart.
                if class_total % 100 == 1 {
                    tracing::warn!(
                        dropped = class_total,
                        class = class.as_str(),
                        "inbound dispatch lanes saturated: message dropped"
                    );
                }
            }
            LaneSend::Closed => {
                tracing::debug!(
                    class = class.as_str(),
                    "inbound lane closed, message dropped"
                );
            }
        }
    }
}

/// The data-plane lanes carry `TunnelData` and `TunnelGateway` messages alone. Each
/// lane is keyed by peer, keeping one tunnel's cells in order, and their number
/// scales with the CPU cores within the range `4..=32` instead of remaining fixed
/// at four.
const INBOUND_DATA_LANES_MIN: usize = 4;
const INBOUND_DATA_LANES_MAX: usize = 32;
const INBOUND_DATA_LANE_DEPTH: usize = 512;
/// The control-plane lanes carry router-level NetDB, tunnel-build, garlic, and
/// status handlers. Since the pools are separate, a slow control handler can no
/// longer delay or drop the same peer's tunnel cells; their number scales with CPU
/// cores within `4..=16`, and each lane has a depth of 512.
const INBOUND_CONTROL_LANES_MIN: usize = 4;
const INBOUND_CONTROL_LANES_MAX: usize = 16;
const INBOUND_CONTROL_LANE_DEPTH: usize = 512;
/// The client-local delivery lanes carry strictly messages that emerged from one of
/// our own client inbound tunnels (`MessageOrigin::ClientTunnel`). They are
/// isolated from router `Control`, where floodfill stores, lookups, and RouterInfo
/// signature verification run, so ordinary network chatter cannot delay or drop
/// client traffic.
const INBOUND_CLIENT_LOCAL_LANES_MIN: usize = 2;
const INBOUND_CLIENT_LOCAL_LANES_MAX: usize = 8;
const INBOUND_CLIENT_LOCAL_LANE_DEPTH: usize = 512;

/// This queue is a bounded coalescing queue for floodfill `DatabaseStore`
/// redistribution, separating outbound re-flooding (`flood_store`) from the
/// `InboundClass::Control` workers and merging duplicate updates for the same
/// NetDB key.
const FLOOD_STORE_QUEUE_CAP: usize = 512;
const FLOOD_STORE_WORKERS: usize = 2;
const FLOOD_STORE_JOB_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(10);
const FLOOD_STORE_MAX_EXCLUDED: usize = 8;

/// A bounded concurrency limit and an anti-denial-of-service waiter cap guard
/// the offloading of `RouterInfo::verify_seal()` away from the Tokio worker
/// pool.
const VERIFY_SEAL_MAX_WAITING: usize = 64;

fn verify_seal_semaphore() -> &'static Arc<tokio::sync::Semaphore> {
    static SEM: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    SEM.get_or_init(|| {
        let permits = std::thread::available_parallelism()
            .map(|n| n.get())
            .unwrap_or(4)
            .clamp(2, 8);
        Arc::new(tokio::sync::Semaphore::new(permits))
    })
}

static VERIFY_SEAL_WAITING: AtomicUsize = AtomicUsize::new(0);

struct VerifyWaitingGuard;

impl Drop for VerifyWaitingGuard {
    fn drop(&mut self) {
        VERIFY_SEAL_WAITING.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Offloads `RouterInfo::verify_seal()` to `tokio::task::spawn_blocking` under a
/// bounded concurrency semaphore and a bounded waiter cap, so a flood of forged
/// RouterInfos cannot starve Tokio workers or saturate the blocking pool.
async fn verify_router_info_offload(ri: RouterInfo) -> Option<VerifiedRouterInfo> {
    if VERIFY_SEAL_WAITING
        .try_update(Ordering::AcqRel, Ordering::Acquire, |w| {
            (w < VERIFY_SEAL_MAX_WAITING).then_some(w + 1)
        })
        .is_err()
    {
        tracing::debug!("RouterInfo verify_seal queue saturated; dropping unverified store");
        return None;
    }
    let waiting_guard = VerifyWaitingGuard;
    let Ok(permit) = Arc::clone(verify_seal_semaphore()).acquire_owned().await else {
        return None;
    };
    drop(waiting_guard);
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        ri.verify_seal()
    })
    .await
    .ok()
    .flatten()
}

struct FloodStoreJob {
    key: [u8; 32],
    store: DatabaseStore,
    excluded: Vec<[u8; 32]>,
    and_next_day: bool,
    is_leaseset: bool,
    /// This field stores the monotonic revision timestamp of the queued store
    /// (`RouterInfo::timestamp` for a RouterInfo, verified `freshness_ms` for a
    /// LeaseSet), so that out-of-order coalescing never replaces a fresher revision
    /// with an older one.
    freshness_ms: u64,
    /// This field carries the LeaseSet expiration timestamp in milliseconds,
    /// consulted for pre-send staleness checks, and `None` for a RouterInfo.
    expires_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum FloodEnqueueOutcome {
    Queued,
    Coalesced,
    Dropped,
}

struct FloodStoreQueueInner {
    order: std::collections::VecDeque<[u8; 32]>,
    pending: std::collections::HashMap<[u8; 32], FloodStoreJob>,
    /// This set holds the keys currently being flooded by a worker, with at most
    /// one concurrent redistribution per NetDB key.
    in_flight: std::collections::HashSet<[u8; 32]>,
}

struct FloodStoreQueueState {
    cap: usize,
    inner: std::sync::Mutex<FloodStoreQueueInner>,
    notify: tokio::sync::Notify,
    closed: AtomicBool,
    coalesced: AtomicU64,
    dropped: AtomicU64,
}

struct FloodInFlightGuard {
    state: Arc<FloodStoreQueueState>,
    key: [u8; 32],
}

impl Drop for FloodInFlightGuard {
    fn drop(&mut self) {
        let has_more = {
            let mut g = self.state.inner.lock().unwrap_or_else(|e| e.into_inner());
            g.in_flight.remove(&self.key);
            g.pending.contains_key(&self.key)
        };
        if has_more {
            self.state.notify.notify_one();
        }
    }
}

impl FloodStoreQueueState {
    fn new(cap: usize) -> Self {
        Self {
            cap,
            inner: std::sync::Mutex::new(FloodStoreQueueInner {
                order: std::collections::VecDeque::new(),
                pending: std::collections::HashMap::new(),
                in_flight: std::collections::HashSet::new(),
            }),
            notify: tokio::sync::Notify::new(),
            closed: AtomicBool::new(false),
            coalesced: AtomicU64::new(0),
            dropped: AtomicU64::new(0),
        }
    }

    fn enqueue(&self, job: FloodStoreJob) -> FloodEnqueueOutcome {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = g.pending.get_mut(&job.key) {
            // The incoming store payload is adopted only when its revision is at
            // least as fresh as what is already queued, so out-of-order control
            // workers can never overwrite a fresher NetDB update with an older one;
            // `and_next_day` and the excluded senders are merged in every case.
            if job.freshness_ms >= existing.freshness_ms {
                existing.store = job.store;
                existing.freshness_ms = job.freshness_ms;
                existing.expires_ms = job.expires_ms;
                existing.is_leaseset = job.is_leaseset;
            }
            existing.and_next_day |= job.and_next_day;
            for peer in job.excluded {
                if existing.excluded.len() >= FLOOD_STORE_MAX_EXCLUDED {
                    break;
                }
                if !existing.excluded.contains(&peer) {
                    existing.excluded.push(peer);
                }
            }
            self.coalesced.fetch_add(1, Ordering::Relaxed);
            return FloodEnqueueOutcome::Coalesced;
        }
        if g.pending.len() >= self.cap {
            self.dropped.fetch_add(1, Ordering::Relaxed);
            return FloodEnqueueOutcome::Dropped;
        }
        let key = job.key;
        let blocked_in_flight = g.in_flight.contains(&key);
        g.pending.insert(key, job);
        g.order.push_back(key);
        drop(g);
        if !blocked_in_flight {
            self.notify.notify_one();
        }
        FloodEnqueueOutcome::Queued
    }

    #[cfg(test)]
    fn pop(&self) -> Option<FloodStoreJob> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        while let Some(key) = g.order.pop_front() {
            if let Some(job) = g.pending.remove(&key) {
                return Some(job);
            }
        }
        None
    }

    /// Pops the oldest queued job whose key is not already in flight on another
    /// worker, marking it `in_flight` atomically.
    fn pop_runnable(self: &Arc<Self>) -> Option<(FloodStoreJob, FloodInFlightGuard)> {
        let mut g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        let len = g.order.len();
        for _ in 0..len {
            let key = g.order.pop_front()?;
            if !g.pending.contains_key(&key) {
                continue;
            }
            if g.in_flight.contains(&key) {
                // The job remains queued behind the active flood for this key.
                g.order.push_back(key);
                continue;
            }
            if let Some(job) = g.pending.remove(&key) {
                g.in_flight.insert(key);
                return Some((
                    job,
                    FloodInFlightGuard {
                        state: Arc::clone(self),
                        key,
                    },
                ));
            }
        }
        None
    }

    fn has_runnable(&self) -> bool {
        let g = self.inner.lock().unwrap_or_else(|e| e.into_inner());
        g.pending.keys().any(|k| !g.in_flight.contains(k))
    }
}

/// Verifies that a dequeued flood job is still current and eligible for
/// redistribution before anything is sent, and never promotes a private NetDB entry
/// into a public flood.
async fn flood_job_is_still_current(netdb: &NetDb, job: &FloodStoreJob) -> bool {
    if job.is_leaseset {
        if job
            .expires_ms
            .is_some_and(|exp| i2p_i2np::msg::now_ms() >= exp)
        {
            return false;
        }
        let Some((stored_freshness, _stored_exp)) =
            netdb.leaseset_published_freshness(&job.key).await
        else {
            return false;
        };
        stored_freshness <= job.freshness_ms
    } else {
        match netdb.router_timestamp(&job.key).await {
            Some(stored_ts) => stored_ts <= job.freshness_ms,
            None => false,
        }
    }
}

/// This queue provides bounded coalescing for background floodfill
/// `DatabaseStore` redistribution; its workers hold only a `Weak` handle and
/// exit cleanly when `Drop` runs.
struct FloodStoreQueue {
    state: Arc<FloodStoreQueueState>,
}

impl FloodStoreQueue {
    fn spawn(netdb: NetDb, ctx: RouterContext, stats: Arc<FloodfillStats>) -> Self {
        Self::spawn_with_cap(
            netdb,
            ctx,
            stats,
            FLOOD_STORE_QUEUE_CAP,
            FLOOD_STORE_WORKERS,
        )
    }

    fn spawn_with_cap(
        netdb: NetDb,
        ctx: RouterContext,
        stats: Arc<FloodfillStats>,
        cap: usize,
        workers: usize,
    ) -> Self {
        let state = Arc::new(FloodStoreQueueState::new(cap));
        for _ in 0..workers.max(1) {
            let weak: Weak<FloodStoreQueueState> = Arc::downgrade(&state);
            let netdb = netdb.clone();
            let ctx = ctx.clone();
            let stats = Arc::clone(&stats);
            tokio::spawn(async move {
                while let Some(st) = weak.upgrade() {
                    if st.closed.load(Ordering::Acquire) {
                        break;
                    }
                    if let Some((job, _in_flight)) = st.pop_runnable() {
                        drop(st);
                        if !flood_job_is_still_current(&netdb, &job).await {
                            debug!(
                                key=?job.key,
                                is_leaseset = job.is_leaseset,
                                "flood_store: skipping superseded or expired queued job"
                            );
                            continue;
                        }
                        let sent = tokio::time::timeout(
                            FLOOD_STORE_JOB_TIMEOUT,
                            flood_store(&netdb, &ctx, &job.excluded, &job.store, job.and_next_day),
                        )
                        .await
                        .unwrap_or(0);
                        if sent > 0 {
                            stats
                                .stores_reflooded
                                .fetch_add(sent as u64, Ordering::Relaxed);
                            if job.is_leaseset {
                                info!(key=?job.key, sent, "flooded LeaseSet store to floodfills");
                            } else {
                                info!(key=?job.key, sent, "flooded DatabaseStore to floodfills");
                            }
                        }
                        continue;
                    }
                    let notified = st.notify.notified();
                    tokio::pin!(notified);
                    notified.as_mut().enable();
                    // The closed flag is re-checked after the waiter is registered so that no
                    // wakeup can be lost in the gap.
                    if st.closed.load(Ordering::Acquire) {
                        break;
                    }
                    if st.has_runnable() {
                        continue;
                    }
                    notified.await;
                }
            });
        }
        Self { state }
    }

    fn enqueue(&self, job: FloodStoreJob) -> FloodEnqueueOutcome {
        self.state.enqueue(job)
    }
}

impl Drop for FloodStoreQueue {
    fn drop(&mut self) {
        self.state.closed.store(true, Ordering::Release);
        self.state.notify.notify_waiters();
    }
}

fn scaled_lane_count(cpus: usize, min: usize, max: usize) -> usize {
    cpus.clamp(min, max)
}

fn inbound_lane_count(class: InboundClass) -> usize {
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(INBOUND_DATA_LANES_MIN);
    match class {
        InboundClass::Data => {
            scaled_lane_count(cpus, INBOUND_DATA_LANES_MIN, INBOUND_DATA_LANES_MAX)
        }
        InboundClass::Control => {
            scaled_lane_count(cpus, INBOUND_CONTROL_LANES_MIN, INBOUND_CONTROL_LANES_MAX)
        }
        InboundClass::ClientLocal => scaled_lane_count(
            cpus,
            INBOUND_CLIENT_LOCAL_LANES_MIN,
            INBOUND_CLIENT_LOCAL_LANES_MAX,
        ),
    }
}

/// This enum names the dispatch pool to which an inbound I2NP message belongs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum InboundClass {
    /// This is the payload path, reserved for `TunnelData` and `TunnelGateway`
    /// messages.
    Data,
    /// This is the router-level plane, carrying NetDB, tunnel-build, garlic, and
    /// status handlers.
    Control,
    /// This plane carries strictly client-tunnel local deliveries
    /// (`MessageOrigin::ClientTunnel`), never reachable from direct peers or
    /// exploratory tunnels.
    ClientLocal,
}

impl InboundClass {
    fn of(ty: &I2npMessageType) -> Self {
        match ty {
            I2npMessageType::TunnelData | I2npMessageType::TunnelGateway => Self::Data,
            _ => Self::Control,
        }
    }

    /// Maps a tunnel-endpoint delivery's [`MessageOrigin`] to its dispatch plane.
    /// The security invariant is strict: only `MessageOrigin::ClientTunnel(_)` may
    /// enter `ClientLocal`, while `DirectPeer` and `ExploratoryTunnel` remain on
    /// `Control`.
    fn for_local_origin(origin: &MessageOrigin) -> Self {
        match origin {
            MessageOrigin::ClientTunnel(_) => Self::ClientLocal,
            MessageOrigin::DirectPeer(_) | MessageOrigin::ExploratoryTunnel => Self::Control,
        }
    }

    /// Returns the short label used for this plane in log lines.
    fn as_str(self) -> &'static str {
        match self {
            Self::Data => "data",
            Self::Control => "control",
            Self::ClientLocal => "client_local",
        }
    }
}

/// This envelope holds one inbound I2NP message waiting for a dispatch worker,
/// together with the transport identity and timing information the worker
/// needs.
struct InboundEnvelope {
    peer_key: [u8; 32],
    msg: I2npMessage,
    msg_id: u32,
    exp: u64,
    /// This field records `(instant, active_epoch)` when the message was queued,
    /// populated only when [`i2p_metrics::DiagGroup::DispatchLatency`] is enabled.
    enqueued_at: Option<(std::time::Instant, u64)>,
}

/// Each instance represents one unit of lane work, either an inbound I2NP
/// message from a transport or an I2NP message that one of our own inbound
/// tunnel endpoints delivered locally.
enum LaneTask {
    Inbound(InboundEnvelope),
    /// A tunnel-endpoint delivery carries `origin` and the build tag because
    /// `dispatch_local_i2np` needs both.
    Local(LocalDelivery),
}

impl LaneTask {
    /// This method derives the lane key: the transport peer for inbound messages,
    /// or the delivery source (client pool, this router, or direct peer) for local
    /// deliveries, so that one source's messages remain in order on one lane.
    fn lane_key(&self) -> &[u8; 32] {
        match self {
            Self::Inbound(env) => &env.peer_key,
            Self::Local(local) => &local.lane_key,
        }
    }

    fn enqueued_at(&self) -> Option<(std::time::Instant, u64)> {
        match self {
            Self::Inbound(env) => env.enqueued_at,
            Self::Local(local) => local.enqueued_at,
        }
    }
}

/// This structure holds a message assembled by one of our inbound tunnel
/// endpoints, moved off the data lane before its potentially heavy handling
/// begins.
struct LocalDelivery {
    /// These bytes hold the raw I2NP message as assembled by the tunnel endpoint.
    bytes: Vec<u8>,
    /// This field records the path the message took, which decides who may read it.
    origin: MessageOrigin,
    /// This field carries the build id of the tunnel that delivered the message,
    /// used to judge `TunnelTest` freshness.
    arrived_via_build: Option<u32>,
    /// This value is the ordering key for the control lane, as described by
    /// [`LaneTask::lane_key`].
    lane_key: [u8; 32],
    enqueued_at: Option<(std::time::Instant, u64)>,
}

/// This trait defines how a lane worker turns one task into work, dispatched
/// statically so that the worker loop awaits the returned future in place and the
/// hot path does not box-allocate a future for every inbound cell.
trait InboundHandler: Send + Sync + 'static {
    fn handle(&self, task: LaneTask) -> impl std::future::Future<Output = ()> + Send;
}

/// This pool owns its ordered queues and its own drop counter.
struct InboundPool {
    lanes: Vec<mpsc::Sender<LaneTask>>,
    /// The keyed hasher chooses a lane, with `RandomState` supplying SipHash-1-3
    /// under a random per-process key.
    lane_hash: std::collections::hash_map::RandomState,
    /// This counter records the number of messages this pool has refused because
    /// its lane was full.
    dropped: AtomicUsize,
}

impl InboundPool {
    /// Returns the lane to which `peer` belongs.
    ///
    /// A keyed hash of the whole RouterHash replaces the former use of a single raw
    /// byte: `peer_key[0] % lanes` allowed a peer that wanted a particular lane
    /// busy to send all its traffic there, since it chose that byte itself. The
    /// seed never leaves the router, so the mapping cannot be steered from outside,
    /// while one peer still maps to exactly one lane, which is what keeps its
    /// messages in order.
    fn lane_index(&self, peer: &[u8; 32]) -> usize {
        use std::hash::{BuildHasher, Hasher};
        let mut h = self.lane_hash.build_hasher();
        h.write(peer);
        (h.finish() as usize) % self.lanes.len()
    }
}

/// This structure holds the three independent dispatch pools: `data` for tunnel
/// cells, `control` for router NetDB, build, and garlic work, and `client_local`
/// for strictly `MessageOrigin::ClientTunnel` deliveries.
///
/// The type is public only so that the `Hooks::inbound_lanes` field can name
/// it; everything else about the pools remains private to this module.
pub struct InboundLanes {
    data: InboundPool,
    control: InboundPool,
    client_local: InboundPool,
    flood_queue: Option<FloodStoreQueue>,
}

/// This enum describes the outcome of enqueueing one inbound message onto a
/// lane.
enum LaneSend {
    Queued,
    /// The lane was full, so the message was dropped and counted.
    Dropped { class_total: usize },
    /// The worker is gone, as during shutdown, so the message was dropped and
    /// counted.
    Closed,
}

impl InboundLanes {
    fn new<H: InboundHandler>(handler: H) -> Self {
        let handler = Arc::new(handler);
        Self {
            data: InboundPool::spawn(InboundClass::Data, Arc::clone(&handler)),
            control: InboundPool::spawn(InboundClass::Control, Arc::clone(&handler)),
            client_local: InboundPool::spawn(InboundClass::ClientLocal, handler),
            flood_queue: None,
        }
    }

    fn new_with_flood<H: InboundHandler>(
        handler: H,
        netdb: NetDb,
        ctx: RouterContext,
        stats: Arc<FloodfillStats>,
    ) -> Self {
        let mut lanes = Self::new(handler);
        lanes.flood_queue = Some(FloodStoreQueue::spawn(netdb, ctx, stats));
        lanes
    }

    fn pool(&self, class: InboundClass) -> &InboundPool {
        match class {
            InboundClass::Data => &self.data,
            InboundClass::Control => &self.control,
            InboundClass::ClientLocal => &self.client_local,
        }
    }

    /// Queues `env` on the lane selected for `(peer, class)`; direct transport
    /// messages are never permitted onto `InboundClass::ClientLocal`.
    fn enqueue(&self, class: InboundClass, env: InboundEnvelope) -> LaneSend {
        let safe_class = match class {
            InboundClass::ClientLocal => {
                debug_assert!(
                    false,
                    "InboundEnvelope from a direct transport peer must never target ClientLocal"
                );
                InboundClass::Control
            }
            other => other,
        };
        self.enqueue_task(safe_class, LaneTask::Inbound(env))
    }

    /// Queues a tunnel-endpoint delivery, sending client-tunnel deliveries to
    /// `InboundClass::ClientLocal` while router exploratory and direct-peer
    /// deliveries stay on `InboundClass::Control`.
    fn enqueue_local(&self, local: LocalDelivery) -> LaneSend {
        let class = InboundClass::for_local_origin(&local.origin);
        self.enqueue_task(class, LaneTask::Local(local))
    }

    fn enqueue_task(&self, class: InboundClass, task: LaneTask) -> LaneSend {
        let pool = self.pool(class);
        let lane = &pool.lanes[pool.lane_index(task.lane_key())];
        match lane.try_send(task) {
            Ok(()) => LaneSend::Queued,
            Err(mpsc::error::TrySendError::Full(_)) => {
                let class_total = pool.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                note_drop(class);
                LaneSend::Dropped { class_total }
            }
            Err(mpsc::error::TrySendError::Closed(_)) => {
                pool.dropped.fetch_add(1, Ordering::Relaxed);
                note_drop(class);
                LaneSend::Closed
            }
        }
    }

    /// Returns the number of messages the given plane has dropped so far.
    fn dropped(&self, class: InboundClass) -> usize {
        self.pool(class).dropped.load(Ordering::Relaxed)
    }
}

impl InboundPool {
    fn spawn<H: InboundHandler>(class: InboundClass, handler: Arc<H>) -> Self {
        let (lanes, depth) = match class {
            InboundClass::Data => (inbound_lane_count(class), INBOUND_DATA_LANE_DEPTH),
            InboundClass::Control => (inbound_lane_count(class), INBOUND_CONTROL_LANE_DEPTH),
            InboundClass::ClientLocal => (
                inbound_lane_count(class),
                INBOUND_CLIENT_LOCAL_LANE_DEPTH,
            ),
        };
        let mut senders = Vec::with_capacity(lanes);
        for _ in 0..lanes {
            let (tx, mut rx) = mpsc::channel::<LaneTask>(depth);
            let handler = Arc::clone(&handler);
            tokio::spawn(async move {
                let mut sample_seq = 0u64;
                while let Some(task) = rx.recv().await {
                    // Queue wait is recorded separately for each plane, because age
                    // is what distinguishes a burst from a stalled consumer. The
                    // high-volume data plane is sampled one message in sixteen,
                    // always recording the first, to reduce clock reads and atomic
                    // traffic.
                    let record = class != InboundClass::Data || (sample_seq & 15) == 0;
                    sample_seq = sample_seq.wrapping_add(1);
                    if record {
                        if let Some((enqueued_at, epoch)) = task.enqueued_at() {
                            if let Some(_g) = i2p_metrics::diag::DiagWriteGuard::try_enter(
                                i2p_metrics::DiagGroup::DispatchLatency,
                            ) {
                                if i2p_metrics::diag::active_epoch(
                                    i2p_metrics::DiagGroup::DispatchLatency,
                                ) == epoch
                                {
                                    let waited_us = enqueued_at.elapsed().as_micros() as u64;
                                    match class {
                                        InboundClass::Data => {
                                            i2p_metrics::METRICS.inbound_data_wait.note_us(waited_us)
                                        }
                                        InboundClass::Control => i2p_metrics::METRICS
                                            .inbound_control_wait
                                            .note_us(waited_us),
                                        InboundClass::ClientLocal => i2p_metrics::METRICS
                                            .inbound_client_wait
                                            .note_us(waited_us),
                                    }
                                }
                            }
                        }
                    }
                    // The `handle` call is direct and yields a concrete future, so
                    // the hot path allocates nothing per cell.
                    handler.handle(task).await;
                }
            });
            senders.push(tx);
        }
        Self {
            lanes: senders,
            lane_hash: std::collections::hash_map::RandomState::new(),
            dropped: AtomicUsize::new(0),
        }
    }
}

/// Records one dispatch-lane drop in both the overall counter (the existing
/// dashboard key) and the counter for the affected plane.
fn note_drop(class: InboundClass) {
    i2p_metrics::METRICS.router_inbound_dropped.inc();
    match class {
        InboundClass::Data => i2p_metrics::METRICS.router_inbound_dropped_data.inc(),
        InboundClass::Control => i2p_metrics::METRICS.router_inbound_dropped_control.inc(),
        InboundClass::ClientLocal => i2p_metrics::METRICS.router_inbound_dropped_client.inc(),
    }
}

impl InboundHandler for Hooks {
    async fn handle(&self, task: LaneTask) {
        match task {
            LaneTask::Inbound(env) => self.dispatch_inbound(env).await,
            LaneTask::Local(local) => self.dispatch_local(local).await,
        }
    }
}

impl Hooks {
    /// Returns the number of inbound I2NP messages dropped because a dispatch lane
    /// was full (performance), summed across all three planes.
    pub fn inbound_dropped(&self) -> usize {
        match self.inbound_lanes.get() {
            Some(lanes) => {
                lanes.dropped(InboundClass::Data)
                    + lanes.dropped(InboundClass::Control)
                    + lanes.dropped(InboundClass::ClientLocal)
            }
            None => 0,
        }
    }

    /// Returns the worker lanes, creating them on first use inside the runtime.
    fn inbound_lanes(&self) -> &InboundLanes {
        self.inbound_lanes.get_or_init(|| {
            InboundLanes::new_with_flood(
                self.clone(),
                self.netdb.clone(),
                self.ctx.clone(),
                Arc::clone(&self.floodfill_stats),
            )
        })
    }

    fn flood_queue(&self) -> Option<&FloodStoreQueue> {
        self.inbound_lanes().flood_queue.as_ref()
    }

    /// Runs one tunnel-endpoint delivery on its assigned plane, `ClientLocal` for
    /// client tunnels and `Control` otherwise; the data lane only enqueued it, so
    /// destination garlic processing (including `New Session` crypto) and NetDB
    /// writes cannot hold up transit cells.
    async fn dispatch_local(&self, local: LocalDelivery) {
        dispatch_local_i2np_with_flood(
            &self.tunnels,
            &self.netdb,
            &self.floodfill,
            &self.floodfill_stats,
            &self.ctx,
            &local.bytes,
            local.origin,
            local.arrived_via_build,
            &self.static_sk,
            &self.destinations,
            self.destination_app.as_ref(),
            self.flood_queue(),
        )
        .await;
    }

    /// Handles one inbound I2NP message, the body that once ran inside a
    /// per-message `tokio::spawn`.
    async fn dispatch_inbound(&self, env: InboundEnvelope) {
        let InboundEnvelope {
            peer_key,
            mut msg,
            msg_id,
            exp,
            ..
        } = env;
        // The `(peer_key, msg_id)` dedup window runs before any handler, for every
        // message type except `TunnelData`, whose cells have already passed the
        // sharded IV-replay filter in the tunnel manager and should not pay for a
        // dedup lock on each one. A duplicate never reaches a NetDB, build, garlic,
        // or gateway handler, and `msg_id == 0`, which synthetic SSU2 RouterInfo
        // blocks use, is exempted inside the check itself.
        if msg.msg_type != I2npMessageType::TunnelData
            && !self.ctx.check_and_insert_dedup_peer(peer_key, msg_id)
        {
            debug!(
                peer=?peer_key,
                id=msg_id,
                "drop duplicate i2np before dispatch"
            );
            return;
        }
        // Cheap `Arc` clones, since the handlers below take references, keep the
        // same shape as the closure captures that preceded.
        let netdb = self.netdb.clone();
        let floodfill = self.floodfill.clone();
        let stats = self.floodfill_stats.clone();
        let ctx = self.ctx.clone();
        let tunnels = self.tunnels.clone();
        let static_sk = self.static_sk.clone();
        let destinations = self.destinations.clone();
        let destination_app = self.destination_app.clone();
        {
            match msg.msg_type {
                I2npMessageType::DatabaseLookup => {
                    // Lookups are processed only when they arrive directly from a peer and only
                    // on a floodfill; anything else is dropped without a reply.
                    if floodfill.is_floodfill().await {
                        handle_database_lookup(
                            &netdb,
                            &tunnels,
                            &floodfill,
                            &stats,
                            &ctx,
                            &peer_key,
                            &msg,
                        )
                        .await;
                    } else {
                        tracing::debug!(peer=?peer_key, "DatabaseLookup to non-floodfill dropped");
                    }
                }
                I2npMessageType::DatabaseSearchReply => {
                    handle_database_search_reply(
                        &netdb,
                        &ctx,
                        &tunnels,
                        &peer_key,
                        &msg,
                        MessageOrigin::DirectPeer(peer_key),
                    )
                    .await;
                    ctx.deliver_inbound(peer_key, msg_id, exp, &msg);
                }
                I2npMessageType::DatabaseStore => {
                    handle_database_store_with_flood(
                        &netdb,
                        &floodfill,
                        &stats,
                        &ctx,
                        &peer_key,
                        &msg,
                        msg_id,
                        exp,
                        MessageOrigin::DirectPeer(peer_key),
                        self.flood_queue(),
                    )
                    .await;
                }
                I2npMessageType::TunnelBuild | I2npMessageType::VariableTunnelBuild => {
                    let locals = handle_tunnel_build(
                        &ctx, &netdb, &tunnels, &peer_key, &msg, msg_id, exp, &static_sk,
                    )
                    .await;
                    for bytes in locals {
                        dispatch_local_i2np(
                            &tunnels,
                            &netdb,
                            &floodfill,
                            &stats,
                            &ctx,
                            &bytes,
                            MessageOrigin::ExploratoryTunnel,
                            None,
                            &static_sk,
                            &destinations,
                            destination_app.as_ref(),
                        )
                        .await;
                    }
                    ctx.deliver_inbound(peer_key, msg_id, exp, &msg);
                }
                I2npMessageType::ShortTunnelBuild => {
                    let locals = handle_short_tunnel_build(
                        &ctx, &netdb, &tunnels, &peer_key, &msg, msg_id, exp, &static_sk,
                    )
                    .await;
                    for bytes in locals {
                        dispatch_local_i2np(
                            &tunnels,
                            &netdb,
                            &floodfill,
                            &stats,
                            &ctx,
                            &bytes,
                            MessageOrigin::ExploratoryTunnel,
                            None,
                            &static_sk,
                            &destinations,
                            destination_app.as_ref(),
                        )
                        .await;
                    }
                    ctx.deliver_inbound(peer_key, msg_id, exp, &msg);
                }
                I2npMessageType::TunnelBuildReply | I2npMessageType::VariableTunnelBuildReply => {
                    handle_tunnel_build_reply(&tunnels, &ctx, &msg, msg_id, false).await;
                    ctx.deliver_inbound(peer_key, msg_id, exp, &msg);
                }
                I2npMessageType::ShortTunnelBuildReply => {
                    let _ =
                        handle_short_tunnel_build_reply(&tunnels, &ctx, &msg, msg_id, false).await;
                    ctx.deliver_inbound(peer_key, msg_id, exp, &msg);
                }
                I2npMessageType::Garlic => {
                    // A garlic received straight from a transport peer is router
                    // traffic and nothing more. Handing it to hosted destinations
                    // once let anyone who knew a service's public lease set test
                    // whether this router hosted it, since a `New Session` would be
                    // answered with a reply, and let a garlic routed through
                    // another service's tunnel prove that both services shared a
                    // host. Only a client-pool tunnel may carry a destination's
                    // garlic (see `dispatch_local_i2np`), while anything arriving
                    // directly remains the router's own affair.
                    let locals = handle_router_garlic_with_flood(
                        &ctx,
                        &netdb,
                        &tunnels,
                        &floodfill,
                        &stats,
                        &peer_key,
                        &msg,
                        msg_id,
                        exp,
                        &static_sk,
                        MessageOrigin::DirectPeer(peer_key),
                        self.flood_queue(),
                    )
                    .await;
                    for bytes in locals {
                        dispatch_local_i2np_with_flood(
                            &tunnels,
                            &netdb,
                            &floodfill,
                            &stats,
                            &ctx,
                            &bytes,
                            MessageOrigin::DirectPeer(peer_key),
                            None,
                            &static_sk,
                            &destinations,
                            destination_app.as_ref(),
                            self.flood_queue(),
                        )
                        .await;
                    }
                    ctx.deliver_inbound(peer_key, msg_id, exp, &msg);
                }
                I2npMessageType::TunnelData => {
                    // The trace broadcast below must see the original cell, so it runs before the
                    // buffer changes hands.
                    ctx.deliver_inbound(peer_key, msg_id, exp, &msg);
                    // The cell's own 1028-byte buffer is handed over with zero
                    // copy, so a transit hop rewrites the tunnel id and re-encrypts
                    // within the very same allocation.
                    if let Ok(td) = TunnelDataMsg::from_owned_payload(std::mem::take(&mut msg.payload))
                    {
                        let (_handled, local) = tunnels
                            .process_incoming_tunnel_data(&ctx, &netdb, peer_key, td)
                            .await;
                        let own_hash = *ctx.identity().ident_hash();
                        // Only an endpoint of our own inbound tunnel can say who
                        // may read the payload: a client-pool tunnel belongs to its
                        // destination, while our exploratory tunnel belongs to the
                        // router. A foreign outbound tunnel ending here has no
                        // pool, and such a message is likewise handed to the router
                        // context.
                        let origin = match local.pool {
                            Some(pool) if pool == own_hash => MessageOrigin::ExploratoryTunnel,
                            Some(pool) => MessageOrigin::ClientTunnel(pool),
                            None => MessageOrigin::DirectPeer(peer_key),
                        };
                        let via = local.via_build;
                        // Only the immediate one-time-key `TunnelTest` is answered
                        // in this data-lane worker. Everything else, from
                        // destination garlic with its `New Session` crypto to
                        // stores and search replies, moves to the control plane
                        // keyed by its source so that one pool's deliveries keep
                        // their order.
                        let local_key = match origin {
                            MessageOrigin::DirectPeer(peer) => peer,
                            MessageOrigin::ExploratoryTunnel => own_hash,
                            MessageOrigin::ClientTunnel(pool) => pool,
                        };
                        for bytes in local.messages {
                            if bytes.first().copied()
                                == Some(I2npMessageType::TunnelTest as u8)
                            {
                                dispatch_local_i2np(
                                    &tunnels,
                                    &netdb,
                                    &floodfill,
                                    &stats,
                                    &ctx,
                                    &bytes,
                                    origin,
                                    via,
                                    &static_sk,
                                    &destinations,
                                    destination_app.as_ref(),
                                )
                                .await;
                                continue;
                            }
                            match self.inbound_lanes().enqueue_local(LocalDelivery {
                                bytes,
                                origin,
                                arrived_via_build: via,
                                lane_key: local_key,
                                enqueued_at: i2p_metrics::diag::is_enabled(
                                    i2p_metrics::DiagGroup::DispatchLatency,
                                )
                                .then(|| {
                                    (
                                        std::time::Instant::now(),
                                        i2p_metrics::diag::active_epoch(
                                            i2p_metrics::DiagGroup::DispatchLatency,
                                        ),
                                    )
                                }),
                            }) {
                                LaneSend::Queued => {}
                                LaneSend::Dropped { class_total } => {
                                    if class_total % 100 == 1 {
                                        tracing::warn!(
                                            dropped = class_total,
                                            "local delivery lane saturated: message dropped"
                                        );
                                    }
                                }
                                LaneSend::Closed => {
                                    tracing::debug!(
                                        "local delivery lane closed, message dropped"
                                    );
                                }
                            }
                        }
                    }
                }
                I2npMessageType::TunnelGateway => {
                    // A gateway message is legitimate only for a tunnel of which we
                    // actually are the gateway, either our zero-hop inbound tunnel
                    // or a transit IBGW. Anything else was once dispatched locally,
                    // allowing any peer to inject an arbitrary I2NP message (a
                    // forged `TunnelTest` included) merely by naming an id we did
                    // not own; an unknown id is now dropped.
                    if let Ok(gw) = TunnelGatewayMsg::decode(&msg.payload) {
                        let local =
                            handle_tunnel_gateway_ingress(&tunnels, &ctx, gw.tunnel_id, &gw.msg)
                                .await;
                        // The local delivery (a zero-hop build reply) moves to the
                        // control plane like a tunnel-endpoint delivery, so build
                        // bookkeeping never runs in a data lane carrying transit
                        // cells.
                        let own_hash = *ctx.identity().ident_hash();
                        for bytes in local {
                            match self.inbound_lanes().enqueue_local(LocalDelivery {
                                bytes,
                                // The zero-hop reply tunnel is the router's own, so
                                // a reply token that emerged from it counts as
                                // spent.
                                origin: MessageOrigin::ExploratoryTunnel,
                                arrived_via_build: None,
                                lane_key: own_hash,
                                enqueued_at: i2p_metrics::diag::is_enabled(
                                    i2p_metrics::DiagGroup::DispatchLatency,
                                )
                                .then(|| {
                                    (
                                        std::time::Instant::now(),
                                        i2p_metrics::diag::active_epoch(
                                            i2p_metrics::DiagGroup::DispatchLatency,
                                        ),
                                    )
                                }),
                            }) {
                                LaneSend::Queued => {}
                                LaneSend::Dropped { class_total } => {
                                    if class_total % 100 == 1 {
                                        tracing::warn!(
                                            dropped = class_total,
                                            "local delivery lane saturated: gateway message dropped"
                                        );
                                    }
                                }
                                LaneSend::Closed => {
                                    tracing::debug!(
                                        "local delivery lane closed, gateway message dropped"
                                    );
                                }
                            }
                        }
                    }
                    ctx.deliver_inbound(peer_key, msg_id, exp, &msg);
                }
                I2npMessageType::DeliveryStatus => {
                    // This message confirms a token-carrying store we published,
                    // carried in the 12-byte DeliveryStatus wire format.
                    if let Ok(dstat) = i2p_i2np::msg::DeliveryStatusMsg::decode(&msg.payload) {
                        let token = dstat.msg_id;
                        stats
                            .delivery_statuses_received
                            .fetch_add(1, Ordering::Relaxed);
                        // Our RouterInfo publisher waits on this token for its confirmation, so the
                        // acknowledgement is recorded immediately.
                        ctx.record_publish_ack(token);
                        info!(token, peer=?peer_key, "DatabaseStore delivery confirmed");
                    } else {
                        tracing::debug!(
                            peer=?peer_key,
                            len = msg.payload.len(),
                            "DeliveryStatus with invalid payload length dropped"
                        );
                    }
                    ctx.deliver_inbound(peer_key, msg_id, exp, &msg);
                }
                _ => {
                    ctx.deliver_inbound(peer_key, msg_id, exp, &msg);
                }
            }
        }
    }
}

/// Handles a `DatabaseLookup` message by replying with a stored `RouterInfo` or
/// `LeaseSet`, or with a `DatabaseSearchReply` naming the closest peers when no
/// record is held; lookup types are `0x00` normal, `0x04` LeaseSet, `0x08`
/// RouterInfo, and `0x0C` exploratory.
async fn handle_database_lookup(
    netdb: &NetDb,
    tunnels: &TunnelManager,
    floodfill: &FloodfillDb,
    stats: &FloodfillStats,
    ctx: &RouterContext,
    peer_key: &[u8; 32],
    msg: &I2npMessage,
) {
    let Ok(dl) = DatabaseLookup::decode(&msg.payload) else {
        return;
    };
    stats.lookups_received.fetch_add(1, Ordering::Relaxed);
    // Degenerate lookups are dropped outright, for a zero key has no owner in the
    // distributed hash table.
    if dl.key == [0u8; 32] {
        tracing::warn!(peer=?peer_key, "DatabaseLookup with zero key dropped");
        return;
    }
    // Lookup type is encoded in bits 2 and 3 of the flags byte, under the mask
    // `0x0C`.
    const LT_FLAGS_MASK: u8 = 0x0C;
    const LT_NORMAL: u8 = 0x00;
    const LT_LEASESET: u8 = 0x04;
    const LT_ROUTERINFO: u8 = 0x08;
    const LT_EXPLORATORY: u8 = 0x0C;
    let lookup_type = dl.flags & LT_FLAGS_MASK;
    // The exclusion list comes from the wire with a maximum of 512 entries; it is
    // resolved into a set once rather than scanned with a linear `contains` call
    // for every candidate key. The exploratory path once compared every NetDB key,
    // tens of thousands of them, against all 512 entries, roughly 24 million
    // comparisons for a lookup that any peer could send.
    let excluded: std::collections::HashSet<[u8; 32]> =
        dl.excluded_peers.iter().copied().collect();

    if lookup_type == LT_EXPLORATORY {
        // Exploratory lookups are answered with non-floodfill routers close to the
        // key, never with floodfills, so that the asker can discover fresh peers and
        // grow its view of the network.
        if !floodfill.is_floodfill().await {
            tracing::debug!(peer=?peer_key, "exploratory lookup to non-floodfill dropped");
            return;
        }
        let own_hash = *ctx.identity().ident_hash();
        // Exploratory candidates are ranked by the daily routing key rather than the
        // raw key, so selection shifts predictably over each day. Bounded top-k runs
        // directly over the NetDB index without allocating a full-table key Vec.
        let dht_key = i2p_netdb::floodfill::daily_routing_key(&dl.key);
        let peers = netdb
            .closest_non_floodfill(&dht_key, 16, &own_hash, &excluded)
            .await;
        let dsr = DatabaseSearchReply {
            key: dl.key,
            peers,
            from: own_hash,
        };
        let reply = I2npMessage {
            msg_type: I2npMessageType::DatabaseSearchReply,
            payload: dsr.encode(),
        };
        send_lookup_reply(ctx, netdb, tunnels, stats, peer_key, &dl, reply).await;
        stats.lookups_dsr_sent.fetch_add(1, Ordering::Relaxed);
        // A `DatabaseSearchReply` is logged at debug level, for this fires for every
        // exploratory lookup (live89 recorded roughly 230 per minute).
        debug!(peer=?peer_key, cnt=dsr.peers.len(), "sent DatabaseSearchReply (exploratory)");
        // Exploratory lookups are answered **only** with the non-floodfill candidates
        // gathered above, so the handler returns immediately after creating the search
        // reply. Falling through once sent a second, contradictory
        // `DatabaseSearchReply` naming the three closest floodfills for the same key,
        // doubling traffic and derailing the asker's Kademlia walk.
        return;
    }

    // A `0x00` normal lookup tries both stores, while `0x08` examines only the
    // RouterInfo store.
    let mut reply: Option<I2npMessage> = None;
    if matches!(lookup_type, LT_NORMAL | LT_ROUTERINFO) {
        // On a zero-parse fast path, verified wire bytes already held in storage are
        // served directly, without deserializing or evicting active peers from
        // `hot_cache`.
        let hit_wire = match netdb.get_wire_bytes(&dl.key).await {
            Some(wire) => Some(wire.to_vec()),
            None => floodfill.get(&dl.key).await.map(|ri| ri.wire_bytes()),
        };
        if let Some(value) = hit_wire {
            let store = DatabaseStore {
                key: dl.key,
                store_type: i2p_i2np::msg::STORE_TYPE_ROUTER_INFO,
                // The value is the received bytes, so the asker's signature check succeeds;
                // keeping and forwarding the original buffer is what the wire convention
                // requires.
                value,
                ..Default::default()
            };
            reply = Some(I2npMessage {
                msg_type: I2npMessageType::DatabaseStore,
                payload: store.encode(),
            });
            stats.lookups_answered_ri.fetch_add(1, Ordering::Relaxed);
            debug!(peer=?peer_key, "replied with DatabaseStore (RouterInfo)");
        }
    }
    // A `0x04` LeaseSet lookup is answered only by a floodfill, while a normal
    // lookup also consults the LeaseSet store.
    //
    // Only a set that arrived as a **published** store may be handed out. A set
    // learned from a garlic clove, a search answer, or a decrypted inner ELS2 is
    // meant for local use alone, for serving it would reveal which destinations
    // this router's client talks to and would expose the open inner set of an
    // encrypted service.
    if reply.is_none() && matches!(lookup_type, LT_NORMAL | LT_LEASESET) {
        if floodfill.is_floodfill().await {
            if let Some((store_type, value)) = netdb.get_published_leaseset(&dl.key).await {
                let store = DatabaseStore {
                    key: dl.key,
                    store_type,
                    value,
                    ..Default::default()
                };
                reply = Some(I2npMessage {
                    msg_type: I2npMessageType::DatabaseStore,
                    payload: store.encode(),
                });
                stats.lookups_answered_ls.fetch_add(1, Ordering::Relaxed);
                debug!(peer=?peer_key, store_type, "replied with DatabaseStore (LeaseSet)");
            }
        } else if lookup_type == LT_LEASESET {
            tracing::debug!(peer=?peer_key, "explicit LeaseSet lookup to non-floodfill dropped");
            return;
        }
    }

    if let Some(reply) = reply {
        send_lookup_reply(ctx, netdb, tunnels, stats, peer_key, &dl, reply).await;
        return;
    }

    // On a miss, the three closest floodfills are returned, skipping the asker's
    // excluded peers; the same exclusion set is carried through both the primary
    // floodfill selection and the exploratory selection.
    const K: usize = 3;
    let closest_floodfills: Vec<RouterInfo> = crate::flood_select::select_floodfills_avoiding(
        ctx, netdb, &dl.key, K, &excluded,
    )
    .await;
    // DatabaseSearchReply peer entries are RouterHashes, not public keys.
    let mut peers: Vec<[u8; 32]> = closest_floodfills
        .into_iter()
        .map(|ri| *ri.identity.ident_hash())
        .collect();
    if peers.len() < K {
        // The ranked pool was exhausted by exclusions, so the fallback stays within
        // the floodfill subset and never reaches into the whole NetDB. The same
        // local blocklist and Sybil exclusions used by `select_floodfills_avoiding`
        // are applied here, so a single reply never contradicts its own primary
        // selection policy.
        let dht_key = i2p_netdb::floodfill::daily_routing_key(&dl.key);
        let blocked = ctx.blocklist().blocked_hashes();
        let sybil_flagged = ctx.sybil().flagged_snapshot();
        let already: std::collections::HashSet<[u8; 32]> = peers.iter().copied().collect();
        let candidates: Vec<[u8; 32]> = netdb
            .floodfill_hashes()
            .await
            .into_iter()
            .filter(|k| {
                *k != dl.key
                    && !excluded.contains(k)
                    && !blocked.contains(k)
                    && !sybil_flagged.contains(k)
                    && !already.contains(k)
            })
            .collect();
        peers.extend(i2p_netdb::floodfill::find_closest(
            &dht_key,
            &candidates,
            K - peers.len(),
        ));
    }
    let dsr = DatabaseSearchReply {
        key: dl.key,
        peers,
        // The sender RouterHash is appended on the wire, where the receiver reads it as
        // `from`.
        from: *ctx.identity().ident_hash(),
    };
    let reply = I2npMessage {
        msg_type: I2npMessageType::DatabaseSearchReply,
        payload: dsr.encode(),
    };
    send_lookup_reply(ctx, netdb, tunnels, stats, peer_key, &dl, reply).await;
    // Lookup misses are routine floodfill traffic (8.9 thousand in 4.8 hours in
    // live37), so they remain at debug level while carrying the type and key,
    // allowing later analysis to separate RouterInfo demand from LeaseSet
    // demand.
    tracing::debug!(
        peer=?peer_key,
        cnt=dsr.peers.len(),
        ty = lookup_type,
        key = %hex::encode(dl.key),
        "sent DatabaseSearchReply (miss)"
    );
}

/// Decides whether a `dsr` may advance the lease-set walk for its key.
///
/// The sender is taken from the reply's `dsr.from` field but cross-checked
/// against the transport peer whenever that peer is known, for a peer that
/// merely knows the key could otherwise name the floodfill we asked and consume
/// its reply slot. The slot is consumed along the way, so a duplicate from the
/// same floodfill cannot make the walk hop twice.
fn lease_set_reply_is_from_an_asked_floodfill(
    ctx: &RouterContext,
    peer_key: &[u8; 32],
    dsr: &DatabaseSearchReply,
) -> bool {
    if *peer_key != [0u8; 32] && *peer_key != dsr.from {
        return false;
    }
    ctx.take_lease_set_reply(&dsr.key, &dsr.from)
}

/// Handles a `DatabaseSearchReply` by requesting the discovered router hashes
/// that we do not know, or that we know only in stale form, from the replying
/// peer.
///
/// Each request is a `DatabaseLookup` for the router hash; the floodfill answers
/// with a `DatabaseStore` carrying the `RouterInfo`, which is then handled by
/// [`handle_database_store`].
async fn handle_database_search_reply(
    netdb: &NetDb,
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    peer_key: &[u8; 32],
    msg: &I2npMessage,
    origin: MessageOrigin,
) {
    let Ok(dsr) = DatabaseSearchReply::decode(&msg.payload) else {
        return;
    };
    // Only replies to an outstanding request are processed; anything else is
    // unsolicited or late and is ignored, so a replayed reply cannot trigger a
    // storm of lookups.
    if !ctx.router_request_pending(&dsr.key) {
        info!(
            peer=?peer_key, key=%hex::encode(dsr.key),
            kind = ?ctx.router_request_kind(&dsr.key),
            peers = dsr.peers.len(),
            "netdb: unsolicited or late DatabaseSearchReply ignored"
        );
        return;
    }
    // Lease-set requests follow the destination lookup path: on every reply, even an
    // empty one, the lookup hops to the next floodfill, while the discovered peer
    // hashes below are also requested as RouterInfos so later hops can choose
    // them. Router-info requests keep the simpler rule of giving up after an empty
    // reply and three attempts.
    let lease_set_request = ctx.router_request_kind(&dsr.key) == Some(RequestKind::LeaseSet);
    if lease_set_request {
        // Only a floodfill this walk actually asked may move it, and only once. The
        // reply names its sender in `dsr.from`, and without that check a peer that
        // merely knows the key could run the walk through all its floodfills, each
        // hop naming our router to a stranger. A reply that came back through our
        // own reply tunnel carries no sender, so there the pending-request gate is
        // the only check available.
        if let MessageOrigin::DirectPeer(_) = origin {
            if !lease_set_reply_is_from_an_asked_floodfill(ctx, peer_key, &dsr) {
                tracing::debug!(
                    peer=?peer_key,
                    key=%hex::encode(dsr.key),
                    from=%hex::encode(&dsr.from[..6]),
                    "netdb: DatabaseSearchReply from a floodfill this walk did not ask; ignored"
                );
                return;
            }
        }
        // The walk continues in the routing context that opened it: a reply carries
        // only the key, so the pool recorded by the step that asked is what keeps
        // every later hop on the paths the owner allowed. A `None` here would
        // silently restart the walk under the router's own policy.
        let pool = ctx.router_request_pool(&dsr.key);
        let hops = crate::dest::advance_lease_set_lookup(
            ctx,
            tunnels,
            netdb,
            &dsr.key,
            true,
            pool.as_ref(),
        )
        .await;
        if hops > 0 {
            tracing::debug!(
                key=%hex::encode(dsr.key), hops,
                "netdb: lease set lookup hopped to the next floodfill"
            );
        }
    } else if dsr.peers.is_empty() {
        // An empty reply after three or more attempts means the destination cannot be
        // found, so the request is given up.
        if ctx.router_request_attempts(&dsr.key) >= 3 {
            ctx.complete_router_request(&dsr.key);
            info!(
                key=%hex::encode(dsr.key),
                attempts = ctx.router_request_attempts(&dsr.key),
                "netdb: router request gave up (empty reply after 3+ attempts)"
            );
        }
        return;
    }
    // Processed hashes are capped at 16, and each destination is retried at most 5
    // times.
    const MAX_HASHES: usize = 16;
    const STALE_MS: u64 = 3600 * 1000;
    let own_hash = *ctx.identity().ident_hash();
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let mut queued = 0usize;
    // Dedupe and drop our own hash before touching the NetDB, so the freshness test
    // then runs over every remaining hash behind one read lock instead of
    // deep-cloning a `RouterInfo` for each hash.
    let mut candidates: Vec<[u8; 32]> = Vec::with_capacity(MAX_HASHES);
    for hash in dsr.peers.iter().take(MAX_HASHES) {
        // Our own router hash is never requested; the local hash is skipped rather than
        // relying on the exclusion set to catch it.
        if *hash == own_hash || candidates.contains(hash) {
            continue;
        }
        candidates.push(*hash);
    }
    let stale = netdb
        .filter_stale_or_missing(&candidates, STALE_MS, now_ms)
        .await;
    for hash in &stale {
        // Pending-request matching ensures that a hash with a request already in
        // flight, or one fetched recently, is not requested again, and after 5 attempts
        // it is given up on.
        if !ctx.begin_router_request(*hash) {
            continue;
        }
        // Places the send, together with the 360 to 900 millisecond interval before
        // a discovered-router request, in the background pacer rather than in this
        // inbound lane worker. The handler once slept here for each hash, up to 14
        // seconds for one 16-hash reply, freezing a quarter of the router's
        // traffic.
        //
        // A reply that came back through our own tunnel names no sender, its identity
        // being the zero hash, so there is nobody to ask and the reservation is
        // withdrawn instead of parking a request that could never be sent.
        if *peer_key != [0u8; 32] && ctx.request_discovered_router(*hash, *peer_key) {
            queued += 1;
        } else {
            ctx.complete_router_request(hash);
        }
    }
    // Attribution, every processed reply is tagged with the lookup kind and the key
    // it answers, so a log-only measurement can tell a lease-set answer from a
    // router-info answer without guessing (live135 to live137 could not).
    let kind = if lease_set_request {
        "leaseset"
    } else {
        "routerinfo"
    };
    if queued > 0 {
        info!(
            peer=?peer_key,
            count = queued,
            total = dsr.peers.len(),
            kind,
            key = %hex::encode(dsr.key),
            "DatabaseSearchReply processed (requests paced)"
        );
    } else {
        tracing::debug!(
            peer=?peer_key,
            total = dsr.peers.len(),
            kind,
            key = %hex::encode(dsr.key),
            "DatabaseSearchReply: nothing new to request"
        );
    }
}

/// Handles a `DatabaseSearchReply` that arrived **through one of our own
/// inbound tunnels** rather than over a transport session.
///
/// This is the reply leg of a reply-tunnel lookup: the floodfill wraps its answer
/// in a `TunnelGateway` addressed to our inbound tunnel's gateway, so the last hop
/// hands it to us as a local delivery. The arm was once a silent no-op, dismissed
/// as having no peer to re-query, which discarded every such answer; a lease-set
/// walk therefore could never hop on a miss and always ended in the 20-second
/// direct-reply fallback, the symptom measured across live112 to live119, where
/// `stored LeaseSet` stood at 0 and `DatabaseSearchReply processed` likewise stood
/// at 0 over two hours.
///
/// Only the peer identity is missing, because the message names no sender, so the
/// handler is called with the zero hash: profile credit is skipped and the excluded
/// set gains nothing, while the pending-request gate keeps unsolicited or replayed
/// replies harmless just as on the direct path. The tunnel origin also exempts the
/// reply from the asked-floodfill check, since the answer travelled the reply
/// tunnel we requested and its `from` field cannot be tied to a transport peer
/// here.
async fn handle_local_search_reply(
    netdb: &NetDb,
    ctx: &RouterContext,
    tunnels: &TunnelManager,
    msg: &I2npMessage,
    origin: MessageOrigin,
) {
    let Ok(dsr) = DatabaseSearchReply::decode(&msg.payload) else {
        return;
    };
    info!(
        key = %hex::encode(dsr.key),
        peers = dsr.peers.len(),
        age_ms = ctx.request_age_ms(&dsr.key).unwrap_or(0),
        kind = ?ctx.router_request_kind(&dsr.key),
        "DatabaseSearchReply processed via local delivery"
    );
    handle_database_search_reply(netdb, ctx, tunnels, &[0u8; 32], msg, origin).await;
}

/// Asks the sender for a RouterInfo that could not be resolved locally.
///
/// Transit build records name the next hop only by RouterHash; when the NetDB
/// holds no copy the build is dropped, yet the sender routed traffic through
/// that hop and almost always has its RouterInfo. Asking the sender feeds the
/// ordinary `DatabaseStore` path and improves coverage for later builds, and it
/// shares the request registry with the `DatabaseSearchReply` path so retries
/// stay capped at five attempts.
///
/// The return value says whether the lookup reached the transport, because the
/// NetDB refresh task treats a failure to answer as evidence only when
/// something was truly sent.
pub(crate) async fn request_router_info_from(
    ctx: &RouterContext,
    peer_key: &[u8; 32],
    hash: &[u8; 32],
) -> bool {
    if !ctx.begin_router_request(*hash) {
        return false;
    }
    let lookup = I2npMessage {
        msg_type: I2npMessageType::DatabaseLookup,
        payload: DatabaseLookup {
            key: *hash,
            reply_ident: *ctx.identity().ident_hash(),
            flags: 0,
            ..Default::default()
        }
        .encode(),
    };
    let sent = ctx
        .send_i2np_best_effort(peer_key, I2npOutbound::Auto(lookup))
        .await
        .is_ok();
    if sent {
        tracing::debug!(hash = %hex::encode(hash), "netdb: requested missing next-hop RouterInfo");
    }
    sent
}

/// Handles a `DatabaseStore` message by verifying its signature and inserting the
/// `RouterInfo`; a floodfill router additionally forwards token-carrying stores
/// to the closest known floodfills.
#[allow(clippy::too_many_arguments)]
#[cfg_attr(not(test), allow(dead_code))]
async fn handle_database_store(
    netdb: &NetDb,
    floodfill: &FloodfillDb,
    stats: &FloodfillStats,
    ctx: &RouterContext,
    peer_key: &[u8; 32],
    msg: &I2npMessage,
    msg_id: u32,
    exp: u64,
    origin: MessageOrigin,
) {
    handle_database_store_with_flood(
        netdb, floodfill, stats, ctx, peer_key, msg, msg_id, exp, origin, None,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn handle_database_store_with_flood(
    netdb: &NetDb,
    floodfill: &FloodfillDb,
    stats: &FloodfillStats,
    ctx: &RouterContext,
    peer_key: &[u8; 32],
    msg: &I2npMessage,
    msg_id: u32,
    exp: u64,
    origin: MessageOrigin,
    flood_queue: Option<&FloodStoreQueue>,
) {
    if let Ok(ds) = DatabaseStore::decode(&msg.payload) {
        let mut inserted = false;
        // A valid lease set that the NetDB has consumed, whether inserted, replaced, or
        // already held, leaves nothing for the destination layer.
        let mut accepted = false;
        // A zero key cannot own a store entry, since no identity hashes to zero, and
        // the all-ones hash is the protocol's sentinel; both are dropped early.
        if ds.key == [0u8; 32] || ds.key == [0xFFu8; 32] {
            tracing::warn!(peer=?peer_key, "DatabaseStore with invalid key dropped");
            return;
        }
        let own_hash = *ctx.identity().ident_hash();

        // A reply token is confirmed with a DeliveryStatus *before* any admission
        // check, and `0xFFFFFFFF` means the token was already consumed at a tunnel
        // boundary.
        //
        // A token on a message that came out of one of our own tunnels counts as
        // spent, because the tunnel *is* the boundary that sentinel describes.
        // Answering it would send a DeliveryStatus from the router's own address to
        // a peer that chose the destination (`reply_ident`), telling it exactly
        // which router hosts the service.
        if origin.came_from_a_tunnel() && ds.reply_token != 0 {
            tracing::debug!(
                token = ds.reply_token,
                key = ?ds.key,
                ty = ds.store_type,
                "DatabaseStore reply token consumed at the tunnel boundary"
            );
        } else if ds.reply_token != 0 && ds.reply_token != 0xFFFF_FFFF {
            // The rule requires the full 12-byte DeliveryStatus layout,
            // `[msg_id:4][timestamp_ms:8]`, on the wire.
            let now_ms = i2p_i2np::msg::now_ms();
            let dstat = i2p_i2np::msg::DeliveryStatusMsg::new(ds.reply_token, now_ms)
                .to_i2np_message();
            let sent = if ds.reply_tunnel_id == 0 {
                send_direct_reply(ctx, netdb, &ds.reply_ident, peer_key, I2npOutbound::Auto(dstat))
                    .await
            } else {
                // The answer is delivered through the requested tunnel by wrapping
                // it in a `TunnelGateway` for the IBGW; forbids falling back to
                // `peer_key` when `ds.reply_ident` names a different or unknown
                // gateway.
                let exp_ms = now_ms + 60_000;
                let inner = dstat.encode_full(rand::random::<u32>(), exp_ms).to_vec();
                let gw = I2npMessage {
                    msg_type: I2npMessageType::TunnelGateway,
                    payload: i2p_i2np::msg::TunnelGatewayMsg {
                        tunnel_id: ds.reply_tunnel_id,
                        msg: inner,
                    }
                    .encode(),
                };
                send_tunnel_gateway_reply(ctx, netdb, None, &ds.reply_ident, gw)
                    .await
                    .2
            };
            if sent {
                stats.delivery_statuses_sent.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(
                    token = ds.reply_token,
                    reply = ?ds.reply_ident,
                    "sent DeliveryStatus for DatabaseStore"
                );
            }
        }

        // Our own RouterInfo has come back around, so it is dropped; no router stores
        // a record keyed by its own router hash.
        if ds.key == own_hash {
            tracing::debug!(peer=?peer_key, "DatabaseStore for our own hash dropped");
            return;
        }

        // A `RouterInfo` that emerged from a **client** tunnel is dropped, because
        // a client destination publishes lease sets and never RouterInfos; the only
        // sender such a store could serve is one seeking to attribute the entry to
        // some router's NetDB record. Stores arriving through exploratory tunnels
        // or directly remain subject to the ordinary admission rule, which does not
        // inspect the source.
        if ds.store_type == i2p_i2np::msg::STORE_TYPE_ROUTER_INFO
            && matches!(origin, MessageOrigin::ClientTunnel(_))
        {
            stats
                .ri_store_drop_client_tunnel
                .fetch_add(1, Ordering::Relaxed);
            tracing::debug!(
                peer=?peer_key, key=?ds.key,
                "RouterInfo store arrived through a client tunnel; dropped (NDB-03)"
            );
            return;
        }

        // LeaseSet-family records are stored raw, with full signature verification
        // supplied by the client stack that consumes them.
        if ds.store_type != i2p_i2np::msg::STORE_TYPE_ROUTER_INFO {
            // Only a store received directly from the network counts as
            // **published**. One that emerged from one of our own tunnels, whether
            // as the answer to a lookup we sent or as a push through a client
            // tunnel, remains usable locally but must never be handed to an
            // external lookup.
            let published = matches!(origin, MessageOrigin::DirectPeer(_));
            // The counter advances before every gate, because arrival is the only
            // way to tell a floodfill that never answered from an answer this
            // router discarded; `key` names the lookup to which it belongs.
            stats.ls_store_arrived.fetch_add(1, Ordering::Relaxed);
            debug!(
                peer=?peer_key,
                key=?ds.key,
                ty = ds.store_type,
                len = ds.value.len(),
                ?origin,
                token = ds.reply_token,
                "lease-set store arrived"
            );
            let known_type = matches!(
                ds.store_type,
                i2p_i2np::msg::STORE_TYPE_LEASESET
                    | i2p_i2np::msg::STORE_TYPE_STANDARD_LEASESET2
                    | i2p_i2np::msg::STORE_TYPE_ENCRYPTED_LEASESET2
                    | i2p_i2np::msg::STORE_TYPE_META_LEASESET2
            );
            if !known_type {
                stats.ls_store_drop_bad_type.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(peer=?peer_key, ty = ds.store_type, "unknown DatabaseStore type");
                ctx.deliver_inbound(*peer_key, msg_id, exp, msg);
                return;
            }
            let requested = ctx.router_request_kind(&ds.key) == Some(RequestKind::LeaseSet);
            // LeaseSet stores are normally handled by floodfills only, yet the answer to a
            // lookup **this** router is running must be accepted even when the router is
            // not a floodfill; otherwise a normal node could never resolve a name, since
            // every reply would be discarded right here.
            if !floodfill.is_floodfill().await && !requested {
                stats
                    .ls_store_drop_unrequested
                    .fetch_add(1, Ordering::Relaxed);
                info!(
                    peer=?peer_key, key=?ds.key,
                    "not a floodfill: LeaseSet store request ignored"
                );
                ctx.deliver_inbound(*peer_key, msg_id, exp, msg);
                return;
            }
            // An **unsolicited** LeaseSet must arrive directly, and the rule
            // concerns the delivery path rather than the garlic wrapper.
            // Destinations publish by wrapping the store in a router garlic, which
            // always arrives through a transport session; such stores once received
            // a DeliveryStatus and were then silently dropped, so the publisher
            // counted a publication that never happened. A set that emerged from
            // one of our own tunnels is pushed by a router that is not its owner
            // and is dropped instead.
            //
            // Answers to our own lookups are exempt: a floodfill answers such a lookup
            // with the reply-tunnel id set, so the reply arrives through the tunnel we
            // asked for and is kept in the destination's remote set cache.
            if origin.came_from_a_tunnel() && !requested {
                stats.ls_store_drop_tunnel.fetch_add(1, Ordering::Relaxed);
                tracing::debug!(
                    peer=?peer_key, key=?ds.key, ?origin,
                    "unsolicited LeaseSet store arrived through a tunnel; ignored (i2pd)"
                );
                ctx.deliver_inbound(*peer_key, msg_id, exp, msg);
                return;
            }
            let (outcome, ls_freshness_ms) = netdb
                .store_leaseset_from_with_freshness(
                    ds.key,
                    ds.store_type,
                    ds.value.clone(),
                    published,
                )
                .await;
            if outcome.is_valid() {
                // Four outcomes are kept apart: a duplicate is valid but must not
                // look like a store, and only an actual change may be re-flooded.
                stats.ls_store_valid.fetch_add(1, Ordering::Relaxed);
                match outcome {
                    LeaseSetStore::Inserted { .. } => {
                        stats.ls_store_inserted.fetch_add(1, Ordering::Relaxed);
                    }
                    LeaseSetStore::Replaced { .. } => {
                        stats.ls_store_replaced.fetch_add(1, Ordering::Relaxed);
                    }
                    _ => {
                        stats.ls_store_unchanged.fetch_add(1, Ordering::Relaxed);
                    }
                }
                if outcome.is_change() {
                    stats.ls_store_stored.fetch_add(1, Ordering::Relaxed);
                }
                // Per-message chatter stays at debug (live94 produced roughly 150
                // thousand lines in 73 hours), since the stored count is visible
                // through the status endpoint; the raw bytes remain available at
                // debug because comparing a lease set the network accepted with one
                // of our own is the only way to see a field-level difference.
                debug!(
                    peer=?peer_key, key=?ds.key, ty = ds.store_type,
                    len = ds.value.len(), expires_ms = outcome.expires_ms(),
                    changed = outcome.is_change(),
                    ls2 = %hex::encode(&ds.value),
                    "stored LeaseSet from DatabaseStore"
                );
                credit_lookup_answer(ctx, peer_key, &ds.key, RequestKind::LeaseSet).await;
                // The store may answer a streaming connect's lease-set lookup or a background
                // refresh, so parked SYNs are woken and newer LeaseSet2 copies are pushed
                // immediately to hosted destinations already caching `ds.key`.
                if ds.store_type == i2p_i2np::msg::STORE_TYPE_STANDARD_LEASESET2 {
                    ctx.notify_leaseset_stored(&ds.key, &ds.value);
                } else {
                    ctx.notify_leaseset_arrived(&ds.key);
                }
                accepted = true;
            } else {
                stats
                    .ls_store_drop_rejected
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!(
                    peer=?peer_key, key=?ds.key, ty = ds.store_type,
                    len = ds.value.len(),
                    "LeaseSet malformed or expired; skipped"
                );
            }
            // A floodfill forwards new or updated token-carrying stores to the closest
            // floodfills. A token of `0xFFFFFFFF`, already consumed at a tunnel boundary,
            // still floods, since only a non-zero token is required and that value is
            // treated specially only when sending the DeliveryStatus reply. Near midnight
            // the flood also covers tomorrow's routing key. Only an actual change counts
            // as an update, for re-flooding a repeated set would amplify a peer that
            // merely re-sends what we already hold.
            //
            // Only a set received as published may be redistributed, because a
            // private answer must not become a network-wide store simply because
            // its sender attached a token.
            if published
                && outcome.is_change()
                && floodfill.is_floodfill().await
                && ds.reply_token != 0
            {
                // The sending peer is excluded by RouterHash. The transport peer
                // key **is** the RouterHash, while a store that arrived through one
                // of our tunnels carries no peer.
                let mut excluded: Vec<[u8; 32]> = vec![own_hash];
                if *peer_key != [0u8; 32] {
                    excluded.push(*peer_key);
                }
                let and_next_day = minutes_before_midnight() < 10;
                if let Some(queue) = flood_queue {
                    if queue.enqueue(FloodStoreJob {
                        key: ds.key,
                        store: ds.clone(),
                        excluded,
                        and_next_day,
                        is_leaseset: true,
                        freshness_ms: ls_freshness_ms,
                        expires_ms: outcome.expires_ms(),
                    }) == FloodEnqueueOutcome::Dropped
                    {
                        debug!(key=?ds.key, "flood_store queue saturated; LeaseSet re-flood dropped");
                    }
                } else {
                    let sent = flood_store(netdb, ctx, &excluded, &ds, and_next_day).await;
                    if sent > 0 {
                        stats
                            .stores_reflooded
                            .fetch_add(sent as u64, Ordering::Relaxed);
                        info!(key=?ds.key, sent, "flooded LeaseSet store to floodfills");
                    }
                }
            }
            if !accepted {
                ctx.deliver_inbound(*peer_key, msg_id, exp, msg);
            }
            return;
        }
        if let Ok(ri) = RouterInfo::deserialize(&ds.value) {
            // The `DatabaseStore` key must equal the RouterHash of its payload;
            // without this check a peer could name *any* hash and have us erase
            // that entry.
            let stored_hash = *ri.identity.ident_hash();
            if ds.key != stored_hash {
                tracing::warn!(
                    peer=?peer_key,
                    key=?ds.key,
                    actual=?stored_hash,
                    "DatabaseStore key does not match the RouterInfo hash"
                );
                return;
            }
            // Structurally invalid RouterInfos, lacking valid addresses or a version,
            // naming the wrong netId, or arriving from the future, are rejected, and an
            // existing entry is erased when an update turns out invalid.
            let now_ms = i2p_i2np::msg::now_ms();
            let router_hash = stored_hash;
            let from_future = now_ms + NETDB_FROM_FUTURE_THRESHOLD_MS < ri.timestamp;
            // The sender's session and profile key is its RouterHash, which is also
            // the NetDB entry key.
            //
            // Only the stored timestamp is needed here, so the whole `RouterInfo`
            // is no longer deep-cloned before the verdict.
            let old_ts = netdb.router_timestamp(&router_hash).await;
            // The freshness comparison runs before the payload is parsed and
            // verified, so a peer replaying an old RouterInfo costs only one
            // timestamp compare rather than a signature verification on every
            // repeat.
            let newer = old_ts.map(|old| ri.timestamp > old).unwrap_or(true);
            if !newer {
                // Per-message chatter (live89 recorded roughly 165 per minute) stays at debug
                // level.
                debug!(
                    peer=?peer_key, key=?ds.key,
                    stored_ts = old_ts,
                    new_ts = ri.timestamp,
                    "RouterInfo not newer; skipping verification and insert"
                );
            } else if let Some(verified) = verify_router_info_offload(ri).await {
                let ri = verified.get();
                let ri_timestamp = ri.timestamp;
                if ctx.blocklist().is_router_blocked(ri) {
                    debug!(
                        peer=?peer_key,
                        key=?router_hash,
                        "RouterInfo rejected by blocklist"
                    );
                    return;
                }
                let structural_ok = router_info_admissible(ri, now_ms);
                // A new RouterInfo older than 27 hours is rejected unless this router has only
                // just started, when old copies are kept for the first minute to bootstrap the
                // view.
                let too_old = old_ts.is_none()
                    && now_ms.saturating_sub(ri.timestamp) > NETDB_MAX_EXPIRATION_TIMEOUT_MS
                    && ctx.uptime_ms() >= NETDB_CHECK_FOR_EXPIRATION_UPTIME_MS / 10;
                // A floodfill whose profile is unreachable is not an admission candidate.
                let floodfill_profile_bad = old_ts.is_none()
                    && ri.is_floodfill()
                    && ctx.profiles().is_unreachable(&router_hash).await;
                if !structural_ok || too_old || floodfill_profile_bad {
                    info!(
                        peer=?peer_key, key=?ds.key, from_future, too_old,
                        floodfill_profile_bad,
                        valid_addresses = ri.has_valid_addresses(),
                        "RouterInfo rejected by AddRouterInfo admission gates"
                    );
                    if !structural_ok && old_ts.map(|old| old < ri.timestamp).unwrap_or(false) {
                        // A newer update that turns out invalid erases the existing
                        // entry, which the floodfill table then resynchronizes from
                        // the NetDB on its next maintenance pass. The entry erased
                        // is the payload's own hash, never the key the peer chose.
                        netdb.remove(&stored_hash).await;
                        info!(key=?stored_hash, "existing RouterInfo erased after an invalid update");
                    }
                } else {
                    let new_ts = ri.timestamp;
                    // The NetDB verdict decides whether this was a store; the old
                    // code set `inserted = true` from its own timestamp compare and
                    // re-flooded even when the table rejected the write under the
                    // lock.
                    let outcome = floodfill.store(verified).await;
                    inserted = outcome.is_change();
                    // Per-message chatter stays at debug, since live94 produced roughly 478
                    // thousand lines in 73 hours, one for each RouterInfo refresh pushed by a
                    // peer.
                    debug!(
                        peer=?peer_key, key=?ds.key, old_ts,
                        new_ts,
                        ?outcome,
                        "RouterInfo store processed"
                    );
                    if outcome.is_valid() {
                        // Once validated and admitted, the record credits the peer
                        // if it answers a lookup we had outstanding.
                        credit_lookup_answer(ctx, peer_key, &ds.key, RequestKind::RouterInfo)
                            .await;
                    }
                }
                if inserted {
                    stats.ri_stored.fetch_add(1, Ordering::Relaxed);
                    // Fresh RouterInfo may carry new dialable addresses; clear
                    // any soft `no_candidate` / `BudgetCancelled` transit backoff.
                    ctx.clear_dial_soft_backoff(&ds.key);
                    // The requested RouterInfo has arrived, so the outstanding request is
                    // completed.
                    ctx.complete_router_request(&ds.key);
                }
                // A floodfill forwards new or updated token-carrying stores to the closest
                // floodfills; only updates are flooded, a token of `0xFFFFFFFF` still qualifies,
                // and near midnight the window also covers tomorrow's routing key.
                if inserted && floodfill.is_floodfill().await && ds.reply_token != 0 {
                    // The sending peer is excluded by RouterHash, just as in the
                    // LeaseSet branch above.
                    let mut excluded: Vec<[u8; 32]> = vec![own_hash];
                    if *peer_key != [0u8; 32] {
                        excluded.push(*peer_key);
                    }
                    let and_next_day = minutes_before_midnight() < 45;
                    if let Some(queue) = flood_queue {
                        if queue.enqueue(FloodStoreJob {
                            key: ds.key,
                            store: ds.clone(),
                            excluded,
                            and_next_day,
                            is_leaseset: false,
                            freshness_ms: ri_timestamp,
                            expires_ms: None,
                        }) == FloodEnqueueOutcome::Dropped
                        {
                            debug!(key=?ds.key, "flood_store queue saturated; RouterInfo re-flood dropped");
                        }
                    } else {
                        let sent = flood_store(netdb, ctx, &excluded, &ds, and_next_day).await;
                        if sent > 0 {
                            stats
                                .stores_reflooded
                                .fetch_add(sent as u64, Ordering::Relaxed);
                            info!(key=?ds.key, sent, "flooded DatabaseStore to floodfills");
                        }
                    }
                }
            } else {
                // The check itself logs a rate-limited warning, while per-message
                // detail remains at debug.
                debug!(peer=?peer_key, key=?ds.key, "RouterInfo signature invalid");
            }
        }
        if !inserted {
            // Transport-internal RouterInfo wraps, such as SSU2 SessionConfirmed
            // and data-phase blocks, carry msg_id 0 and exp 0; nothing downstream
            // consumes a RouterInfo store, so the inbound handoff is skipped here,
            // sparing a stream of expired-message log lines (6.5 thousand of 6.65
            // thousand such lines in the live39 window were these wraps).
            if msg_id != 0 || exp != 0 {
                ctx.deliver_inbound(*peer_key, msg_id, exp, msg);
            }
        }
    } else {
        ctx.deliver_inbound(*peer_key, msg_id, exp, msg);
    }
}

/// Credits a peer's lookup-success EWMA for a `DatabaseStore` that both
/// validated and answers a lookup we have outstanding.
///
/// The old code credited every store from a non-zero peer before the payload was
/// even checked, so a floodfill that merely pushed a periodic RouterInfo refresh,
/// or garbage that failed the signature gate, looked like a reliable lookup server.
/// Only the answer to a request actually made earns credit, which
/// `router_request_pending` together with the request kind now reproduces.
///
/// A store delivered through one of our own inbound tunnels carries no peer at
/// all, since `dispatch_local_i2np` passes the zero hash; crediting it would
/// create an all-zero profile that no real router owns.
async fn credit_lookup_answer(
    ctx: &RouterContext,
    peer_key: &[u8; 32],
    key: &[u8; 32],
    kind: RequestKind,
) {
    if *peer_key == [0u8; 32] || !ctx.router_request_pending(key) {
        return;
    }
    if ctx.router_request_kind(key) == Some(kind) {
        ctx.profiles().record_lookup(peer_key, true).await;
    }
}

/// Returns the number of minutes remaining until UTC midnight, the complement of
/// the minutes-since-epoch count used for daily routing keys.
fn minutes_before_midnight() -> u64 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    24 * 60 - (secs / 60) % (24 * 60)
}

/// Floods a store to the 3 closest floodfills for its key under today's routing
/// key and, when `and_next_day` is true, to 2 more chosen under tomorrow's
/// routing key. The forwarded store carries a cleared reply token.
async fn flood_store(
    netdb: &NetDb,
    ctx: &RouterContext,
    excluded: &[[u8; 32]],
    store: &DatabaseStore,
    and_next_day: bool,
) -> usize {
    let mut fwd = store.clone();
    fwd.reply_token = 0;
    fwd.reply_tunnel_id = 0;
    fwd.reply_ident = [0u8; 32];
    let fwd_msg = I2npMessage {
        msg_type: I2npMessageType::DatabaseStore,
        payload: fwd.encode(),
    };
    let mut used: Vec<[u8; 32]> = Vec::new();
    let mut sent = 0usize;
    for target in netdb
        .closest_floodfills(&store.key, STORE_FLOOD_COUNT + excluded.len())
        .await
    {
        // One key serves distance, exclusion, and the transport session: the
        // floodfill's RouterHash.
        let target_hash = *target.identity.ident_hash();
        if excluded.contains(&target_hash) || used.contains(&target_hash) {
            continue;
        }
        if ctx
            .send_i2np(&target_hash, I2npOutbound::Auto(fwd_msg.clone()))
            .await
            .is_ok()
        {
            used.push(target_hash);
            sent += 1;
        }
        if sent >= STORE_FLOOD_COUNT {
            break;
        }
    }
    if and_next_day {
        let key = i2p_netdb::floodfill::next_day_routing_key(&store.key);
        let mut next_sent = 0usize;
        for target in netdb
            .closest_floodfills_for_key(&key, STORE_FLOOD_COUNT + excluded.len())
            .await
        {
            let target_hash = *target.identity.ident_hash();
            if excluded.contains(&target_hash) || used.contains(&target_hash) {
                continue;
            }
            if ctx
                .send_i2np(&target_hash, I2npOutbound::Auto(fwd_msg.clone()))
                .await
                .is_ok()
            {
                used.push(target_hash);
                next_sent += 1;
            }
            if next_sent >= 2 {
                break;
            }
        }
        sent += next_sent;
    }
    sent
}

/// Supplies the expiration for a message forwarded on behalf of a transit
/// build.
///
/// A build message that arrived with `exp == 0`, whether from an older peer or a
/// transport-internal wrap that published none, must not be forwarded as such: the
/// next NTCP2 hop would write the zero into its header and the receiving decoder
/// would drop the message as expired.
fn forwarded_expiration(exp: u64) -> u64 {
    if exp == 0 {
        i2p_i2np::msg::default_expiration()
    } else {
        exp
    }
}

/// The worst-case wire size of the message a transit hop relays for a long-record
/// build with `records` records is used to probe forward-queue room before the
/// tunnel is registered. Records are 528 bytes and 1..=8 per the specification,
/// while the slack covers the reply byte, the `TunnelGateway` wrap, and the I2NP
/// headers.
fn tunnel_build_relay_probe_bytes(records: usize) -> usize {
    1 + records * 528 + 1 + 6 + 16 + 64
}

/// The rule takes the probe size from [`tunnel_build_relay_probe_bytes`] for a
/// short ECIES-X25519 build; the larger slack covers the tag garlic added at the
/// endpoint.
fn short_build_relay_probe_bytes(records: usize) -> usize {
    1 + records * i2p_i2np::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE + 128 + 6 + 16 + 64
}

/// Handles a `VariableTunnelBuild` message carrying STANDARD I2P build records:
/// our record is decrypted, the transit tunnel created, our record replaced by
/// the response, and the onion re-encrypted before it is forwarded or, at an
/// endpoint, returned through a `TunnelGateway`. A message that answers one of
/// our own pending inbound builds is dispatched as that reply first.
///
/// The return value holds I2NP messages produced for LOCAL delivery. The endpoint's
/// reply route may be this router itself, in which case the message loops back into
/// the local handler requires; a zero-hop reply tunnel therefore yields the reply
/// here for `handle_tunnel_build_reply`.
///
/// The companion admission helper prepares a transit hop's Proposal 168 context
/// from the decoded build options, live throughput, and the effective router
/// bandwidth share reconciled with the published `bandwidth_class` in
/// [`crate::context::effective_prop168_share_kbps`]. The final reservation
/// check (`m <= share - max(used, reserved)`) and its commitment happen
/// atomically inside [`TunnelManager::register_transit_with_prop168`],
/// preventing concurrent multi-core build workers from overbooking
/// `share_kbps`.
fn prepare_prop168_transit(
    ctx: &RouterContext,
    req: Result<TunnelBandwidthRequest, &'static str>,
) -> Result<Option<crate::tunnel::Prop168TransitAdmission>, &'static str> {
    let req = req?;
    if req.is_empty() {
        return Ok(None);
    }
    let share_kbps = crate::context::effective_prop168_share_kbps(ctx);
    let used_in = ctx.bandwidth().inbound().speed_history().current_bps() / 1024;
    let used_out = ctx.bandwidth().outbound().speed_history().current_bps() / 1024;
    let used_kbps = used_in.max(used_out).min(u32::MAX as u64) as u32;
    Ok(Some(crate::tunnel::Prop168TransitAdmission {
        request: req,
        share_kbps,
        used_kbps,
    }))
}

#[allow(clippy::too_many_arguments)] // This is protocol plumbing that keeps a one-for-one correspondence with the protocol call it implements.
async fn handle_tunnel_build(
    ctx: &RouterContext,
    netdb: &NetDb,
    tunnels: &TunnelManager,
    peer_key: &[u8; 32],
    msg: &I2npMessage,
    msg_id: u32,
    exp: u64,
    static_sk: &x25519_dalek::StaticSecret,
) -> Vec<Vec<u8>> {
    handle_tunnel_build_with_origin(
        ctx,
        netdb,
        tunnels,
        Some(peer_key),
        msg,
        msg_id,
        exp,
        static_sk,
    )
    .await
}

#[allow(clippy::too_many_arguments)] // The wrapper stays deliberately thin, preserving a one-for-one correspondence with the protocol operation it exposes.
async fn handle_tunnel_build_with_origin(
    ctx: &RouterContext,
    netdb: &NetDb,
    tunnels: &TunnelManager,
    from_peer: Option<&[u8; 32]>,
    msg: &I2npMessage,
    msg_id: u32,
    exp: u64,
    static_sk: &x25519_dalek::StaticSecret,
) -> Vec<Vec<u8>> {
    let zero_peer = [0u8; 32];
    let peer_key = from_peer.unwrap_or(&zero_peer);
    let exp = forwarded_expiration(exp);
    if !matches!(msg.msg_type, I2npMessageType::VariableTunnelBuild) {
        // Fixed 8-record builds are legacy; peers now use the variable form.
        return Vec::new();
    }
    let Ok(tb) = VariableTunnelBuildMsg::decode(&msg.payload) else {
        return Vec::new();
    };
    // The message id is looked up among OUR pending inbound builds first, and only
    // a message that is not such a reply continues to the transit path. This must
    // happen before the record scan below, because an inbound build with 1 to 7
    // hops carries a phony record prefixed with our own hash: the scan would find
    // "our record", fail to decrypt the random filler, and return early, so the
    // reply would never reach the pending build.
    let (consumed, promoted) = tunnels
        .handle_forwarded_inbound_reply(msg_id, &tb.records, ctx.profiles())
        .await;
    tunnels.spawn_client_probe(ctx, promoted);
    if consumed {
        info!(peer=?peer_key, id = msg_id, "TunnelBuild: inbound build reply processed");
        return Vec::new();
    }
    let mut records: Vec<[u8; 528]> = tb.records.iter().map(|r| r.0).collect();
    let num = records.len();
    let own_hash = *ctx.identity().ident_hash();
    // Under the congestion policy, at or above FULL every build is rejected with
    // retCode 30, while between MEDIUM and FULL rejection is probabilistic. The
    // forward queue's fill counts as well, since a queue already dropping cells
    // must throttle new transit builds even when few transit tunnels are
    // registered.
    let (forward_items, _) = tunnels.forward_queue_level();
    let level = effective_congestion_level(
        tunnels.transit_count().await,
        ctx.config().max_transit_tunnels,
        forward_items,
        FORWARD_QUEUE_MAX_TOTAL,
    )
    .max(u32::from(ctx.session_pool_congestion_pct()));
    let congestion = congestion_rejects(level, rand::random::<u32>());
    tracing::debug!(
        target: "ntcp2::wire",
        num_records = num,
        own_hash_prefix = %hex::encode(&own_hash[..16]),
        "inbound VariableTunnelBuild"
    );
    tracing::trace!(
        target: "ntcp2::wire",
        payload = %hex::encode(&msg.payload),
        "inbound VariableTunnelBuild full hex"
    );

    for i in 0..num {
        if records[i][..16] != own_hash[..16] {
            continue;
        }
        // The rule requires the per-peer rate limit to be enforced before any
        // X25519 record decryption, so a peer cannot force unbounded Diffie-Hellman
        // work.
        if !tunnels.allow_transit_build(peer_key) {
            tracing::debug!(
                peer=?peer_key,
                hop_index = i,
                "TunnelBuild: per-peer transit build rate limit exceeded, dropped"
            );
            return Vec::new();
        }
        debug!(peer=?peer_key, hop_index = i, "TunnelBuild: our record");
        // Offloads X25519 and Noise_N build-record decryption from Tokio async
        // worker threads, and `StaticSecret` implements `ZeroizeOnDrop` so the
        // secret clears itself when dropped.
        let rec_copy = records[i];
        let sk_copy = static_sk.clone();
        let decrypted = crate::context::run_crypto_blocking_class(
            crate::context::CryptoClass::Transit,
            move || decrypt_request_record(&rec_copy, &sk_copy),
        )
        .await;
        let Some((clear, state)) = decrypted else {
            tracing::warn!(peer=?peer_key, hop_index = i, "TunnelBuild: record decrypt failed");
            return Vec::new();
        };
        // The specification replay filter receives the record's 32-byte AES-256 reply
        // key, and a duplicate marks a replayed build request that receives no reply.
        if tunnels.build_reply_key_is_replay(&clear.reply_key).await {
            tracing::warn!(
                peer=?peer_key,
                hop_index = i,
                key = %hex::encode(&clear.reply_key[..8]),
                "TunnelBuild: duplicate reply key (replay), dropped"
            );
            return Vec::new();
        }
        // The 528-byte ECIES record also carries `request_time` in minutes, so a
        // stale or replayed build request is bounded by the same 8-minute limit.
        if !build_request_time_ok(
            i2p_i2np::msg::now_ms() / 1000,
            clear.request_time_minutes as u64 * 60,
            BUILD_MAX_AGE_ECIES_SECS,
        ) {
            tracing::warn!(
                peer=?peer_key,
                request_time = clear.request_time_minutes,
                "TunnelBuild: build request too old (or too far in the future), dropped"
            );
            return Vec::new();
        }
        // The rule forbids a single hop from being both gateway and endpoint
        // (`flags & 0xC0 == 0xC0`).
        if clear.is_gateway() && clear.is_endpoint() {
            tracing::warn!(
                peer=?peer_key,
                flags = clear.flags,
                "TunnelBuild: invalid flags (both gateway and endpoint), dropped"
            );
            return Vec::new();
        }
        // The sanity check requires that the next ident not be ours while we are not
        // the endpoint.
        //
        // The rule gives every refusal below the single code 30
        // (`BUILD_RET_REJECTED`), matching the published convention. Individual
        // reasons are distinguished locally in the log for diagnostics, while the
        // creator only needs to know that the hop declined.
        let mut ret = BUILD_RET_SUCCESS;
        if ctx.is_shutdown_requested() {
            tracing::debug!(peer=?peer_key, hop_index = i, "TunnelBuild: shutting down, rejecting");
            ret = BUILD_RET_REJECTED;
        }
        if clear.tunnel_id == 0 || (!clear.is_endpoint() && clear.next_tunnel_id == 0) {
            tracing::warn!(
                peer=?peer_key,
                tid = clear.tunnel_id,
                next_tid = clear.next_tunnel_id,
                "TunnelBuild: reserved tunnel_id 0, rejecting"
            );
            ret = BUILD_RET_REJECTED;
        }
        if congestion {
            tracing::debug!(peer=?peer_key, hop_index = i, level, "TunnelBuild: congestion reject");
            ret = BUILD_RET_REJECTED;
        }
        if !clear.is_endpoint() && clear.next_ident == own_hash {
            tracing::warn!(peer=?peer_key, "TunnelBuild: next ident is ours");
            ret = BUILD_RET_REJECTED;
        }
        // The next hop and reply route are resolved strictly by ident hash, with no
        // transport-peer fallback: an unresolvable ident means the message or reply
        // is dropped, never sent to the previous hop. A zero-parse existence check
        // avoids RouterInfo deserialization and `HotRouterCache` pollution for
        // every transit build.
        let next_peer_pk = netdb
            .contains_router(&clear.next_ident)
            .await
            .then_some(clear.next_ident);
        if !clear.is_endpoint() && next_peer_pk.is_none() {
            // The forward path logs the drop together with the ident, so this reject reason
            // alone does not deserve a second warning for each message (live94 recorded
            // two lines per event).
            tracing::debug!(peer=?peer_key, "TunnelBuild: next hop unknown");
            // As in the short-build handler, the sender is asked for the missing
            // RouterInfo; without it this transit position is lost, and the request costs
            // one DatabaseLookup instead of a whole rebuild. The 2026-11-29 soak showed
            // why the symmetry matters: the short handler recovered the entry, while the
            // long handler did not.
            if let Some(sender) = from_peer {
                request_router_info_from(ctx, sender, &clear.next_ident).await;
            }
            tunnels
                .note_transit_reject(crate::tunnel::TransitReject::NextHopUnknown)
                .await;
            ret = BUILD_RET_REJECTED;
        }
        // A transit tunnel whose next hop is a duplicated router is declined with
        // retCode 30, while the endpoint hop is always accepted because it belongs to
        // the creator's own lease.
        if ret == BUILD_RET_SUCCESS && !clear.is_endpoint() {
            if let Some(pk) = next_peer_pk {
                if ctx.profiles().is_duplicated(&pk).await {
                    tracing::debug!(peer=?pk, hop_index = i, "TunnelBuild: next hop is duplicated, rejecting");
                    ret = BUILD_RET_REJECTED;
                }
            }
        }
        // Before registration the relay must have a path: either a live session to
        // the next hop or reply route now, or a reachable peer with room in both
        // the forward queue and the isolated transit dial queue. Registering first
        // for an unreachable next hop would leave a 10-minute ghost tunnel holding
        // its Proposal 168 bandwidth reservation (`m`).
        let mut skip_unreachable_relay = false;
        if ret == BUILD_RET_SUCCESS && clear.next_ident != own_hash {
            match next_peer_pk {
                Some(dest) => {
                    if !ctx.has_session(&dest).await {
                        let soft_backed_off = ctx.is_transit_dial_backed_off(&dest);
                        let unreachable = if soft_backed_off {
                            false
                        } else {
                            ctx.profiles().is_unreachable(&dest).await
                        };
                        // Re-check live session after awaiting the profile lock.
                        if !ctx.has_session(&dest).await {
                            if soft_backed_off || unreachable {
                                tracing::debug!(
                                    peer=?peer_key,
                                    hop_index = i,
                                    soft_backed_off,
                                    unreachable,
                                    "TunnelBuild: next hop in dial backoff (no session), rejecting before registration"
                                );
                                ret = BUILD_RET_REJECTED;
                                skip_unreachable_relay = true;
                            } else if !tunnels
                                .forward_can_accept(&dest, tunnel_build_relay_probe_bytes(num))
                                || !ctx.transit_pending_has_capacity(&dest)
                            {
                                tracing::debug!(
                                    peer=?peer_key,
                                    hop_index = i,
                                    "TunnelBuild: next hop unreachable (no session, no transit dial room), rejecting"
                                );
                                ret = BUILD_RET_REJECTED;
                            }
                        }
                    }
                }
                None => {
                    // A transit hop with an unknown next hop was rejected above, and an endpoint
                    // whose reply route does not resolve must not register a tunnel whose reply
                    // would be dropped.
                    tracing::debug!(
                        peer=?peer_key,
                        hop_index = i,
                        "TunnelBuild: reply route unknown, rejecting before registration"
                    );
                    ret = BUILD_RET_REJECTED;
                }
            }
        }
        let mut prop168_admission = None;
        if ret == BUILD_RET_SUCCESS {
            match prepare_prop168_transit(ctx, clear.bandwidth_request()) {
                Ok(adm) => prop168_admission = adm,
                Err(_) => {
                    tracing::debug!(
                        peer=?peer_key,
                        hop_index = i,
                        bw = ?clear.bandwidth,
                        invalid = clear.options_invalid,
                        "TunnelBuild: Proposal 168 bandwidth options invalid"
                    );
                    ret = BUILD_RET_REJECTED;
                }
            }
        }
        let mut prop168_avail_bw: Option<u32> = None;
        let mut registered_gen: Option<u64> = None;
        if ret == BUILD_RET_SUCCESS {
            match tunnels
                .register_transit_with_prop168_gen(
                    clear.tunnel_id,
                    if clear.is_gateway() {
                        None
                    } else {
                        from_peer.copied()
                    },
                    next_peer_pk.unwrap_or(own_hash),
                    clear.next_tunnel_id,
                    clear.layer_key,
                    clear.iv_key,
                    clear.is_gateway(),
                    clear.is_endpoint(),
                    prop168_admission,
                )
                .await
            {
                Ok((avail, gen)) => {
                    prop168_avail_bw = avail;
                    registered_gen = Some(gen);
                }
                Err(()) => {
                    tracing::debug!(
                        peer=?peer_key,
                        tid = clear.tunnel_id,
                        bw = ?clear.bandwidth,
                        "TunnelBuild: transit registration/Proposal 168 check rejected"
                    );
                    ret = BUILD_RET_REJECTED;
                }
            }
        }
        // Our record is replaced with the response and the onion re-encrypted AFTER
        // `register_transit` finalizes `ret`, so a duplicate tunnel id places
        // `BUILD_RET_REJECTED` (30) on the wire rather than 0.
        create_build_response_with_options(
            &mut records,
            num,
            i,
            &state,
            &clear.reply_key,
            &clear.reply_iv,
            ret,
            (ret == BUILD_RET_SUCCESS).then_some(prop168_avail_bw).flatten(),
        );
        let reply_records: Vec<TunnelBuildRecord> =
            records.iter().map(|r| TunnelBuildRecord(*r)).collect();
        if clear.is_endpoint() {
            // The reply is sent to the creator through a `TunnelGateway`.
            let inner = I2npMessage {
                msg_type: I2npMessageType::VariableTunnelBuildReply,
                payload: VariableTunnelBuildReplyMsg {
                    records: reply_records,
                }
                .encode(),
            }
            .encode_full(clear.send_msg_id, exp)
            .to_vec();
            if clear.next_ident == own_hash {
                // When the reply route is this router, sending to our own key would
                // find no transport session and drop the message. The message is
                // injected into our local handler instead, so a zero-hop reply
                // tunnel yields the reply as a local delivery which the caller
                // dispatches into `handle_tunnel_build_reply`.
                let (handled, local) = tunnels
                    .process_transit_gateway(ctx, clear.next_tunnel_id, &inner)
                    .await;
                if handled {
                    info!(
                        peer=?peer_key,
                        ret,
                        tid = clear.next_tunnel_id,
                        "TunnelBuild: reply injected into a local tunnel"
                    );
                } else {
                    tunnels.note_unknown_tunnel_gateway().await;
                    tracing::debug!(
                        peer=?peer_key,
                        ret,
                        tid = clear.next_tunnel_id,
                        "TunnelBuild: local reply tunnel not found, dropping"
                    );
                }
                return local;
            }
            let gw = I2npMessage {
                msg_type: I2npMessageType::TunnelGateway,
                payload: TunnelGatewayMsg {
                    tunnel_id: clear.next_tunnel_id,
                    msg: inner,
                }
                .encode(),
            };
            let Some(dest) = next_peer_pk else {
                tracing::warn!(
                    peer=?peer_key,
                    ident=%hex::encode(&clear.next_ident[..8]),
                    "TunnelBuild: reply route unknown, dropping"
                );
                request_router_info_from(ctx, peer_key, &clear.next_ident).await;
                tunnels
                    .note_transit_reject(crate::tunnel::TransitReject::ReplyRouteUnknown)
                    .await;
                return Vec::new();
            };
            if skip_unreachable_relay {
                return Vec::new();
            }
            // The relay travels through the forward queue (`BuildRelay`) rather
            // than a blocking inline send on the Control lane; a missing session
            // dials and queues in the isolated transit dial queue. An accepted
            // tunnel binds an RAII rollback guard to `(tunnel_id, generation)` so
            // any drop/expiry releases the tunnel and its Proposal 168 bandwidth.
            let outbound = I2npOutbound::Forced {
                msg: gw,
                msg_id: clear.send_msg_id,
                exp,
            };
            let outcome = if let Some(gen) = registered_gen {
                tunnels.enqueue_transit_build_registered(ctx, dest, outbound, clear.tunnel_id, gen)
            } else {
                tunnels.enqueue_transit_build(ctx, dest, outbound)
            };
            if outcome == ForwardOutcome::Full {
                tracing::warn!(
                    peer=?peer_key,
                    tid = clear.tunnel_id,
                    "TunnelBuild: forward queue full, reply relay dropped"
                );
            }
            info!(peer=?peer_key, ret, "TunnelBuild: endpoint, reply sent via TunnelGateway");
        } else {
            // The build message is forwarded to the next hop, carrying the re-encrypted
            // onion onward.
            let fwd = I2npMessage {
                msg_type: I2npMessageType::VariableTunnelBuild,
                payload: VariableTunnelBuildMsg {
                    records: reply_records,
                }
                .encode(),
            };
            let Some(dest) = next_peer_pk else {
                tracing::warn!(
                    peer=?peer_key,
                    ident=%hex::encode(&clear.next_ident[..8]),
                    "TunnelBuild: next hop unknown, dropping"
                );
                request_router_info_from(ctx, peer_key, &clear.next_ident).await;
                return Vec::new();
            };
            if skip_unreachable_relay {
                return Vec::new();
            }
            // As in the endpoint branch, an accepted build binds an RAII rollback
            // guard so any forward-queue or dial-queue loss releases the tunnel
            // and its Proposal 168 bandwidth reservation.
            let outbound = I2npOutbound::Forced {
                msg: fwd,
                msg_id: clear.send_msg_id,
                exp,
            };
            let outcome = if let Some(gen) = registered_gen {
                tunnels.enqueue_transit_build_registered(ctx, dest, outbound, clear.tunnel_id, gen)
            } else {
                tunnels.enqueue_transit_build(ctx, dest, outbound)
            };
            if outcome == ForwardOutcome::Full {
                tracing::warn!(
                    peer=?peer_key,
                    tid = clear.tunnel_id,
                    "TunnelBuild: forward queue full, build relay dropped"
                );
            }
            debug!(peer=?peer_key, ret, "TunnelBuild: forwarded to next hop");
        }
        return Vec::new();
    }
    // No record belongs to us, and the id and payload matched no pending inbound
    // build either, so this is a foreign transit build not meant for this router.
    let pi = tunnels.pending_inbound_ids().await;
    info!(
        peer=?peer_key,
        id = msg_id,
        pending_inbound = ?pi,
        "TunnelBuild: not our hop"
    );
    Vec::new()
}

/// Handles a `ShortTunnelBuild` message, type 25, whose ECIES-X25519 records
/// are 218 bytes long.
///
/// Our record is decrypted, the layer and reply keys derived from the ECIES
/// handshake, the transit tunnel created, and our reply layer applied over all
/// records; the message is then forwarded to the next hop for a transit
/// position or, at an endpoint, the `ShortTunnelBuildReply` is wrapped in a tag
/// garlic and sent through a `TunnelGateway` to the reply route.
///
/// The return value contains I2NP messages produced for LOCAL delivery: the
/// endpoint's zero-hop reply injection surfaces as a local message that the caller
/// must pass to `dispatch_local_i2np`, since dropping it left such replies
/// unprocessed.
#[allow(clippy::too_many_arguments)] // Protocol plumbing that mirrors the specified operation one for one.
/// This constant sets the maximum age of a build request. Both the 218-byte
/// `ShortTunnelBuild` record and the 528-byte ECIES `TunnelBuild` record carry
/// `request_time` in **minutes**, specifically at bytes 156 to 159 as minutes
/// since the epoch rounded down, and the 8-minute limit applies to both forms.
const BUILD_MAX_AGE_ECIES_SECS: u64 = 8 * 60;

/// A build request's clock may lie at most five minutes in the future.
const BUILD_MAX_FUTURE_SECS: u64 = 5 * 60;

/// Decides whether a build request's `request_time` is recent enough to act
/// upon.
///
/// The replay filter remembers only two hourly buckets, so a captured build
/// request can be replayed after the bucket holding its reply key has rotated
/// away and would otherwise register transit tunnels again. The request's age
/// is therefore bounded in both directions, by the maximum age and the maximum
/// future skew. `request_secs` is the request time converted to seconds, and
/// because our ECIES records, plain and short alike, store minutes, callers
/// pass `request_time_minutes * 60`.
fn build_request_time_ok(now_secs: u64, request_secs: u64, max_age_secs: u64) -> bool {
    let now = now_secs as i64;
    let requested = request_secs as i64;
    let age = now - requested;
    age <= max_age_secs as i64 && age >= -(BUILD_MAX_FUTURE_SECS as i64)
}

#[allow(clippy::too_many_arguments)] // A thin protocol-plumbing wrapper that preserves the one-to-one shape of the operation.
async fn handle_short_tunnel_build(
    ctx: &RouterContext,
    netdb: &NetDb,
    tunnels: &TunnelManager,
    peer_key: &[u8; 32],
    msg: &I2npMessage,
    msg_id: u32,
    exp: u64,
    static_sk: &x25519_dalek::StaticSecret,
) -> Vec<Vec<u8>> {
    handle_short_tunnel_build_with_origin(
        ctx,
        netdb,
        tunnels,
        Some(peer_key),
        msg,
        msg_id,
        exp,
        static_sk,
    )
    .await
}

#[allow(clippy::too_many_arguments)] // The adapter is protocol plumbing, kept in one-to-one correspondence with the protocol operation.
async fn handle_short_tunnel_build_with_origin(
    ctx: &RouterContext,
    netdb: &NetDb,
    tunnels: &TunnelManager,
    from_peer: Option<&[u8; 32]>,
    msg: &I2npMessage,
    msg_id: u32,
    exp: u64,
    static_sk: &x25519_dalek::StaticSecret,
) -> Vec<Vec<u8>> {
    let zero_peer = [0u8; 32];
    let peer_key = from_peer.unwrap_or(&zero_peer);
    let exp = forwarded_expiration(exp);
    if !matches!(msg.msg_type, I2npMessageType::ShortTunnelBuild) {
        return Vec::new();
    }
    let Ok(tb) = ShortTunnelBuildMsg::decode(&msg.payload) else {
        tracing::warn!(peer=?peer_key, "ShortTunnelBuild: decode failed");
        return Vec::new();
    };
    // A reply for one of OUR pending inbound builds comes back as a
    // `ShortTunnelBuild` whose id is the build's reply msg id, since the inbound
    // last hop carries no endpoint flag and forwards the message back to the
    // creator directly.
    let (consumed, promoted) = tunnels
        .handle_forwarded_short_inbound_reply(msg_id, &tb.records, ctx.profiles())
        .await;
    tunnels.spawn_client_probe(ctx, promoted);
    if consumed {
        info!(
            id = msg_id,
            "inbound short build reply processed (forwarded)"
        );
        return Vec::new();
    }
    let mut records = tb.records.clone();
    let num = records.len();
    let own_hash = *ctx.identity().ident_hash();
    // The congestion policy matches `handle_tunnel_build`, with the forward queue's
    // fill counting as well.
    let (forward_items, _) = tunnels.forward_queue_level();
    let level = effective_congestion_level(
        tunnels.transit_count().await,
        ctx.config().max_transit_tunnels,
        forward_items,
        FORWARD_QUEUE_MAX_TOTAL,
    )
    .max(u32::from(ctx.session_pool_congestion_pct()));
    let congestion = congestion_rejects(level, rand::random::<u32>());
    tracing::debug!(
        target: "ntcp2::wire",
        num_records = num,
        "inbound ShortTunnelBuild"
    );
    tracing::trace!(
        target: "ntcp2::wire",
        payload = %hex::encode(&msg.payload),
        "inbound ShortTunnelBuild full hex"
    );

    for i in 0..num {
        if records[i][..16] != own_hash[..16] {
            continue;
        }
        // Places the per-peer rate limit before X25519 record decryption, denying a
        // peer unbounded Diffie-Hellman work.
        if !tunnels.allow_transit_build(peer_key) {
            tracing::debug!(
                peer=?peer_key,
                hop_index = i,
                "ShortTunnelBuild: per-peer transit build rate limit exceeded, dropped"
            );
            return Vec::new();
        }
        debug!(peer=?peer_key, hop_index = i, "ShortTunnelBuild: our record");
        // Offloads X25519, Noise_N, and HKDF short-build record decryption from
        // Tokio async worker threads, while `StaticSecret` implements
        // `ZeroizeOnDrop` and clears itself on drop.
        let rec_copy = records[i];
        let sk_copy = static_sk.clone();
        let decrypted = crate::context::run_crypto_blocking_class(
            crate::context::CryptoClass::Transit,
            move || decrypt_short_request_record(&rec_copy, &sk_copy),
        )
        .await;
        let Some((clear, keys)) = decrypted else {
            tracing::warn!(peer=?peer_key, hop_index = i, "ShortTunnelBuild: record decrypt failed");
            return Vec::new();
        };
        // The specification replay filter follows the same rule as the long-build
        // handler, feeding the record's ChaCha20 reply key into the filter.
        if tunnels.build_reply_key_is_replay(&keys.reply_key).await {
            tracing::warn!(
                peer=?peer_key,
                hop_index = i,
                key = %hex::encode(&keys.reply_key[..8]),
                "ShortTunnelBuild: duplicate reply key (replay), dropped"
            );
            return Vec::new();
        }
        // A short record whose layer encryption type is not AES (0) is dropped with
        // a warning, and no reply is produced for it.
        if clear.layer_encryption_type != 0 {
            tracing::warn!(
                peer=?peer_key,
                ty = clear.layer_encryption_type,
                "ShortTunnelBuild: unknown layer encryption type, dropping"
            );
            return Vec::new();
        }
        // The 8-minute ECIES request age guards against a stale or replayed build
        // request: `request_time` is minutes since the epoch and must fall within that
        // bound, because older requests may still look fresh to the hourly replay
        // filter.
        if !build_request_time_ok(
            i2p_i2np::msg::now_ms() / 1000,
            clear.request_time_minutes as u64 * 60,
            BUILD_MAX_AGE_ECIES_SECS,
        ) {
            tracing::warn!(
                peer=?peer_key,
                request_time = clear.request_time_minutes,
                "ShortTunnelBuild: build request too old (or too far in the future), dropping"
            );
            return Vec::new();
        }
        // The rule forbids the gateway and endpoint flags from both being set on
        // one hop (`flags & 0xC0 == 0xC0`).
        if clear.is_gateway() && clear.is_endpoint() {
            tracing::warn!(
                peer=?peer_key,
                flags = clear.flags,
                "ShortTunnelBuild: invalid flags (both gateway and endpoint), dropped"
            );
            return Vec::new();
        }
        // The sanity check requires that the next ident not be ours unless we are the
        // endpoint.
        let mut ret = BUILD_RET_SUCCESS;
        if ctx.is_shutdown_requested() {
            tracing::debug!(peer=?peer_key, hop_index = i, "ShortTunnelBuild: shutting down, rejecting");
            ret = BUILD_RET_REJECTED;
        }
        if clear.tunnel_id == 0 || (!clear.is_endpoint() && clear.next_tunnel_id == 0) {
            tracing::warn!(
                peer=?peer_key,
                tid = clear.tunnel_id,
                next_tid = clear.next_tunnel_id,
                "ShortTunnelBuild: reserved tunnel_id 0, rejecting"
            );
            ret = BUILD_RET_REJECTED;
        }
        if congestion {
            tracing::debug!(peer=?peer_key, hop_index = i, level, "ShortTunnelBuild: congestion reject");
            ret = BUILD_RET_REJECTED;
        }
        if !clear.is_endpoint() && clear.next_ident == own_hash {
            tracing::warn!(peer=?peer_key, "ShortTunnelBuild: next ident is ours");
            ret = BUILD_RET_REJECTED;
        }
        // Strict ident-hash resolution as in the long handler, with no
        // transport-peer fallback: an unknown next hop or reply route means the
        // message is dropped. A zero-parse existence check avoids RouterInfo
        // deserialization and `HotRouterCache` pollution on every transit build.
        let next_peer_pk = netdb
            .contains_router(&clear.next_ident)
            .await
            .then_some(clear.next_ident);
        if !clear.is_endpoint() && next_peer_pk.is_none() {
            // As in the long-build handler, the drop below already carries the ident, so one
            // warning per message is enough.
            tracing::debug!(peer=?peer_key, "ShortTunnelBuild: next hop unknown");
            // Asking the sender for the missing RouterInfo costs one DatabaseLookup
            // instead of a whole rebuild, and without it this transit position is lost; the
            // NetDB garbage-collection test `gc_keeps_aged_routers_for_next_hop_resolution`
            // shows that aged entries are kept for exactly this case.
            if let Some(sender) = from_peer {
                request_router_info_from(ctx, sender, &clear.next_ident).await;
            }
            tunnels
                .note_transit_reject(crate::tunnel::TransitReject::NextHopUnknown)
                .await;
            ret = BUILD_RET_REJECTED;
        }
        // The duplicated-next-hop check mirrors the long-build handler above.
        if ret == BUILD_RET_SUCCESS && !clear.is_endpoint() {
            if let Some(pk) = next_peer_pk {
                if ctx.profiles().is_duplicated(&pk).await {
                    tracing::debug!(peer=?pk, hop_index = i, "ShortTunnelBuild: next hop is duplicated, rejecting");
                    ret = BUILD_RET_REJECTED;
                }
            }
        }
        // The same pre-registration reachability gate as in the long handler
        // applies here. Without a live session and with no room in the forward
        // queue and isolated transit dial queue, the relay would be dropped right
        // after registration, leaving a ghost tunnel holding Proposal 168 bandwidth.
        let mut skip_unreachable_relay = false;
        if ret == BUILD_RET_SUCCESS && clear.next_ident != own_hash {
            match next_peer_pk {
                Some(dest) => {
                    if !ctx.has_session(&dest).await {
                        let soft_backed_off = ctx.is_transit_dial_backed_off(&dest);
                        let unreachable = if soft_backed_off {
                            false
                        } else {
                            ctx.profiles().is_unreachable(&dest).await
                        };
                        if !ctx.has_session(&dest).await {
                            if soft_backed_off || unreachable {
                                tracing::debug!(
                                    peer=?peer_key,
                                    hop_index = i,
                                    soft_backed_off,
                                    unreachable,
                                    "ShortTunnelBuild: next hop in dial backoff (no session), rejecting before registration"
                                );
                                ret = BUILD_RET_REJECTED;
                                skip_unreachable_relay = true;
                            } else if !tunnels.forward_can_accept(
                                &dest,
                                short_build_relay_probe_bytes(records.len()),
                            ) || !ctx.transit_pending_has_capacity(&dest)
                            {
                                tracing::debug!(
                                    peer=?peer_key,
                                    hop_index = i,
                                    "ShortTunnelBuild: next hop unreachable (no session, no transit dial room), rejecting"
                                );
                                ret = BUILD_RET_REJECTED;
                            }
                        }
                    }
                }
                None => {
                    tracing::debug!(
                        peer=?peer_key,
                        hop_index = i,
                        "ShortTunnelBuild: reply route unknown, rejecting before registration"
                    );
                    ret = BUILD_RET_REJECTED;
                }
            }
        }
        let mut prop168_admission = None;
        if ret == BUILD_RET_SUCCESS {
            match prepare_prop168_transit(ctx, clear.bandwidth_request()) {
                Ok(adm) => prop168_admission = adm,
                Err(_) => {
                    tracing::debug!(
                        peer=?peer_key,
                        hop_index = i,
                        bw = ?clear.bandwidth,
                        invalid = clear.options_invalid,
                        "ShortTunnelBuild: Proposal 168 bandwidth options invalid"
                    );
                    ret = BUILD_RET_REJECTED;
                }
            }
        }
        let mut prop168_avail_bw: Option<u32> = None;
        let mut registered_gen: Option<u64> = None;
        if ret == BUILD_RET_SUCCESS {
            match tunnels
                .register_transit_with_prop168_gen(
                    clear.tunnel_id,
                    if clear.is_gateway() {
                        None
                    } else {
                        from_peer.copied()
                    },
                    next_peer_pk.unwrap_or(own_hash),
                    clear.next_tunnel_id,
                    keys.layer_key,
                    keys.iv_key,
                    clear.is_gateway(),
                    clear.is_endpoint(),
                    prop168_admission,
                )
                .await
            {
                Ok((avail, gen)) => {
                    prop168_avail_bw = avail;
                    registered_gen = Some(gen);
                }
                Err(()) => {
                    tracing::debug!(
                        peer=?peer_key,
                        tid = clear.tunnel_id,
                        bw = ?clear.bandwidth,
                        "ShortTunnelBuild: transit registration/Proposal 168 check rejected"
                    );
                    ret = BUILD_RET_REJECTED;
                }
            }
        }
        // Our reply layer is applied over every record AFTER `register_transit`
        // finalizes `ret`.
        short_reply_transform_with_options(
            &mut records,
            i,
            &keys,
            ret,
            (ret == BUILD_RET_SUCCESS).then_some(prop168_avail_bw).flatten(),
        );
        let reply = ShortTunnelBuildMsg { records }.encode();
        if clear.is_endpoint() {
            // At the endpoint the reply is wrapped in a tag garlic, with the key and tag
            // derived from the same ECIES state, and carried in a `TunnelGateway` message
            // directly to the reply route.
            if clear.next_ident == own_hash {
                // If the reply IBGW is us, the reply message is injected into our
                // local tunnel with that id; a zero-hop reply tunnel returns the
                // message as LOCAL delivery, which is handed to the caller for
                // `dispatch_local_i2np` rather than dropped.
                let inner = I2npMessage {
                    msg_type: I2npMessageType::ShortTunnelBuildReply,
                    payload: reply.clone(),
                }
                .encode_full(clear.send_msg_id, exp)
                .to_vec();
                let (handled, local) = tunnels
                    .process_transit_gateway(ctx, clear.next_tunnel_id, &inner)
                    .await;
                if handled {
                    if local.is_empty() {
                        info!(
                            peer=?peer_key,
                            ret,
                            tid = clear.next_tunnel_id,
                            "ShortTunnelBuild: reply injected into local tunnel"
                        );
                    } else {
                        info!(
                            peer=?peer_key,
                            ret,
                            tid = clear.next_tunnel_id,
                            "ShortTunnelBuild: reply delivered locally"
                        );
                    }
                    return local;
                }
                tracing::debug!(
                    peer=?peer_key,
                    ret,
                    tid = clear.next_tunnel_id,
                    "ShortTunnelBuild: local reply tunnel not found"
                );
                return Vec::new();
            }
            let exp_secs = (exp / 1000).min(u32::MAX as u64) as u32;
            let garlic = wrap_tag_garlic(
                I2npMessageType::ShortTunnelBuildReply as u8,
                clear.send_msg_id,
                exp_secs,
                &reply,
                &keys.garlic_key,
                &keys.garlic_tag,
                &mut rand::rng(),
            );
            let inner = I2npMessage {
                msg_type: I2npMessageType::Garlic,
                payload: garlic,
            }
            .encode_full(clear.send_msg_id, exp)
            .to_vec();
            let gw = I2npMessage {
                msg_type: I2npMessageType::TunnelGateway,
                payload: TunnelGatewayMsg {
                    tunnel_id: clear.next_tunnel_id,
                    msg: inner,
                }
                .encode(),
            };
            let Some(dest) = next_peer_pk else {
                tracing::warn!(
                    peer=?peer_key,
                    ident=%hex::encode(&clear.next_ident[..8]),
                    "ShortTunnelBuild: reply route unknown, dropping"
                );
                request_router_info_from(ctx, peer_key, &clear.next_ident).await;
                tunnels
                    .note_transit_reject(crate::tunnel::TransitReject::ReplyRouteUnknown)
                    .await;
                return Vec::new();
            };
            if skip_unreachable_relay {
                return Vec::new();
            }
            // The garlic reply is relayed through the forward queue; a missing
            // session dials and queues in the isolated transit dial queue. An
            // accepted tunnel binds an RAII rollback guard to `(tunnel_id, generation)`.
            let outbound = I2npOutbound::Forced {
                msg: gw,
                msg_id: clear.send_msg_id,
                exp,
            };
            let outcome = if let Some(gen) = registered_gen {
                tunnels.enqueue_transit_build_registered(ctx, dest, outbound, clear.tunnel_id, gen)
            } else {
                tunnels.enqueue_transit_build(ctx, dest, outbound)
            };
            if outcome == ForwardOutcome::Full {
                tracing::warn!(
                    peer=?peer_key,
                    tid = clear.tunnel_id,
                    "ShortTunnelBuild: forward queue full, reply relay dropped"
                );
            }
            debug!(peer=?peer_key, ret, "ShortTunnelBuild: endpoint, garlic reply sent");
        } else {
            // The transit branch sends the message toward the next hop, leaving the reply
            // layer already applied.
            let fwd = I2npMessage {
                msg_type: I2npMessageType::ShortTunnelBuild,
                payload: reply,
            };
            let Some(dest) = next_peer_pk else {
                tracing::warn!(
                    peer=?peer_key,
                    ident=%hex::encode(&clear.next_ident[..8]),
                    "ShortTunnelBuild: next hop unknown, dropping"
                );
                request_router_info_from(ctx, peer_key, &clear.next_ident).await;
                return Vec::new();
            };
            if skip_unreachable_relay {
                return Vec::new();
            }
            // As in the endpoint branch, an accepted build binds an RAII rollback
            // guard so any forward-queue or dial-queue loss releases the tunnel
            // and its Proposal 168 bandwidth reservation.
            let outbound = I2npOutbound::Forced {
                msg: fwd,
                msg_id: clear.send_msg_id,
                exp,
            };
            let outcome = if let Some(gen) = registered_gen {
                tunnels.enqueue_transit_build_registered(ctx, dest, outbound, clear.tunnel_id, gen)
            } else {
                tunnels.enqueue_transit_build(ctx, dest, outbound)
            };
            if outcome == ForwardOutcome::Full {
                tracing::warn!(
                    peer=?peer_key,
                    tid = clear.tunnel_id,
                    "ShortTunnelBuild: forward queue full, build relay dropped"
                );
            }
            debug!(peer=?peer_key, ret, "ShortTunnelBuild: forwarded to next hop");
        }
        return Vec::new();
    }
    // No record in this build belongs to us, so the message has reached a router
    // for which it was never meant.
    let pi = tunnels.pending_inbound_ids().await;
    tracing::debug!(
        peer=?peer_key,
        id = msg_id,
        pending_inbound = ?pi,
        "ShortTunnelBuild: not our hop"
    );
    Vec::new()
}

/// Handles a router-level `Garlic` message by unwrapping the Noise-N one-time
/// ECIES garlic and dispatching the inner cloves.
///
/// One-time tag-garlic keys belonging to short-build replies are **not** accepted
/// here: a build reply must arrive through the reply path chosen for that build, so
/// a directly received garlic (`DirectPeer`) cannot consume or complete a tunnel
/// build. Tag-garlic replies opened through our own tunnels are handled in
/// `dispatch_local_i2np` before any destination or router dispatch.
///
/// `origin` records the path the garlic took and is forwarded to database cloves: a
/// store inside a directly received garlic counts as a direct store, while one
/// inside a garlic that emerged from our own tunnels does not.
#[allow(clippy::too_many_arguments)] // Protocol plumbing whose structure follows the corresponding protocol operation one for one.
#[cfg_attr(not(test), allow(dead_code))]
async fn handle_router_garlic(
    ctx: &RouterContext,
    netdb: &NetDb,
    tunnels: &TunnelManager,
    floodfill: &FloodfillDb,
    stats: &FloodfillStats,
    peer_key: &[u8; 32],
    msg: &I2npMessage,
    msg_id: u32,
    exp: u64,
    static_sk: &x25519_dalek::StaticSecret,
    origin: MessageOrigin,
) -> Vec<Vec<u8>> {
    handle_router_garlic_with_flood(
        ctx, netdb, tunnels, floodfill, stats, peer_key, msg, msg_id, exp, static_sk, origin, None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_router_garlic_with_flood(
    ctx: &RouterContext,
    netdb: &NetDb,
    tunnels: &TunnelManager,
    floodfill: &FloodfillDb,
    stats: &FloodfillStats,
    peer_key: &[u8; 32],
    msg: &I2npMessage,
    msg_id: u32,
    exp: u64,
    static_sk: &x25519_dalek::StaticSecret,
    origin: MessageOrigin,
    flood_queue: Option<&FloodStoreQueue>,
) -> Vec<Vec<u8>> {
    let mut locals: Vec<Vec<u8>> = Vec::new();
    let cloves = unwrap_router_garlic_all(static_sk, &msg.payload);
    if cloves.is_empty() {
        tracing::debug!(len = msg.payload.len(), "garlic: not a router-noise garlic");
        return locals;
    }
    // Every garlic clove block is processed in order.
    for clove in cloves {
        match clove.msg_type {
            25 => {
                let inner = I2npMessage {
                    msg_type: I2npMessageType::ShortTunnelBuild,
                    payload: clove.payload,
                };
                // This line appeared roughly 302 thousand times in 73 hours in live94, and
                // the unwrap result is logged by the handler itself.
                debug!(
                    id = clove.msg_id,
                    "ShortTunnelBuild unwrapped from router garlic"
                );
                locals.extend(
                    handle_short_tunnel_build_with_origin(
                        ctx,
                        netdb,
                        tunnels,
                        if origin.came_from_a_tunnel() {
                            None
                        } else {
                            Some(peer_key)
                        },
                        &inner,
                        clove.msg_id,
                        exp,
                        static_sk,
                    )
                    .await,
                );
            }
            26 => {
                let inner = I2npMessage {
                    msg_type: I2npMessageType::ShortTunnelBuildReply,
                    payload: clove.payload,
                };
                info!(
                    id = clove.msg_id,
                    "ShortTunnelBuildReply unwrapped from router garlic"
                );
                let _ = handle_short_tunnel_build_reply(
                    tunnels,
                    ctx,
                    &inner,
                    clove.msg_id,
                    origin.came_from_a_tunnel(),
                )
                .await;
            }
            // In live148 a floodfill received lookups, stores, and search replies bundled
            // into router garlic to save a message. Every type except the two short-build
            // ones once fell into the catch-all below, so in 35 hours 968,145
            // DatabaseLookup and DatabaseStore cloves were dropped, including lookups
            // addressed to this router that never received an answer. They now pass
            // through the same handlers as a top-level message, one clove at a time.
            other @ 1..=3 => {
                let inner = I2npMessage {
                    msg_type: match other {
                        1 => I2npMessageType::DatabaseStore,
                        2 => I2npMessageType::DatabaseLookup,
                        _ => I2npMessageType::DatabaseSearchReply,
                    },
                    payload: clove.payload,
                };
                debug!(
                    ty = other,
                    id = clove.msg_id,
                    "database message unwrapped from router garlic"
                );
                match other {
                    1 => {
                        handle_database_store_with_flood(
                            netdb,
                            floodfill,
                            stats,
                            ctx,
                            peer_key,
                            &inner,
                            clove.msg_id,
                            exp,
                            origin,
                            flood_queue,
                        )
                        .await;
                    }
                    2 => {
                        // A lookup that arrived through one of our own tunnels has
                        // no transport peer to answer; it is still serviceable when
                        // it asks for its answer through a reply tunnel, because
                        // the response goes to `reply_ident` and `reply_tunnel_id`.
                        // This is how a floodfill that is also the OBEP of the
                        // asker's outbound tunnel, or a loopback test, must behave.
                        let answerable = DatabaseLookup::decode(&inner.payload)
                            .map(|dl| {
                                dl.flags & i2p_i2np::msg::DATABASE_LOOKUP_FLAG_REPLY_TUNNEL != 0
                                    && dl.reply_tunnel_id != 0
                            })
                            .unwrap_or(false);
                        if *peer_key == [0u8; 32] && !answerable {
                            tracing::debug!(
                                id = clove.msg_id,
                                "DatabaseLookup clove without a peer dropped"
                            );
                        } else {
                            handle_database_lookup(
                                netdb, tunnels, floodfill, stats, ctx, peer_key, &inner,
                            )
                            .await;
                        }
                    }
                    _ => {
                        handle_database_search_reply(
                            netdb, ctx, tunnels, peer_key, &inner, origin,
                        )
                        .await;
                    }
                }
            }
            10 => {
                // A floodfill confirms a tunnel-published DatabaseStore with a
                // DeliveryStatus clove inside a router garlic, so the reply reached
                // us through one of our inbound tunnels. And require the exact
                // 12-byte wire layout `[msg_id: 4 BE][timestamp_ms: 8 BE]`
                // uniformly across all receive paths.
                if let Ok(dstat) = i2p_i2np::msg::DeliveryStatusMsg::decode(&clove.payload) {
                    let token = dstat.msg_id;
                    stats
                        .delivery_statuses_received
                        .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                    ctx.record_publish_ack(token);
                    info!(token, "DatabaseStore delivery confirmed (router garlic clove)");
                }
            }
            other => {
                tracing::debug!(
                    ty = other,
                    id = clove.msg_id,
                    outer_id = msg_id,
                    "router garlic clove (unhandled type)"
                );
            }
        }
    }
    locals
}

/// Handles a `VariableTunnelBuildReply` message by unwinding the reply onion and
/// promoting the pending tunnel once all hops have accepted.
///
/// The rule rejects a direct transport reply (`from_tunnel == false`) for any build
/// whose reply path is a tunnel (`OwnClient` or `BorrowedExploratory`).
async fn handle_tunnel_build_reply(
    tunnels: &TunnelManager,
    ctx: &RouterContext,
    msg: &I2npMessage,
    msg_id: u32,
    from_tunnel: bool,
) {
    if !from_tunnel && !tunnels.accepts_direct_build_reply(msg_id).await {
        tracing::debug!(
            id = msg_id,
            "ignoring direct TunnelBuildReply for a non-direct or unknown build"
        );
        return;
    }
    if matches!(msg.msg_type, I2npMessageType::VariableTunnelBuildReply) {
        if let Ok(reply) = VariableTunnelBuildReplyMsg::decode(&msg.payload) {
            let promoted = tunnels
                .handle_build_reply_records(msg_id, reply.records, ctx.profiles(), false)
                .await;
            tunnels.spawn_client_probe(ctx, promoted);
        }
    } else if matches!(msg.msg_type, I2npMessageType::TunnelBuildReply) {
        if let Ok(reply) = TunnelBuildReplyMsg::decode(&msg.payload) {
            let promoted = tunnels
                .handle_build_reply_records(msg_id, reply.records.to_vec(), ctx.profiles(), false)
                .await;
            tunnels.spawn_client_probe(ctx, promoted);
        }
    }
}

/// Handles a `ShortTunnelBuildReply` message, type 26, with the same wire layout
/// as type 25 and 218-byte records: the per-hop short reply chain is unwound
/// and the pending build completed. The return value is true when the message
/// belonged to one of our builds.
///
/// The rule rejects a direct transport reply (`from_tunnel == false`) unless the
/// build explicitly permits a direct reply.
async fn handle_short_tunnel_build_reply(
    tunnels: &TunnelManager,
    ctx: &RouterContext,
    msg: &I2npMessage,
    msg_id: u32,
    from_tunnel: bool,
) -> bool {
    if !from_tunnel && !tunnels.accepts_direct_build_reply(msg_id).await {
        tracing::debug!(
            id = msg_id,
            "ignoring direct ShortTunnelBuildReply for a tunnel-routed or tag-garlic build"
        );
        return false;
    }
    if let Ok(reply) = ShortTunnelBuildMsg::decode(&msg.payload) {
        let (matched, promoted) = tunnels
            .handle_short_build_reply_records(msg_id, reply.records, ctx.profiles(), false)
            .await;
        tunnels.spawn_client_probe(ctx, promoted);
        matched
    } else {
        false
    }
}

/// Handles the ingress of a received `TunnelGateway` message.
///
/// The content is accepted only when `tunnel_id` belongs to a tunnel of which we
/// are the gateway, either our zero-hop inbound tunnel or a transit IBGW, as
/// `process_transit_gateway` verifies. Any other id is dropped and counted
/// instead of being dispatched locally, for otherwise any peer could inject an
/// arbitrary I2NP message, a forged `TunnelTest` included, merely by naming an
/// id we do not own.
///
/// The return value holds the I2NP messages to dispatch locally for a zero-hop
/// entry.
async fn handle_tunnel_gateway_ingress(
    tunnels: &TunnelManager,
    ctx: &RouterContext,
    tunnel_id: u32,
    contents: &[u8],
) -> Vec<Vec<u8>> {
    let (handled, local) = tunnels
        .process_transit_gateway(ctx, tunnel_id, contents)
        .await;
    if !handled {
        tunnels.note_unknown_tunnel_gateway().await;
        tracing::debug!(
            tid = tunnel_id,
            "TunnelGateway for a tunnel we are not the gateway of, dropped"
        );
    }
    local
}

/// Routes an I2NP message delivered LOCALLY, whether by a tunnel endpoint or a
/// zero-hop gateway, through the same handling as a directly received message.
///
/// `origin` is the delivery path the message took; it decides who may read a
/// destination garlic and whether a `reply_token` remains answerable at all.
#[allow(clippy::too_many_arguments)] // This protocol-plumbing adapter mirrors the protocol operation one for one.
#[cfg_attr(not(test), allow(dead_code))]
async fn dispatch_local_i2np(
    tunnels: &TunnelManager,
    netdb: &NetDb,
    floodfill: &FloodfillDb,
    stats: &FloodfillStats,
    ctx: &RouterContext,
    bytes: &[u8],
    origin: MessageOrigin,
    arrived_via_build: Option<u32>,
    static_sk: &x25519_dalek::StaticSecret,
    destinations: &crate::dest::DestinationRegistry,
    destination_app: Option<&crate::dest::AppInbox>,
) {
    dispatch_local_i2np_with_flood(
        tunnels,
        netdb,
        floodfill,
        stats,
        ctx,
        bytes,
        origin,
        arrived_via_build,
        static_sk,
        destinations,
        destination_app,
        None,
    )
    .await;
}

#[allow(clippy::too_many_arguments)]
async fn dispatch_local_i2np_with_flood(
    tunnels: &TunnelManager,
    netdb: &NetDb,
    floodfill: &FloodfillDb,
    stats: &FloodfillStats,
    ctx: &RouterContext,
    bytes: &[u8],
    origin: MessageOrigin,
    arrived_via_build: Option<u32>,
    static_sk: &x25519_dalek::StaticSecret,
    destinations: &crate::dest::DestinationRegistry,
    destination_app: Option<&crate::dest::AppInbox>,
    flood_queue: Option<&FloodStoreQueue>,
) {
    let Ok((inner, inner_id, exp)) = I2npMessage::decode_full(bytes) else {
        tracing::debug!("local tunnel delivery: undecodable I2NP message");
        return;
    };
    // Remains the top open item because the reply-tunnel receive leg delivered 11
    // answers for 233,252 tunnel-routed lookups across three runs, 0.017 percent,
    // and nothing in a live log could distinguish an answer that never reached us
    // from one that arrived and was discarded by the pending-request gate, since
    // the only marker fired after that gate. This marker fires on arrival, so the
    // next run can answer the question with a single search: when the marker is
    // present the gateway forwarded the answer and the loss lies on our side, while
    // when it is absent the floodfill's answer never entered our tunnel.
    //
    // The line is `info!` on purpose and only for this message type: locally
    // delivered messages are rare (about 7 per minute on a 48-thousand-entry NetDB
    // floodfill), and each one matters while remains open.
    if matches!(inner.msg_type, I2npMessageType::DatabaseSearchReply) {
        info!(
            id = inner_id,
            len = bytes.len(),
            "tunnel endpoint: DatabaseSearchReply delivered locally"
        );
    }
    let zero = [0u8; 32];
    match inner.msg_type {
        I2npMessageType::VariableTunnelBuildReply | I2npMessageType::TunnelBuildReply => {
            info!(id = inner_id, "tunnel build reply received via tunnel");
            handle_tunnel_build_reply(tunnels, ctx, &inner, inner_id, true).await;
        }
        I2npMessageType::ShortTunnelBuildReply => {
            // The reply to OUR outbound short build came back through a reply tunnel, or
            // was injected into a local tunnel by the endpoint; tag-garlic replies arrive
            // through the `Garlic` arm instead.
            if handle_short_tunnel_build_reply(tunnels, ctx, &inner, inner_id, true).await {
                info!(id = inner_id, "short build reply received via tunnel");
            }
        }
        I2npMessageType::ShortTunnelBuild => {
            // We are the first hop of someone's short-built tunnel, and the creator
            // sent the build through a tunnel whose endpoint is us; the build
            // travels plain when IBGW and OBEP coincide. `from_peer = None` is
            // passed so that non-gateway hops never pin `recv_from` to a bogus
            // `[0; 32]` peer.
            let locals = handle_short_tunnel_build_with_origin(
                ctx, netdb, tunnels, None, &inner, inner_id, exp, static_sk,
            )
            .await;
            for bytes in locals {
                // A local injection may cascade one further local delivery, such as the
                // zero-hop reply tunnel; boxing the future keeps the async recursion finite.
                Box::pin(dispatch_local_i2np_with_flood(
                    tunnels,
                    netdb,
                    floodfill,
                    stats,
                    ctx,
                    &bytes,
                    origin,
                    None,
                    static_sk,
                    destinations,
                    destination_app,
                    flood_queue,
                ))
                .await;
            }
        }
        I2npMessageType::VariableTunnelBuild => {
            // The rule leaves this arm to handle both our own forwarded inbound
            // build reply, which is checked first inside
            // `handle_tunnel_build_with_origin`, and a foreign long transit build
            // delivered locally through our OBEP.
            let locals = handle_tunnel_build_with_origin(
                ctx, netdb, tunnels, None, &inner, inner_id, exp, static_sk,
            )
            .await;
            for bytes in locals {
                Box::pin(dispatch_local_i2np_with_flood(
                    tunnels,
                    netdb,
                    floodfill,
                    stats,
                    ctx,
                    &bytes,
                    origin,
                    None,
                    static_sk,
                    destinations,
                    destination_app,
                    flood_queue,
                ))
                .await;
            }
        }
        I2npMessageType::TunnelTest => {
            // The one-time key and the arrival tunnel are checked inside: a test
            // injected through a `TunnelGateway` or a foreign tunnel arrives with
            // `arrived_via_build == None` and is discarded.
            tunnels
                .process_tunnel_test(&inner.payload, arrived_via_build, Some(ctx.profiles()))
                .await;
        }
        I2npMessageType::DatabaseStore => {
            handle_database_store_with_flood(
                netdb,
                floodfill,
                stats,
                ctx,
                &zero,
                &inner,
                inner_id,
                exp,
                origin,
                flood_queue,
            )
            .await;
        }
        I2npMessageType::DatabaseLookup => {
            // Lookups are accepted only when they arrive directly from a peer; a lookup
            // that travelled through one of our tunnels is dropped without a response.
            tracing::debug!(id = inner_id, "DatabaseLookup via tunnel delivery dropped");
        }
        I2npMessageType::DatabaseSearchReply => {
            // A reply that travelled through one of our own inbound tunnels means the
            // floodfill answered a reply-tunnel lookup with "not here, try these". It must
            // reach the same handler as a direct reply, because the lease-set walk is
            // driven by it (`advance_lease_set_lookup`), while the pending-request gate
            // inside that handler keeps a stray or replayed message harmless.
            handle_local_search_reply(netdb, ctx, tunnels, &inner, origin).await;
        }
        I2npMessageType::Garlic => {
            // An answer to a lease-set lookup we sent comes back as a one-time
            // ECIES `Existing Session` garlic under a key this router generated for
            // that pool. It is not a ratchet frame, which the destination
            // classifier would reject, so the registry is consulted first; its
            // cloves are dispatched as though they had been delivered locally on
            // their own, so a `DatabaseStore` is stored as privately received and a
            // `DatabaseSearchReply` drives the walk.
            let own_hash = *ctx.identity().ident_hash();
            let reply_pool = origin.client_pool().unwrap_or(own_hash);
            if origin.came_from_a_tunnel() {
                if let Some(cloves) =
                    crate::dest::open_leaseset_reply_garlic(ctx, &reply_pool, &inner.payload)
                {
                    debug!(
                        id = inner_id,
                        cloves = cloves.len(),
                        "lookup: encrypted answer opened locally"
                    );
                    let exp_ms = i2p_i2np::msg::now_ms() + 60_000;
                    for clove in cloves {
                        let bytes = clove.encode_full(rand::random::<u32>(), exp_ms).to_vec();
                        Box::pin(dispatch_local_i2np_with_flood(
                            tunnels,
                            netdb,
                            floodfill,
                            stats,
                            ctx,
                            &bytes,
                            origin,
                            None,
                            static_sk,
                            destinations,
                            destination_app,
                            flood_queue,
                        ))
                        .await;
                    }
                    return;
                }
                // A short-build reply returns wrapped in a tag garlic on the reply
                // path chosen for the build. Only a message that emerged from one
                // of our own inbound tunnels may open it, and only for the pool
                // that owns that tunnel; the manager checks the pool binding and
                // the AEAD before consuming the one-time key.
                if let Some(replies) = tunnels
                    .open_short_build_reply_garlic(&reply_pool, &inner.payload)
                    .await
                {
                    for (reply_id, payload) in replies {
                        let reply = I2npMessage {
                            msg_type: I2npMessageType::ShortTunnelBuildReply,
                            payload,
                        };
                        if handle_short_tunnel_build_reply(tunnels, ctx, &reply, reply_id, true)
                            .await
                        {
                            info!(
                                id = reply_id,
                                "ShortTunnelBuildReply opened from tag garlic on its reply path"
                            );
                        }
                    }
                    return;
                }
            }
            // Only the owner of the delivery path may read a destination garlic. A
            // client-pool tunnel hands it to exactly the destination that owns the
            // pool, never to another hosted destination (which would be a
            // co-hosting probe) and never to the router context, where a
            // mis-addressed clove is dropped. Anything else that reached this point
            // is router traffic.
            match origin.client_pool() {
                Some(pool) => {
                    if let Some(entry) = destinations.get(&pool) {
                        let _ = crate::dest::handle_inbound_garlic_multi(
                            netdb,
                            std::slice::from_ref(&entry.ctx),
                            &inner.payload,
                            destination_app,
                        )
                        .await;
                    } else {
                        tracing::debug!(
                            id = inner_id,
                            "destination garlic for a pool with no hosted destination"
                        );
                    }
                }
                None => {
                    handle_router_garlic_with_flood(
                        ctx,
                        netdb,
                        tunnels,
                        floodfill,
                        stats,
                        &zero,
                        &inner,
                        inner_id,
                        exp,
                        static_sk,
                        origin,
                        flood_queue,
                    )
                    .await;
                }
            }
        }
        I2npMessageType::DeliveryStatus => {
            if let Ok(dstat) = i2p_i2np::msg::DeliveryStatusMsg::decode(&inner.payload) {
                let token = dstat.msg_id;
                stats
                    .delivery_statuses_received
                    .fetch_add(1, Ordering::Relaxed);
                // A DeliveryStatus arriving through our own tunnel counts as a publish
                // confirmation exactly like one from a transport peer, since the
                // acknowledgement is recorded for every inbound message regardless of its
                // delivery path.
                ctx.record_publish_ack(token);
                info!(
                    token,
                    "delivery status delivered locally (store confirmation received)"
                );
            }
        }
        other => {
            tracing::debug!(?other, "local tunnel delivery (unhandled type)");
        }
    }
}

#[cfg(test)]
mod tests;
