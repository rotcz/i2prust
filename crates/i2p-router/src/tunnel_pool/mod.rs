//! Tunnel-pool management for the router, where inbound and outbound paths
//! are kept in steady supply for clients and for the router itself.
//!
//! Each pool holds a configurable number of tunnels and tends them through
//! creation, rotation, and cleanup, as a household keeps its lamps filled and
//! its wicks trimmed through the night.
//!
//! In I2P, pools serve three quiet purposes: clients speaking through SAM or
//! I2CP send and receive their data through them, the router builds its own
//! exploratory tunnels from them, and garlic routing borrows them to carry
//! messages toward their destinations.

use crate::context::RouterContext;
use crate::tunnel::{
    pool_entry_is_usable, EstablishedTunnelMeta, PoolId, TunnelManager,
    DEFAULT_PENDING_TUNNEL_MAX_AGE_MS,
};
use anyhow::Result;
use i2p_config::defaults::{
    DEFAULT_CLIENT_IN_HOPS, DEFAULT_CLIENT_OUT_HOPS, DEFAULT_CLIENT_TUNNELS,
    DEFAULT_EXPLORATORY_IN_HOPS, DEFAULT_EXPLORATORY_OUT_HOPS, DEFAULT_EXPLORATORY_TUNNELS,
};
use i2p_i2np::msg::now_ms;
use i2p_netdb::NetDb;
use rand::Rng;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use tokio::sync::{Mutex, Notify, RwLock};
use tracing::{debug, info, warn};

/// The configuration of a tunnel pool, gathering every count, length,
/// rotation, and standby choice that shapes the paths it builds.
#[derive(Debug, Clone)]
pub struct TunnelPoolConfig {
    /// The number of tunnels this pool maintains in each direction; it defaults
    /// to two, following the client convention, while destination configurations
    /// that ask for a deeper pool commonly settle on five.
    pub tunnel_count: usize,
    /// The per-direction inbound count requested by an I2CP session's
    /// `inbound.quantity`; when it is `None`, [`Self::tunnel_count`] supplies the
    /// number instead.
    pub inbound_count: Option<usize>,
    /// The per-direction outbound count requested by an I2CP session's
    /// `outbound.quantity`.
    pub outbound_count: Option<usize>,
    /// The number of warm spare inbound tunnels added to the target count
    /// through `inbound.backupQuantity`, clamped to `0..=4` and with the total
    /// capped at eight.
    pub inbound_backup_quantity: usize,
    /// The number of warm spare outbound tunnels added to the target count
    /// through `outbound.backupQuantity`, clamped to `0..=4` and with the total
    /// capped at eight.
    pub outbound_backup_quantity: usize,
    /// An explicit override for idle standby reduction through
    /// `i2cp.reduceOnIdle`; when it is `None`, the default policy applies, which
    /// enables reduction for non-publishing client pools.
    pub reduce_on_idle: Option<bool>,
    /// The idle duration in milliseconds before tunnels are reduced through
    /// `i2cp.reduceIdleTime`; when it is `None`, [`CLIENT_POOL_IDLE_STANDBY_MS`]
    /// supplies the fifteen-minute default.
    pub reduce_idle_time_ms: Option<u64>,
    /// The number of tunnels per direction kept during idle reduction through
    /// `i2cp.reduceQuantity`; when it is `None`, [`STANDBY_TUNNEL_COUNT`] leaves one
    /// tunnel standing.
    pub reduce_quantity: Option<usize>,
    /// Optional Proposal 168 bandwidth parameters (`m`, `r`, and `l`) attached
    /// to every build request this pool initiates.
    pub bandwidth_request: Option<i2p_i2np::tunnel_build::TunnelBandwidthRequest>,
    /// The length of a tunnel in hops; the settled default is three in both
    /// directions, and exploratory pools override it with their own shorter or
    /// longer shape.
    pub tunnel_length: usize,
    /// The outbound hop count when it differs from [`Self::tunnel_length`]; the
    /// exploratory pool uses three hops on this side.
    pub outbound_length: Option<usize>,
    /// The inbound hop count when it differs from [`Self::tunnel_length`];
    /// exploratory pools use two hops on this side.
    pub inbound_length: Option<usize>,
    /// Outbound hop-count variance: each outbound build draws its length as
    /// `outbound_length + U[0, variance]`, and a positive variance only ever
    /// lengthens a tunnel rather than shortening it. The value is split by
    /// direction because the conventional client pools use zero in both directions
    /// while the exploratory inbound pool alone randomises its length, with a
    /// variance of one, and the exploratory outbound pool stays at zero; a single
    /// value shared by all four cases was recorded.
    pub outbound_length_variance: usize,
    /// The inbound hop-count variance, following the same rule described at
    /// [`Self::outbound_length_variance`].
    pub inbound_length_variance: usize,
    /// Whether hop selection prefers high-bandwidth peers; destination pools
    /// enable this by default and draw from routers whose published capabilities
    /// include `O`, `P`, or `X`, falling back to the ordinary pool when too few peers
    /// qualify.
    pub is_high_bandwidth: bool,
    /// The maximum age of a tunnel before rotation, measured in milliseconds.
    pub tunnel_max_age_ms: u64,
    /// The percentage of the maximum age at which a tunnel is rotated
    /// preemptively, from zero to one hundred.
    pub preemptive_rotation_pct: u8,
    /// Whether hops are kept clear of peers from the same declared family, so
    /// one operator cannot see both ends of a path.
    pub avoid_same_family: bool,
    /// When set, a chain shorter than the requested length is never placed in
    /// service. Shortening has long been the behaviour when the network cannot
    /// supply enough hops, with `select_peers_for_tunnel` filling what it can, and
    /// the default keeps that tolerance; a caller whose policy demands the exact
    /// length, because three hops below three is a different anonymity set, enables
    /// this flag and lets the build be **deferred** to the next pass instead.
    pub strict_length: bool,
}

/// Variation only ever **lengthens** a tunnel, drawing `base + U[0, variance]`,
/// because a shorter tunnel would require an explicit negative variance and this
/// configuration exposes none. The previous `base - variance ..= base + variance`
/// range produced two-hop client tunnels and one-hop exploratory ones under the
/// default `tunnel_length_variance = 1`, quietly cutting the anonymity set of every
/// third tunnel.
fn varied_length(base: usize, variance: usize) -> usize {
    let base = base.max(1);
    if variance == 0 {
        return base;
    }
    base + (rand::random::<u64>() as usize) % (variance + 1)
}

/// Requires, our own inbound tunnel hop count, variance included, is capped at
/// seven so that one of the eight build-record slots always remains free for the
/// mandatory phony record.
fn varied_inbound_length(base: usize, variance: usize) -> usize {
    varied_length(base, variance).min(crate::tunnel::MAX_NUM_RECORDS - 1)
}

/// Records one hop-selection result: `requested` is the length the build asked for
/// and `actual` is the number of hops selection could supply, so the pair reveals
/// whether chains are being shortened while the histogram shows which lengths
/// actually go out. An empty result means there was no first hop at all rather than
/// a short chain, and it is not counted here because `tunnels_failed` already
/// records that loss.
fn note_chain_selection(requested: usize, actual: usize) {
    if actual == 0 {
        return;
    }
    let Some(_g) = i2p_metrics::diag::DiagWriteGuard::try_enter(i2p_metrics::DiagGroup::Builds)
    else {
        return;
    };
    let m = &i2p_metrics::METRICS;
    m.tunnel_len_requested.add(requested as u64);
    m.tunnel_len_actual.add(actual as u64);
    if actual < requested {
        m.tunnel_len_short.inc();
    }
    let bucket = actual.saturating_sub(1).min(m.tunnel_len_hist.len() - 1);
    m.tunnel_len_hist[bucket].inc();
}

/// Stamps the moment when the first usable tunnel of a direction appeared, once and
/// only once. The gauge holds wall-clock milliseconds rather than a duration,
/// because this path has no `RouterContext` from which to ask for the router start,
/// and the console turns the stamp into an uptime; `0` means no tunnel has yet
/// appeared, so a stamp once written is never overwritten.
fn stamp_first_usable(gauge: &i2p_metrics::Gauge, now_ms: u64) {
    if gauge.get() == 0 {
        gauge.set(now_ms);
    }
}

/// The ceiling on build requests fired per direction in one management
/// cycle, fixed at three so a backlog is never released all at once.
pub const TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS: usize = 3;

/// The router-wide cap on tunnel builds in flight, shared by every pool and
/// fixed at thirteen.
pub const MAX_CONCURRENT_BUILDS: usize = 13;

/// The current build concurrency limit, published in the resource line and
/// left at `0` until the pool manager has computed it once, together with an EWMA
/// of the time it takes to hand a build request to the transport, in
/// milliseconds. That second value is the *send* latency, not the build round
/// trip, because the same measure feeds the concurrency allowance and a round
/// trip of seconds would pin the router to its floor of two forever.
pub static BUILD_REQUEST_MS: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Records one build-request send latency into the EWMA with smoothing
/// factor `alpha = 1/8`.
fn note_build_request_ms(ms: u64) {
    let prev = BUILD_REQUEST_MS.load(Ordering::Relaxed);
    let next = if prev == 0 {
        ms.max(1)
    } else {
        (prev - prev / 8 + ms.max(1) / 8).max(1)
    };
    BUILD_REQUEST_MS.store(next, Ordering::Relaxed);
}
pub static BUILD_CONCURRENCY_LIMIT: std::sync::atomic::AtomicU64 =
    std::sync::atomic::AtomicU64::new(0);

/// Computes how many tunnel builds may be in flight router-wide. The
/// allowance never exceeds [`MAX_CONCURRENT_BUILDS`], and it is also limited to
/// one build per six kilobytes per second of outbound bandwidth
/// (`out_kbps / 6`); a configured bandwidth limit of zero means unlimited and
/// therefore contributes no term of its own, keeping the hard cap rather than
/// falling to two. The measured build latency throttles the allowance through
/// `75 * cap / avg_ms`, so a network where builds take seconds does not gather
/// thirteen of them at once, and the result never falls below two, so congestion
/// alone cannot silence tunnel maintenance.
pub fn allowed_concurrent_builds(out_kbps: u32, avg_build_ms: u64) -> usize {
    let cap = MAX_CONCURRENT_BUILDS;
    let mut allowed = if out_kbps == 0 {
        cap
    } else {
        (out_kbps as usize / 6).max(1)
    };
    if avg_build_ms > 1 {
        let throttle = (75 * cap as u64 / avg_build_ms) as usize;
        allowed = allowed.min(throttle);
    }
    allowed.clamp(2, cap)
}

/// Pools are serviced client-first and in a stable order, as the protocol
/// keeps client and exploratory pools apart; otherwise `HashMap` iteration order
/// would decide which pool receives a scarce build budget.
fn pool_service_key(id: &str) -> (bool, String) {
    (id == "exploratory", id.to_string())
}

/// The direction of traffic for which a tunnel build is intended, outbound
/// or inbound.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BuildDirection {
    Out,
    In,
}

/// Computes the service order for one [`TunnelPoolManager::ensure_all_pools`]
/// pass.
///
/// `usable[i]` gives pool `i`'s `(outbound, inbound)` count of tunnels still able
/// to carry traffic; the pools arrive client-first, sorted by identifier, with
/// the exploratory pool last according to [`pool_service_key`], and
/// `client_pools` counts the client entries.
///
/// A fixed order, always serving outbound before inbound, let a small budget feed
/// the first pools until it ran out, so a second deficient client pool and every
/// inbound direction could starve for many passes. Directions with **no usable
/// tunnel** therefore come first, since a destination at `0/0` cannot even publish
/// a lease set; deficient client pools rotate their starting position by `rotation`
/// so consecutive passes serve different pools; and the exploratory pool remains
/// last among non-deficient rotation directions.
///
/// When it is missing a direction, restoring that support path comes before the
/// deficient client directions that depend on it. With the exploratory pool at
/// `(0, 0)` both empty directions lead the queue, while with one direction ready
/// only the missing one does, and `ensure_all_pools` caps the reserved burst to one
/// slot on a tight budget so clients keep the other slot.
fn build_service_order(
    usable: &[(usize, usize)],
    client_pools: usize,
    rotation: usize,
) -> Vec<(usize, BuildDirection)> {
    let client_pools = client_pools.min(usable.len());
    let start = if client_pools == 0 {
        0
    } else {
        rotation % client_pools
    };
    let mut pool_order: Vec<usize> = (0..client_pools)
        .map(|i| (start + i) % client_pools)
        .collect();
    pool_order.extend(client_pools..usable.len());
    // The ordering key `pool_service_key` places the single exploratory pool
    // last.
    let exploratory = (client_pools < usable.len()).then_some(usable.len() - 1);
    let directions_for = |i: usize| {
        let (out, inn) = usable[i];
        // Explains, a pool with **no** live inbound tunnel cannot receive a build
        // reply, so an outbound build would be refused for want of a reply path and
        // the entire service pass would be lost; in that state the inbound side is
        // served first.
        if inn == 0 {
            [(BuildDirection::In, inn), (BuildDirection::Out, out)]
        } else {
            [(BuildDirection::Out, out), (BuildDirection::In, inn)]
        }
    };

    let mut tasks = Vec::with_capacity(usable.len() * 2);
    if let Some(exploratory) = exploratory {
        for (direction, count) in directions_for(exploratory) {
            if count == 0 {
                tasks.push((exploratory, direction));
            }
        }
    }
    for &i in &pool_order {
        if Some(i) == exploratory {
            continue;
        }
        for (direction, count) in directions_for(i) {
            if count == 0 {
                tasks.push((i, direction));
            }
        }
    }
    for &i in &pool_order {
        for (direction, count) in directions_for(i) {
            if count != 0 {
                tasks.push((i, direction));
            }
        }
    }
    tasks
}

/// Shuffles a slice with the Fisher-Yates algorithm, since `rand` offers no
/// slice shuffle without the `alloc` feature and that feature is deliberately
/// left disabled.
fn shuffle_in_place<T>(v: &mut [T]) {
    use rand::Rng;
    let mut rng = rand::rng();
    let mut i = v.len();
    while i > 1 {
        let j = (rng.next_u64() as usize) % i;
        v.swap(i - 1, j);
        i -= 1;
    }
}

/// Orders one first-hop bandwidth tier through the profile organizer.
///
/// `PeerProfiles::select_peers` ranks the intersection of `Fast` and
/// `Well-Integrated` first, then `High-Capacity`, then anything that is not
/// failing, and **shuffles randomly inside each of those tiers**: a fast gateway
/// wins more often than a slow one, yet no peer holds a deterministic slot,
/// because prohibition 1 forbids a speed trap from pinning its position.
/// Candidates the ranking discarded as bad stay discarded, while the remaining
/// non-bad ones keep a random order of their own so that a thin profile set
/// cannot shorten the chain.
async fn rank_first_hop_tier(
    profiles: &crate::profiles::PeerProfiles,
    flags: &HashMap<[u8; 32], crate::profiles::SelectionFlags>,
    tier: Vec<i2p_core::RouterInfo>,
) -> Vec<i2p_core::RouterInfo> {
    if tier.len() <= 1 {
        return tier;
    }
    let pks: Vec<[u8; 32]> = tier
        .iter()
        .map(|ri| *ri.identity.ident_hash())
        .collect();
    let ranked = profiles.select_peers(&pks, pks.len()).await;
    let mut by_pk: HashMap<[u8; 32], i2p_core::RouterInfo> = tier
        .into_iter()
        .map(|ri| (*ri.identity.ident_hash(), ri))
        .collect();
    let mut out: Vec<i2p_core::RouterInfo> = Vec::with_capacity(by_pk.len());
    for pk in ranked {
        if let Some(ri) = by_pk.remove(&pk) {
            out.push(ri);
        }
    }
    let mut leftover: Vec<i2p_core::RouterInfo> = by_pk
        .into_iter()
        .filter(|(pk, _)| !flags.get(pk).map(|f| f.bad).unwrap_or(false))
        .map(|(_, ri)| ri)
        .collect();
    shuffle_in_place(&mut leftover);
    out.extend(leftover);
    out
}

/// The direction and wrapper topology of one hop selection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum PeerSelectionMode {
    /// An outbound path runs from us through `h_0` and onward to `h_{n-1}`, with
    /// the outbound endpoint last.
    Outbound,
    /// A wrapped inbound path is built outward from us as
    /// `[u_0, ..., u_{n-1}]` and then reversed so that the inbound gateway `u_{n-1}`
    /// leads through `u_0` back to us.
    InboundWrapped,
    /// A cold exploratory bootstrap has us dial `peers[0]` directly, after
    /// which traffic flows from `peers[0]` through `peers[n-1]` and back to us.
    InboundDirectBootstrap,
}

#[derive(Clone, Copy)]
struct PeerSelectionOptions<'a> {
    mode: PeerSelectionMode,
    wrapper_obep: Option<&'a i2p_core::RouterInfo>,
    reply_ibgw: Option<&'a i2p_core::RouterInfo>,
}

fn obep_reply_compatible(
    obep: &i2p_core::RouterInfo,
    reply_ibgw: Option<&i2p_core::RouterInfo>,
    now_secs: u64,
) -> bool {
    let Some(reply) = reply_ibgw else {
        return true;
    };
    if reply.identity.ident_hash() == obep.identity.ident_hash() {
        return true;
    }
    reply.is_reachable_from_at(obep, now_secs)
        || (reply.is_published_v4() && obep.supported_transports().has_v4())
}

fn inbound_gateway_compatible(
    ibgw: &i2p_core::RouterInfo,
    wrapper_obep: Option<&i2p_core::RouterInfo>,
    now_secs: u64,
) -> bool {
    let Some(wrapper) = wrapper_obep else {
        return true;
    };
    if wrapper.identity.ident_hash() == ibgw.identity.ident_hash() {
        return true;
    }
    ibgw.is_reachable_from_at(wrapper, now_secs) && !ibgw.is_nat2nat_only(wrapper)
}

fn forward_reach_ok(
    sender: &i2p_core::RouterInfo,
    receiver: &i2p_core::RouterInfo,
    now_secs: u64,
) -> bool {
    !receiver.is_hidden()
        && receiver.is_reachable_from_at(sender, now_secs)
        && !receiver.is_nat2nat_only(sender)
}

fn inward_reach_ok(
    sender: &i2p_core::RouterInfo,
    receiver: &i2p_core::RouterInfo,
    now_secs: u64,
) -> bool {
    !sender.is_hidden()
        && receiver.is_reachable_from_at(sender, now_secs)
        && !sender.is_nat2nat_only(receiver)
        && !sender.reachable_transports_at(now_secs).is_empty()
}

fn inbound_gateway_published(ri: &i2p_core::RouterInfo, require_v4: bool) -> bool {
    if require_v4 {
        ri.is_published_v4()
    } else {
        !ri.published_transports().is_empty()
    }
}

/// The per-hop filter rejects a high-congestion peer, although the `D` flag
/// excludes such peers only from client tunnels; when `avoid_same` is set, it
/// also rejects a peer on the previous hop's `/24` or `/56` subnet, or in the
/// same family, as the reserved-hop rule requires.
fn hop_acceptable(
    ri: &i2p_core::RouterInfo,
    prev: Option<&i2p_core::RouterInfo>,
    avoid_same: bool,
    client_pool: bool,
) -> bool {
    // The minimum allowed router version is `0.9.58`: the `router.version`
    // property is parsed into a version tuple, and when the property is absent the
    // version is treated as zero, which means a missing property counts as too old
    // as well.
    if !ri.version_tuple().map(|v| v >= (0, 9, 58)).unwrap_or(false) {
        return false;
    }
    // A hidden router is never usable as a tunnel hop or gateway, so every hop
    // filter turns it away.
    if ri.is_hidden() {
        return false;
    }
    if ri.is_high_congestion(client_pool) {
        return false;
    }
    if avoid_same {
        if let Some(p) = prev {
            if ri.is_same_subnet(p) {
                return false;
            }
            if let (Some(a), Some(b)) = (ri.properties.get("family"), p.properties.get("family")) {
                if a == b {
                    return false;
                }
            }
        }
    }
    true
}

/// The default IP restriction is two, which masks IPv4 addresses to the
/// class-B `/16` group: for a tunnel longer than one hop, no two hops may share a
/// masked IP group, the same port, or the same family, and the selection threads a
/// set of those keys through every choice whenever the restriction is greater
/// than zero.
const DEFAULT_IP_RESTRICTION: usize = 2;

/// The per-subnet session cap is three: a first-hop candidate whose
/// subnetwork already carries more than this many of our active sessions is
/// skipped, so one neighborhood cannot hold an outsized share of our first
/// hops.
const MAX_NUM_CONNECTIONS_FROM_SUBNET_FOR_PEER: usize = 3;

/// One key in the masked-IP set is an address masked to its class (two bytes
/// for IPv4, giving a `/16` group, while the mask is doubled for IPv6 to give a
/// `/32` group), a published port, or a router family.
#[derive(PartialEq, Eq, Hash, Clone)]
enum MaskKey {
    V4([u8; 2]),
    V6([u8; 4]),
    Port(u16),
    Family(String),
}

/// Collects every mask key a router contributes: each published address adds
/// its masked IP and port, and the router adds its family as well.
fn mask_keys(ri: &i2p_core::RouterInfo, mask_bytes: usize) -> Vec<MaskKey> {
    let mut keys = Vec::new();
    for a in &ri.addresses {
        if let Some(host) = a.get_option("host") {
            if let Ok(ip) = host.parse::<std::net::IpAddr>() {
                match ip {
                    std::net::IpAddr::V4(v4) => {
                        let o = v4.octets();
                        let n = mask_bytes.min(2);
                        let mut m = [0u8; 2];
                        m[..n].copy_from_slice(&o[..n]);
                        keys.push(MaskKey::V4(m));
                    }
                    std::net::IpAddr::V6(v6) => {
                        let o = v6.octets();
                        let n = (mask_bytes * 2).min(4);
                        let mut m = [0u8; 4];
                        m[..n].copy_from_slice(&o[..n]);
                        keys.push(MaskKey::V6(m));
                    }
                }
            }
        }
        if let Some(port) = a.get_option("port").and_then(|p| p.parse::<u16>().ok()) {
            if port > 0 {
                keys.push(MaskKey::Port(port));
            }
        }
    }
    if let Some(f) = ri.properties.get("family") {
        if !f.is_empty() {
            keys.push(MaskKey::Family(f.clone()));
        }
    }
    keys
}

/// Returns the subnetwork address of a peer, using `/24` for IPv4 and `/56`
/// for IPv6; the closest equivalent to a live session endpoint here is the
/// published `host`, so a peer without one yields `None` and is not held to the
/// subnet cap.
fn subnet_address(ri: &i2p_core::RouterInfo) -> Option<std::net::IpAddr> {
    let host = ri.addresses.iter().find_map(|a| a.get_option("host"))?;
    let ip = host.parse::<std::net::IpAddr>().ok()?;
    Some(match ip {
        std::net::IpAddr::V4(v4) => {
            let o = v4.octets();
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(o[0], o[1], o[2], 0))
        }
        std::net::IpAddr::V6(v6) => {
            let o = v6.octets();
            let mut m = [0u8; 16];
            m[..7].copy_from_slice(&o[..7]); // The mask keeps seven bytes, which is the `/56` subnetwork prefix.
            std::net::IpAddr::V6(std::net::Ipv6Addr::from(m))
        }
    })
}

impl Default for TunnelPoolConfig {
    fn default() -> Self {
        Self {
            tunnel_count: 2,
            inbound_count: None,
            outbound_count: None,
            inbound_backup_quantity: 0,
            outbound_backup_quantity: 0,
            reduce_on_idle: None,
            reduce_idle_time_ms: None,
            reduce_quantity: None,
            bandwidth_request: None,
            // The default leaves three hops in both destination directions, as the
            // settled convention now expects, where it once used two.
            tunnel_length: 3,
            outbound_length: None,
            inbound_length: None,
            outbound_length_variance: 0,
            inbound_length_variance: 0,
            // Destination pools prefer high-bandwidth peers by default, and this pool
            // follows that convention.
            is_high_bandwidth: true,
            // The maximum tunnel lifetime is 660 seconds, the standard expiration
            // timeout.
            tunnel_max_age_ms: 660_000,
            // Ninety seconds of recreation headroom on a 660-second lifetime puts
            // replacement at about 570 seconds, or eighty-six percent of the way through.
            preemptive_rotation_pct: 86,
            avoid_same_family: true,
            strict_length: false,
        }
    }
}

impl TunnelPoolConfig {
    /// Derives the exploratory-pool settings from the router configuration, so
    /// that startup and live tuning from the web console share one mapping.
    pub fn exploratory_from(cfg: &i2p_config::Config) -> Self {
        Self {
            tunnel_count: cfg
                .exploratory_tunnels
                .unwrap_or(DEFAULT_EXPLORATORY_TUNNELS) as usize,
            outbound_length: Some(
                cfg.exploratory_out_hops
                    .unwrap_or(DEFAULT_EXPLORATORY_OUT_HOPS) as usize,
            ),
            inbound_length: Some(
                cfg.exploratory_in_hops
                    .unwrap_or(DEFAULT_EXPLORATORY_IN_HOPS) as usize,
            ),
            // The exploratory outbound pool never randomises and keeps a variance of
            // zero, while the exploratory inbound pool varies its length by one.
            outbound_length_variance: cfg
                .tunnel_length_variance
                .map(|v| v as usize)
                .unwrap_or(0),
            inbound_length_variance: cfg
                .tunnel_length_variance
                .map(|v| v as usize)
                .unwrap_or(1),
            ..Default::default()
        }
    }

    /// Derives the client, or destination, pool settings from the router
    /// configuration.
    pub fn client_from(cfg: &i2p_config::Config) -> Self {
        Self {
            tunnel_count: cfg.client_tunnels.unwrap_or(DEFAULT_CLIENT_TUNNELS) as usize,
            outbound_length: Some(cfg.client_out_hops.unwrap_or(DEFAULT_CLIENT_OUT_HOPS) as usize),
            inbound_length: Some(cfg.client_in_hops.unwrap_or(DEFAULT_CLIENT_IN_HOPS) as usize),
            // Client pools keep a length variance of zero in both directions, as the
            // settled convention expects.
            outbound_length_variance: cfg
                .tunnel_length_variance
                .map(|v| v as usize)
                .unwrap_or(0),
            inbound_length_variance: cfg
                .tunnel_length_variance
                .map(|v| v as usize)
                .unwrap_or(0),
            ..Default::default()
        }
    }
}

/// The tunnel counts of one pool at a single instant: `active_*` counts every
/// promoted tunnel in the pool, while `usable_*` counts only those that pass the
/// manager's usability rules.
#[derive(Debug, Clone, Default)]
pub struct PoolTunnelSnapshot {
    pub id: String,
    pub pool_id: PoolId,
    pub config: TunnelPoolConfig,
    pub outbound_total: usize,
    pub inbound_total: usize,
    pub active_out: usize,
    pub active_in: usize,
    pub usable_out: usize,
    pub usable_in: usize,
}

/// A consistent snapshot over every pool at one `now_ms`, used both by the
/// `tunnel_pools[]` rows and by the aggregated `tunnels_usable_*` resources.
#[derive(Debug, Clone, Default)]
pub struct TunnelPoolsSnapshot {
    pub pools: Vec<PoolTunnelSnapshot>,
    pub usable_out: usize,
    pub usable_in: usize,
}

/// An outbound tunnel in the pool, holding the identifiers, timestamps, and
/// counters the pool keeps beside it.
#[derive(Debug, Clone)]
pub struct PoolOutboundTunnel {
    /// The tunnel identifier, which is the build message identifier and serves as
    /// the manager's lookup key.
    pub tunnel_id: u32,
    /// The receive tunnel identifier assigned by the gateway, written into
    /// `TunnelData.tunnelID` on every packet sent through the tunnel.
    #[allow(dead_code)] // Retained after review; the field remains part of the public tunnel record.
    pub gateway_tunnel_id: u32,
    /// The identity hash of the first hop peer on this tunnel's path.
    #[allow(dead_code)] // Retained deliberately after review, so the first-hop identity stays visible to callers.
    pub first_hop: [u8; 32],
    /// The moment this tunnel was created, in milliseconds since the Unix epoch.
    pub created_ms: u64,
    /// The moment this tunnel was promoted to active, in milliseconds since the
    /// Unix epoch, when that has happened.
    pub promoted_ms: Option<u64>,
    /// The generation of the manager row to which this entry is bound, starting
    /// at `0` until a pool sync matches it; a mismatch means the build identifier was
    /// reused by a new row and this entry is stale.
    pub generation: u64,
    /// The number of messages sent through this tunnel.
    #[allow(dead_code)] // Retained after review so the per-tunnel message count stays part of the record.
    pub messages_sent: u64,
    /// The number of bytes sent through this tunnel.
    #[allow(dead_code)] // Retained after review so the per-tunnel byte count remains available.
    pub bytes_sent: u64,
}

/// An inbound tunnel in the pool, together with its gateway, its timestamps,
/// and the traffic it has carried.
#[derive(Debug, Clone)]
pub struct PoolInboundTunnel {
    /// The tunnel identifier, which here is the tunnel identifier assigned by the
    /// gateway.
    pub tunnel_id: u32,
    /// The identity hash of the gateway peer that opens this inbound path.
    #[allow(dead_code)] // Retained after review, because callers still read the gateway identity from this record.
    pub gateway: [u8; 32],
    /// The moment this tunnel was created, in milliseconds since the Unix epoch.
    pub created_ms: u64,
    /// The moment this tunnel was promoted to active, in milliseconds since the
    /// Unix epoch, when that has happened.
    pub promoted_ms: Option<u64>,
    /// The generation of the manager row binding this entry, `0` until the pool
    /// sync matches it; when the generations differ, the build identifier has been
    /// reused by a new row and the entry is stale.
    pub generation: u64,
    /// The number of messages received through this tunnel.
    #[allow(dead_code)] // Retained after review so the inbound message count remains exposed.
    pub messages_received: u64,
    /// The number of bytes received through this tunnel.
    #[allow(dead_code)] // Retained after review so the inbound byte count stays readable.
    pub bytes_received: u64,
}

/// The lifetime statistics a pool keeps, from the tunnels it built and lost to
/// the traffic that passed through them.
#[derive(Debug, Clone, Default)]
pub struct TunnelPoolStats {
    /// The number of outbound tunnels currently listed in the pool.
    #[allow(dead_code)] // Retained after review as part of the pool's public statistics.
    pub outbound_count: usize,
    /// The number of inbound tunnels currently listed in the pool.
    #[allow(dead_code)] // Retained after review so the inbound total stays visible.
    pub inbound_count: usize,
    /// The total number of messages sent through the pool.
    pub messages_sent: u64,
    /// The total number of messages received through the pool.
    pub messages_received: u64,
    /// The total number of bytes sent through the pool.
    pub bytes_sent: u64,
    /// The total number of bytes received through the pool.
    pub bytes_received: u64,
    /// The number of tunnels the pool has built over its lifetime.
    pub tunnels_built: u64,
    /// The number of tunnel builds that failed over the pool's lifetime.
    pub tunnels_failed: u64,
    /// The number of builds deferred before peer selection because a required
    /// support tunnel was missing, whether a reply path for an outbound build or a
    /// wrapper for an inbound one.
    pub dependency_deferred: u64,
}

/// A pool of inbound and outbound tunnels kept for one client, one hosted
/// service, or the router itself.
#[derive(Clone)]
pub struct TunnelPool {
    /// The pool identifier, such as `exploratory`, `client-0`, or `sam-1`.
    id: String,
    /// The tunnel-pool identity: the destination or router hash for which every
    /// tunnel in this pool is built.
    pool_id: PoolId,
    /// The pool configuration, held behind a lock so live tuning can replace it.
    config: Arc<RwLock<TunnelPoolConfig>>,
    /// The outbound tunnels the pool currently tracks.
    outbound: Arc<Mutex<Vec<PoolOutboundTunnel>>>,
    /// The inbound tunnels the pool currently tracks.
    inbound: Arc<Mutex<Vec<PoolInboundTunnel>>>,
    /// The lifetime statistics of this pool.
    stats: Arc<RwLock<TunnelPoolStats>>,
    /// A per-pool random offset that makes this pool begin rotating its tunnels
    /// between zero and ninety seconds earlier than the percentage alone would allow,
    /// applied as `expireAfter = now + skew`; without it, every pool created or
    /// refilled at the same moment would rotate at the same moment, and builds would
    /// gather in a knot instead of spreading across the window.
    rotation_skew_ms: u64,
    /// When this pool last carried client traffic, in milliseconds since the Unix
    /// epoch; an idle non-publishing client pool hibernates down to
    /// [`STANDBY_TUNNEL_COUNT`] tunnels per direction instead of rebuilding `3 + 3`
    /// around the clock.
    last_activity_ms: Arc<AtomicU64>,
    /// Whether idleness may put this pool into standby; only purely client,
    /// non-published pools qualify, because the router's `exploratory` pool and every
    /// published destination (`publish_leaseset == true`) keep their full tunnel count
    /// since their tunnels are announced to the network.
    standby_capable: Arc<AtomicBool>,
    /// Whether `config.reduce_on_idle` explicitly locked `standby_capable`, so
    /// the default non-publishing policy cannot overwrite a client's deliberate
    /// choice.
    standby_explicit: Arc<AtomicBool>,
    /// The configured idle threshold in milliseconds after which standby begins
    /// (`i2cp.reduceIdleTime`).
    idle_standby_ms: Arc<AtomicU64>,
    /// The configured number of tunnels per direction kept during standby
    /// (`i2cp.reduceQuantity`).
    standby_quantity: Arc<std::sync::atomic::AtomicUsize>,
    /// The shared wake-up of the pool maintenance loop, rung so that a pool
    /// leaving standby is refilled at once rather than at the next timer tick.
    deficit_notify: Arc<Notify>,
    /// Whether this pool has ever carried client traffic since it was created, a
    /// fact the idle proxy rotation consults so that it rotates only identities that
    /// were actually used instead of churning unused standby pools every thirty
    /// minutes.
    has_traffic: Arc<AtomicBool>,
}

/// The idle time after which a non-publishing client pool hibernates to
/// [`STANDBY_TUNNEL_COUNT`] tunnels per direction, set to one full tunnel lifetime
/// of ten minutes so that excess tunnels from before standby expire naturally
/// within about twenty minutes of inactivity.
pub const CLIENT_POOL_IDLE_STANDBY_MS: u64 = 10 * 60 * 1000;

/// The number of tunnels per direction a hibernating client pool keeps: one warm
/// tunnel answers the first request without waiting for a build, while the other
/// two thirds of the background builds stop.
pub const STANDBY_TUNNEL_COUNT: usize = 1;

/// The upper bound of [`TunnelPool::rotation_skew_ms`], fixed at ninety
/// thousand milliseconds so the per-pool skew stays within the conventional
/// ninety-second range.
const ROTATION_SKEW_MAX_MS: u64 = 90_000;

/// Collects the peers and masked IP groups already carrying this pool's live
/// tunnels in one direction, so a new client-pool tunnel avoids both and a handful
/// of fast hosts cannot own several parallel tunnels of the same pool. Ports and
/// family names are deliberately absent from this cross-tunnel footprint, which
/// holds only peers and `/16` or `/32` subnets.
async fn pool_footprint(
    netdb: &NetDb,
    chains: &[Vec<[u8; 32]>],
) -> (HashSet<[u8; 32]>, HashSet<MaskKey>) {
    let hashes: Vec<[u8; 32]> = chains.iter().flatten().copied().collect();
    if hashes.is_empty() {
        return (HashSet::new(), HashSet::new());
    }
    let ris = netdb.get_many(&hashes).await;
    let mut masks = HashSet::new();
    for ri in &ris {
        for key in mask_keys(ri, DEFAULT_IP_RESTRICTION) {
            if matches!(key, MaskKey::V4(_) | MaskKey::V6(_)) {
                masks.insert(key);
            }
        }
    }
    (hashes.into_iter().collect(), masks)
}

/// The result of checking a router's `family` claim against the registered
/// family signing keys.
enum FamilyClaim {
    /// The router advertises no family at all.
    None,
    /// A consistent claim, either verified or unverifiable for lack of a signing
    /// key; in the latter case the conservative name-collision rule still applies.
    Member(String),
    /// The family's signing key is known and `family.sig` does not verify, which
    /// means the peer is lying about its operator and must be skipped.
    Forged,
}

impl TunnelPool {
    /// Creates a new tunnel pool with the default configuration.
    #[allow(dead_code)] // Retained after review as a convenient constructor for callers outside this module.
    pub fn new(id: impl Into<String>) -> Self {
        Self::with_pool_id(id, [0u8; 32], TunnelPoolConfig::default())
    }

    /// Creates a new tunnel pool with the supplied configuration and a zeroed
    /// pool identity.
    #[allow(dead_code)] // Retained after review so configured pools can still be built directly.
    pub fn with_config(id: impl Into<String>, config: TunnelPoolConfig) -> Self {
        Self::with_pool_id(id, [0u8; 32], config)
    }

    /// Creates a pool tied to a destination or router identity hash: every
    /// tunnel it builds carries that pool identity, and its lease candidates come
    /// only from its own inbound tunnels.
    pub fn with_pool_id(id: impl Into<String>, pool_id: PoolId, config: TunnelPoolConfig) -> Self {
        let standby_explicit = config.reduce_on_idle.is_some();
        let standby_capable = config.reduce_on_idle.unwrap_or(false);
        let idle_standby_ms = config
            .reduce_idle_time_ms
            .unwrap_or(CLIENT_POOL_IDLE_STANDBY_MS)
            .max(60_000);
        let standby_quantity = config
            .reduce_quantity
            .unwrap_or(STANDBY_TUNNEL_COUNT)
            .max(1);
        Self {
            id: id.into(),
            pool_id,
            config: Arc::new(RwLock::new(config)),
            outbound: Arc::new(Mutex::new(Vec::new())),
            inbound: Arc::new(Mutex::new(Vec::new())),
            stats: Arc::new(RwLock::new(TunnelPoolStats::default())),
            rotation_skew_ms: rand::random::<u64>() % ROTATION_SKEW_MAX_MS,
            last_activity_ms: Arc::new(AtomicU64::new(now_ms())),
            standby_capable: Arc::new(AtomicBool::new(standby_capable)),
            standby_explicit: Arc::new(AtomicBool::new(standby_explicit)),
            idle_standby_ms: Arc::new(AtomicU64::new(idle_standby_ms)),
            standby_quantity: Arc::new(std::sync::atomic::AtomicUsize::new(standby_quantity)),
            deficit_notify: Arc::new(Notify::new()),
            has_traffic: Arc::new(AtomicBool::new(false)),
        }
    }

    /// Attaches the shared maintenance wake-up
    /// ([`TunnelPoolManager::deficit_notify`]) in builder form, so the plain
    /// constructors keep their original signatures.
    pub fn with_deficit_notify(mut self, notify: Arc<Notify>) -> Self {
        self.deficit_notify = notify;
        self
    }

    /// Allows or forbids standby hibernation for this pool, unless the session
    /// explicitly configured `i2cp.reduceOnIdle`, in which case the session's choice
    /// stands.
    pub fn set_standby_capable(&self, capable: bool) {
        if !self.standby_explicit.load(Ordering::Relaxed) {
            self.standby_capable.store(capable, Ordering::Relaxed);
        }
    }

    /// Places a standby-capable pool directly into standby, as when an idle proxy
    /// pool has just been rotated, so it maintains only `standby_quantity` warm
    /// tunnels per direction until real traffic wakes it.
    pub fn enter_standby(&self) {
        let threshold = self.idle_standby_ms.load(Ordering::Relaxed);
        self.last_activity_ms
            .store(now_ms().saturating_sub(threshold), Ordering::Relaxed);
    }

    /// Whether this pool has carried any client traffic since it was created.
    pub fn has_traffic(&self) -> bool {
        self.has_traffic.load(Ordering::Relaxed)
    }

    /// The number of milliseconds elapsed since this pool last recorded client
    /// activity.
    pub fn idle_ms(&self) -> u64 {
        now_ms().saturating_sub(self.last_activity_ms.load(Ordering::Relaxed))
    }

    /// Records client traffic on this pool; a pool that was hibernating resumes its
    /// full tunnel count and rings the maintenance loop at once, so the refill does
    /// not wait out the `8.5..12.5 s` timer.
    pub fn touch_activity(&self) {
        self.has_traffic.store(true, Ordering::Relaxed);
        let now = now_ms();
        let previous = self.last_activity_ms.swap(now, Ordering::Relaxed);
        let threshold = self.idle_standby_ms.load(Ordering::Relaxed);
        if self.standby_capable.load(Ordering::Relaxed)
            && now.saturating_sub(previous) >= threshold
        {
            self.deficit_notify.notify_one();
        }
    }

    /// Whether this pool is currently hibernating, which is to say idle for
    /// `idle_standby_ms` and permitted to sleep.
    pub fn in_standby(&self) -> bool {
        let threshold = self.idle_standby_ms.load(Ordering::Relaxed);
        self.standby_capable.load(Ordering::Relaxed)
            && now_ms().saturating_sub(self.last_activity_ms.load(Ordering::Relaxed)) >= threshold
    }

    /// The number of tunnels per direction this pool should maintain at this
    /// moment, after any standby reduction.
    fn effective_target(&self, configured: usize) -> usize {
        if self.in_standby() {
            configured.min(self.standby_quantity.load(Ordering::Relaxed))
        } else {
            configured
        }
    }

    /// The age at which this pool begins replacing an established tunnel:
    /// `preemptive_rotation_pct` of the maximum age, pulled `rotation_skew_ms`
    /// earlier. The skew only moves the window earlier, being subtracted from the
    /// time left, so it can never make a tunnel expire before its successor is
    /// promoted; the floor at half the lifetime merely keeps an unusual configuration
    /// from rotating for the tunnel's entire life.
    fn rotation_threshold(&self, config: &TunnelPoolConfig) -> u64 {
        let max_age = config.tunnel_max_age_ms;
        max_age
            .saturating_mul(config.preemptive_rotation_pct as u64)
            .saturating_div(100)
            .saturating_sub(self.rotation_skew_ms)
            .max(max_age / 2)
    }

    /// Returns the identifier of this pool.
    pub fn id(&self) -> &str {
        &self.id
    }

    /// Returns the identity hash of this pool.
    pub fn pool_id(&self) -> PoolId {
        self.pool_id
    }

    /// Returns a copy of the pool configuration.
    pub async fn config(&self) -> TunnelPoolConfig {
        self.config.read().await.clone()
    }

    /// Updates the pool configuration in place.
    pub async fn set_config(&self, config: TunnelPoolConfig) {
        if let Some(enabled) = config.reduce_on_idle {
            self.standby_explicit.store(true, Ordering::Relaxed);
            self.standby_capable.store(enabled, Ordering::Relaxed);
        }
        if let Some(idle_ms) = config.reduce_idle_time_ms {
            self.idle_standby_ms
                .store(idle_ms.max(60_000), Ordering::Relaxed);
        }
        if let Some(qty) = config.reduce_quantity {
            self.standby_quantity.store(qty.max(1), Ordering::Relaxed);
        }
        *self.config.write().await = config;
    }

    /// Returns the number of outbound tunnels currently held by the pool.
    #[allow(dead_code)] // Retained after review so the outbound count remains part of the public API.
    pub async fn outbound_count(&self) -> usize {
        self.outbound.lock().await.len()
    }

    /// Returns the number of inbound tunnels currently held by the pool.
    #[allow(dead_code)] // Retained after review so the inbound count remains part of the public API.
    pub async fn inbound_count(&self) -> usize {
        self.inbound.lock().await.len()
    }

    /// Returns a copy of every outbound tunnel the pool tracks.
    pub async fn outbound_tunnels(&self) -> Vec<PoolOutboundTunnel> {
        self.outbound.lock().await.clone()
    }

    /// Returns a copy of every inbound tunnel the pool tracks.
    pub async fn inbound_tunnels(&self) -> Vec<PoolInboundTunnel> {
        self.inbound.lock().await.clone()
    }

    #[cfg(test)]
    pub(crate) async fn test_set_tunnels(
        &self,
        outbound_entries: Vec<PoolOutboundTunnel>,
        inbound_entries: Vec<PoolInboundTunnel>,
    ) {
        *self.outbound.lock().await = outbound_entries;
        *self.inbound.lock().await = inbound_entries;
    }

    /// Returns a snapshot of the pool's lifetime statistics.
    #[allow(dead_code)] // Retained after review so the statistics snapshot stays reachable.
    pub async fn stats(&self) -> TunnelPoolStats {
        self.stats.read().await.clone()
    }

    /// The hop chains of this pool's live outbound tunnels, meaning those that
    /// are neither suspect nor expiring.
    ///
    /// Client pools use these chains as the diversity footprint for a new one: a
    /// peer or `/16` subnet that already carries one of this pool's tunnels must
    /// not carry another. Exploratory pools are exempt, since they are the router's
    /// own path and deliberately cover many subnets.
    ///
    /// The `ids` arrive already filtered by the caller, which reads them under the
    /// pool lock; the chains themselves are fetched in one manager lock.
    async fn live_outbound_chains(
        &self,
        tunnel_mgr: &TunnelManager,
        ids: &[u32],
    ) -> Vec<Vec<[u8; 32]>> {
        let _ = (tunnel_mgr, ids);
        #[cfg(not(feature = "spec-tunnels"))]
        {
            Vec::new()
        }
        #[cfg(feature = "spec-tunnels")]
        {
            if self.id == "exploratory" {
                return Vec::new();
            }
            tunnel_mgr
                .outbound_chains(ids)
                .await
                .into_iter()
                .filter(|c| !c.is_empty())
                .collect()
        }
    }

    /// The inbound counterpart of [`Self::live_outbound_chains`], returning the
    /// chains of established inbound tunnels.
    async fn live_inbound_chains(&self, tunnel_mgr: &TunnelManager, ids: &[u32]) -> Vec<Vec<[u8; 32]>> {
        let _ = (tunnel_mgr, ids);
        #[cfg(not(feature = "spec-tunnels"))]
        {
            Vec::new()
        }
        #[cfg(feature = "spec-tunnels")]
        {
            if self.id == "exploratory" {
                return Vec::new();
            }
            tunnel_mgr
                .inbound_chains(ids)
                .await
                .into_iter()
                .filter(|c| !c.is_empty())
                .collect()
        }
    }
}

/// A shared raw peer snapshot captured once per `ensure_all_pools` pass.
///
/// It holds only an unordered list of active-session `RouterInfo`s, precomputed
/// active-session subnet counts, profile selection flags, the Sybil exclusion
/// set, and a note of whether our own `RouterInfo` publishes a transport. Each
/// pool filters this read-only view with its own rules (`is_client_pool`,
/// `pool_footprint`, bandwidth tiering) and applies an **independent CSPRNG
/// shuffle** through `rand::rng()`, so sibling client pools never share a hop
/// order.
struct PoolPassPeerSnapshot {
    active_ris: Vec<i2p_core::RouterInfo>,
    subnet_counts: std::collections::HashMap<std::net::IpAddr, usize>,
    active_flags: std::collections::HashMap<[u8; 32], crate::profiles::SelectionFlags>,
    sybil_flagged: HashSet<[u8; 32]>,
    router_published: bool,
}

impl PoolPassPeerSnapshot {
    async fn capture(ctx: &RouterContext, netdb: &NetDb) -> Self {
        let active: Vec<[u8; 32]> = ctx.active_peer_set().await.into_iter().collect();
        netdb.set_active_sessions_hint(active.len());
        let active_ris = netdb.get_many(&active).await;
        let mut subnet_counts: std::collections::HashMap<std::net::IpAddr, usize> =
            std::collections::HashMap::new();
        for ri in &active_ris {
            if let Some(net) = subnet_address(ri) {
                *subnet_counts.entry(net).or_insert(0) += 1;
            }
        }
        let caps: Vec<([u8; 32], String)> = active_ris
            .iter()
            .map(|ri| (*ri.identity.ident_hash(), ri.capabilities()))
            .collect();
        let batch: Vec<(&[u8; 32], &str)> = caps.iter().map(|(pk, c)| (pk, c.as_str())).collect();
        let active_flags = ctx.profiles().selection_snapshot(&batch).await;
        let sybil_flagged = ctx.sybil().flagged_snapshot();
        let router_published = i2p_core::RouterInfo::deserialize(&ctx.local_routerinfo_bytes().await)
            .map(|ri| !ri.published_transports().is_empty())
            .unwrap_or(false);
        Self {
            active_ris,
            subnet_counts,
            active_flags,
            sybil_flagged,
            router_published,
        }
    }
}

/// Builds outbound tunnels until the pool reaches its configured count, using
/// the shared peer snapshot when one has already been captured for this pass.
impl TunnelPool {
    async fn ensure_outbound_count_with_snapshot(
        &self,
        ctx: &RouterContext,
        tunnel_mgr: &TunnelManager,
        netdb: &NetDb,
        budget: &mut usize,
        mut pass_snapshot: Option<&mut Option<PoolPassPeerSnapshot>>,
    ) -> Result<usize> {
        if ctx.is_shutdown_requested() {
            return Ok(0);
        }
        let config = self.config.read().await;
        // A hibernating client pool keeps only `standby_quantity` warm tunnels per
        // direction rather than the full `quantity + backupQuantity`.
        let base_outbound = config
            .outbound_count
            .unwrap_or(config.tunnel_count)
            .saturating_add(config.outbound_backup_quantity)
            .min(8);
        let target = self.effective_target(base_outbound);
        // The outbound length comes from its own directional setting rather than the
        // shared tunnel length.
        let tunnel_length = config.outbound_length.unwrap_or(config.tunnel_length);
        let length_variance = config.outbound_length_variance;
        let max_age = config.tunnel_max_age_ms;
        let rotation_threshold = self.rotation_threshold(&config);
        let rotation_enabled = config.preemptive_rotation_pct > 0;
        let strict_length = config.strict_length;
        let bandwidth_request = config.bandwidth_request;
        drop(config);

        let suspects = {
            #[cfg(feature = "spec-tunnels")]
            {
                tunnel_mgr.suspect_outbound_build_ids().await
            }
            #[cfg(not(feature = "spec-tunnels"))]
            {
                std::collections::HashSet::new()
            }
        };
        // Requires, the pool snapshot is taken under the pool mutex and the mutex
        // is released before any `initiate_build`: a build dials, waits for
        // outbound bandwidth, and hands its request to a transport for up to
        // `SESSION_SEND_TIMEOUT`, and every reader of the pool once queued behind
        // the build for that entire cycle.
        let (current, needed, chain_ids) = {
            let outbound = self.outbound.lock().await;
            // Suspect tunnels, which have failed a liveness test, are not counted as
            // current, so a replacement is built even while the dead tunnel remains listed;
            // tunnels in their last minute do not count either, because they no longer
            // carry traffic and a replacement is due now.
            let now = now_ms();
            let expiring_after = max_age.saturating_sub(60_000);
            let current = outbound
                .iter()
                .filter(|t| !suspects.contains(&t.tunnel_id))
                .filter(|t| now.saturating_sub(t.created_ms) < expiring_after)
                .count();
            let mut needed = target.saturating_sub(current);

            // Preemptive rotation keeps successors ready before expiration: when the
            // pool is at full strength and an established tunnel approaches `max_age`, one
            // replacement build starts now so that its successor is promoted before the old
            // tunnel is pruned. Without this, a churning network once left the pool without
            // tunnels for minutes, since replacements began only after expiry, a behaviour
            // observed live.
            if needed == 0 && current == target && rotation_enabled {
                let now = now_ms();
                let (nearing, pending) = rotation_due_count(
                    &outbound
                        .iter()
                        .map(|t| (t.promoted_ms, t.created_ms))
                        .collect::<Vec<_>>(),
                    now,
                    rotation_threshold,
                    max_age,
                );
                // Every tunnel inside the rotation window is replaced, less the builds
                // already on their way, yet the pool is never allowed to grow past `target + 3`
                // (see `rotation_build_slots`).
                let slots = rotation_build_slots(outbound.len(), target);
                let due = nearing.saturating_sub(pending).min(slots);
                if due > 0 {
                    needed = due.min(TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS);
                    debug!(
                        pool = %self.id,
                        nearing,
                        pending,
                        slots,
                        building = needed,
                        "preemptive rotation: building outbound replacements"
                    );
                }
            }
            // These are the live tunnels whose chains a new build must avoid,
            // fetched below in one manager lock.
            let chain_ids: Vec<u32> = outbound
                .iter()
                .filter(|t| !suspects.contains(&t.tunnel_id))
                .filter(|t| now.saturating_sub(t.created_ms) < expiring_after)
                .map(|t| t.tunnel_id)
                .collect();
            (current, needed, chain_ids)
        };

        if needed == 0 {
            return Ok(0);
        }
        // The router-wide build allowance caps how many builds may be in flight at
        // once, so a pool stops as soon as its share is spent.
        if *budget == 0 {
            debug!(pool = %self.id, needed, "build budget exhausted (outbound)");
            return Ok(0);
        }
        // The support route is checked before peer selection so that a missing
        // reply tunnel is counted once as a deferred dependency instead of locally
        // failing every build retry.
        if !tunnel_mgr.can_build_outbound(ctx, self.pool_id).await {
            self.stats.write().await.dependency_deferred += 1;
            tunnel_mgr.note_build_skipped_no_reply().await;
            debug!(
                pool = %self.id,
                "outbound build deferred: no inbound tunnel for the reply path"
            );
            return Ok(0);
        }

        // These are the hop chains of the pool's live tunnels; a new chain avoids
        // their peers and `/16` masks so a handful of fast hosts cannot own the
        // whole pool.
        let mut existing_chains = self
            .live_outbound_chains(tunnel_mgr, &chain_ids)
            .await;

        let mut built = 0;
        // At most three build requests are fired per direction and cycle, so the
        // whole backlog is never released at once.
        let per_cycle = needed
            .min(TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS)
            .min(*budget);
        if per_cycle > 0 {
            if let Some(slot) = pass_snapshot.as_deref_mut() {
                if slot.is_none() {
                    *slot = Some(PoolPassPeerSnapshot::capture(ctx, netdb).await);
                }
            }
        }
        let pass_ref = pass_snapshot.as_deref().and_then(|o| o.as_ref());
        for _ in 0..per_cycle {
            // Every build, whether a replacement or a rotation, selects fresh
            // peers: recreating a failed tunnel along its old path would only
            // return the dropping hops to service and stretch one fixed chain
            // beyond its natural lifetime.
            let requested = varied_length(tunnel_length, length_variance);
            let mut peers = self
                .select_outbound_peers_with_snapshot(
                    ctx,
                    netdb,
                    tunnel_mgr,
                    requested,
                    &existing_chains,
                    pass_ref,
                )
                .await;
            if peers.is_empty() {
                warn!(pool = %self.id, "no peers available for tunnel building");
                break;
            }
            note_chain_selection(requested, peers.len());
            if strict_length && peers.len() < requested {
                // A strict-length policy defers the build rather than placing a
                // shorter path into service, and the next pass retries with a fresh
                // selection.
                if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Builds) {
                    i2p_metrics::METRICS.tunnel_strict_deferred.inc();
                }
                debug!(
                    pool = %self.id,
                    requested,
                    got = peers.len(),
                    "strict tunnel length unavailable; deferring outbound build"
                );
                break;
            }

            let mut handle = {
                let first_hop = peers[0];
                {
                    let t0 = std::time::Instant::now();
                    let h = tunnel_mgr
                        .initiate_build_with_bandwidth(
                            ctx,
                            netdb,
                            first_hop,
                            peers.clone(),
                            false,
                            self.pool_id,
                            bandwidth_request,
                        )
                        .await;
                    // Observes, only a request that actually left the router counts
                    // as build latency, because a local refusal, whether for lack
                    // of a session or a path, would otherwise drag down the EWMA
                    // and the concurrency cap it feeds.
                    if h.is_ok() {
                        note_build_request_ms(t0.elapsed().as_millis() as u64);
                    }
                    h
                }
            };
            if let Err(e) = &handle {
                warn!(pool = %self.id, error = %e, "tunnel build failed");
                self.stats.write().await.tunnels_failed += 1;
                // A failed build receives one fresh-peer fallback per cycle instead of
                // consuming the slot outright, because a broken path is rebuilt from a new peer
                // selection rather than retried along the same hops.
                let requested = varied_length(tunnel_length, length_variance);
                peers = self
                    .select_outbound_peers_with_snapshot(
                        ctx,
                        netdb,
                        tunnel_mgr,
                        requested,
                        &existing_chains,
                        pass_ref,
                    )
                    .await;
                if peers.is_empty() {
                    continue;
                }
                note_chain_selection(requested, peers.len());
                if strict_length && peers.len() < requested {
                    if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Builds) {
                        i2p_metrics::METRICS.tunnel_strict_deferred.inc();
                    }
                    debug!(
                        pool = %self.id,
                        requested,
                        got = peers.len(),
                        "strict tunnel length unavailable; deferring outbound build"
                    );
                    continue;
                }
                let first_hop = peers[0];
                handle = {
                    let t0 = std::time::Instant::now();
                    let h = tunnel_mgr
                        .initiate_build_with_bandwidth(
                            ctx,
                            netdb,
                            first_hop,
                            peers.clone(),
                            false,
                            self.pool_id,
                            bandwidth_request,
                        )
                        .await;
                    // Only a request that left the router should count toward build
                    // latency, requires, since a local refusal from a missing
                    // session or path would otherwise weigh down the EWMA and the
                    // concurrency cap it feeds.
                    if h.is_ok() {
                        note_build_request_ms(t0.elapsed().as_millis() as u64);
                    }
                    h
                };
                if let Err(e2) = &handle {
                    warn!(pool = %self.id, error = %e2, "tunnel build failed (fresh peers)");
                    self.stats.write().await.tunnels_failed += 1;
                    continue;
                }
            }
            let handle = handle.expect("build handle checked above");
            let first_hop = peers[0];
            // The chain is now building, so later builds in this cycle must avoid it as
            // well, and not only the tunnels that already exist.
            existing_chains.push(peers.clone());

            // The pending tunnel is recorded in the pool so its early life is visible to
            // later checks.
            let tunnel = PoolOutboundTunnel {
                tunnel_id: handle.msg_id,
                gateway_tunnel_id: handle.gateway_tunnel_id,
                first_hop,
                created_ms: now_ms(),
                promoted_ms: None,
                generation: 0,
                messages_sent: 0,
                bytes_sent: 0,
            };
            *budget = budget.saturating_sub(1);
            // The pool lock is re-acquired only briefly: the handle is recorded now
            // rather than carried across the awaits of the next build.
            self.outbound.lock().await.push(tunnel);
            built += 1;
            self.stats.write().await.tunnels_built += 1;
        }

        let total_outbound = self.outbound.lock().await.len();
        info!(
            pool = %self.id,
            built,
            current,
            total = total_outbound,
            target,
            "ensured outbound tunnel count"
        );

        Ok(built)
    }
    /// Builds outbound tunnels until the pool reaches its configured count,
    /// respecting the router-wide build allowance.
    pub async fn ensure_outbound_count(
        &self,
        ctx: &RouterContext,
        tunnel_mgr: &TunnelManager,
        netdb: &NetDb,
        budget: &mut usize,
    ) -> Result<usize> {
        self.ensure_outbound_count_with_snapshot(ctx, tunnel_mgr, netdb, budget, None)
            .await
    }

    /// Builds inbound tunnels until the pool reaches its configured count,
    /// respecting the router-wide build allowance.
    pub async fn ensure_inbound_count(
        &self,
        ctx: &RouterContext,
        tunnel_mgr: &TunnelManager,
        netdb: &NetDb,
        budget: &mut usize,
    ) -> Result<usize> {
        self.ensure_inbound_count_with_snapshot(ctx, tunnel_mgr, netdb, budget, None)
            .await
    }

    async fn ensure_inbound_count_with_snapshot(
        &self,
        ctx: &RouterContext,
        tunnel_mgr: &TunnelManager,
        netdb: &NetDb,
        budget: &mut usize,
        mut pass_snapshot: Option<&mut Option<PoolPassPeerSnapshot>>,
    ) -> Result<usize> {
        if ctx.is_shutdown_requested() {
            return Ok(0);
        }
        let config = self.config.read().await;
        // The inbound side applies the same standby reduction and `backupQuantity`
        // rule as `ensure_outbound_count`.
        let base_inbound = config
            .inbound_count
            .unwrap_or(config.tunnel_count)
            .saturating_add(config.inbound_backup_quantity)
            .min(8);
        let target = self.effective_target(base_inbound);
        // The inbound length comes from its own directional setting rather than the
        // shared tunnel length.
        let tunnel_length = config.inbound_length.unwrap_or(config.tunnel_length);
        let length_variance = config.inbound_length_variance;
        let max_age = config.tunnel_max_age_ms;
        let rotation_threshold = self.rotation_threshold(&config);
        let rotation_enabled = config.preemptive_rotation_pct > 0;
        let strict_length = config.strict_length;
        let bandwidth_request = config.bandwidth_request;
        drop(config);

        let suspects = {
            #[cfg(feature = "spec-tunnels")]
            {
                tunnel_mgr.suspect_inbound_build_ids().await
            }
            #[cfg(not(feature = "spec-tunnels"))]
            {
                std::collections::HashSet::new()
            }
        };
        // Requires, the pool snapshot is taken under the pool mutex and released
        // before any `initiate_build`, following the pattern of
        // `ensure_outbound_count`.
        let (current, mut needed, chain_ids) = {
            let inbound = self.inbound.lock().await;
            // Suspect inbound tunnels are not counted as current and are replaced, and
            // the same holds for expiring tunnels in the last minute of their lives.
            let now = now_ms();
            let expiring_after = max_age.saturating_sub(60_000);
            let current = inbound
                .iter()
                .filter(|t| !suspects.contains(&t.tunnel_id))
                .filter(|t| now.saturating_sub(t.created_ms) < expiring_after)
                .count();
            let mut needed = target.saturating_sub(current);

            // Preemptive rotation follows the outbound side described at
            // `ensure_outbound_count`: a nearing inbound tunnel receives its successor before
            // it expires, so the destination keeps a valid lease through the rotation.
            if needed == 0 && current == target && rotation_enabled {
                let now = now_ms();
                let (nearing, pending) = rotation_due_count(
                    &inbound
                        .iter()
                        .map(|t| (t.promoted_ms, t.created_ms))
                        .collect::<Vec<_>>(),
                    now,
                    rotation_threshold,
                    max_age,
                );
                // The same bound applies as on the outbound side, since a replacement
                // coexists with the tunnel it replaces until that tunnel expires.
                let slots = rotation_build_slots(inbound.len(), target);
                let due = nearing.saturating_sub(pending).min(slots);
                if due > 0 {
                    needed = due.min(TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS);
                    debug!(
                        pool = %self.id,
                        nearing,
                        pending,
                        slots,
                        building = needed,
                        "preemptive rotation: building inbound replacements"
                    );
                }
            }
            let chain_ids: Vec<u32> = inbound
                .iter()
                .filter(|t| !suspects.contains(&t.tunnel_id))
                .filter(|t| now.saturating_sub(t.created_ms) < expiring_after)
                .map(|t| t.tunnel_id)
                .collect();
            (current, needed, chain_ids)
        };

        if needed == 0 {
            return Ok(0);
        }
        // The router-wide allowance limits how many builds may be in flight, so the
        // pool stops as soon as its share is consumed.
        if *budget == 0 {
            debug!(pool = %self.id, needed, "build budget exhausted (inbound)");
            return Ok(0);
        }
        // Provide, a client inbound build needs an anonymous outbound wrapper, so
        // it is deferred once rather than failing every peer selection and retrying
        // locally.
        if !tunnel_mgr.can_build_inbound(ctx, self.pool_id).await {
            self.stats.write().await.dependency_deferred += 1;
            tunnel_mgr.note_build_no_wrapper().await;
            debug!(
                pool = %self.id,
                "inbound build deferred: no outbound tunnel for the wrapper path"
            );
            return Ok(0);
        }

        // These are the hop chains of the pool's live inbound tunnels, used for the
        // in-pool diversity quota described at `ensure_outbound_count`.
        let mut existing_chains = self
            .live_inbound_chains(tunnel_mgr, &chain_ids)
            .await;

        let mut built = 0;
        // When no inbound tunnel is established but outbound tunnels exist, the pool
        // first tries paired inbound tunnels, where the inbound follows the path of an
        // established outbound tunnel in reversed hop order.
        let (established_out, established_in) =
            tunnel_mgr.established_counts(Some(&self.pool_id)).await;
        if established_in == 0 && established_out > 0 {
            let mut chains = tunnel_mgr
                .established_outbound_chains(Some(&self.pool_id))
                .await;
            if chains.is_empty() {
                // As a fallback for young pools, only the router's own exploratory
                // pool may lend a path: borrowing another client pool's outbound
                // would build this destination's inbound tunnel along the same
                // three hops and link two unrelated destinations, while the fresh
                // chain selection below keeps the pool alive without that risk.
                chains = tunnel_mgr
                    .established_outbound_chains(Some(ctx.identity().ident_hash()))
                    .await;
            }
            let paired_requested = varied_inbound_length(tunnel_length, length_variance);
            for (_out_id, chain) in chains {
                if built >= needed.min(TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS) || *budget == 0 {
                    break;
                }
                if chain.len() < paired_requested {
                    debug!(
                        pool = %self.id,
                        chain_len = chain.len(),
                        requested = paired_requested,
                        "skipping paired inbound chain shorter than requested"
                    );
                    continue;
                }
                let mut reversed = chain.clone();
                reversed.reverse();
                let first_hop = reversed[0];
                let Some(ibgw_ri) = netdb.get(&first_hop).await else {
                    continue;
                };
                if ibgw_ri.is_hidden() || ibgw_ri.published_transports().is_empty() {
                    debug!(
                        pool = %self.id,
                        "skipping paired inbound chain with hidden/unpublished gateway"
                    );
                    continue;
                }
                let paired_chain = reversed.clone();
                let build = {
                    let t0 = std::time::Instant::now();
                    let h = tunnel_mgr
                        .initiate_build_with_bandwidth(
                            ctx,
                            netdb,
                            first_hop,
                            reversed,
                            true,
                            self.pool_id,
                            bandwidth_request,
                        )
                        .await;
                    // Only a build request that left the router counts as latency,
                    // because a local refusal from a missing session or path would
                    // otherwise pull down the EWMA and the concurrency cap it
                    // feeds.
                    if h.is_ok() {
                        note_build_request_ms(t0.elapsed().as_millis() as u64);
                    }
                    h
                };
                match build {
                    Ok(handle) => {
                        existing_chains.push(paired_chain);
                        let tunnel = PoolInboundTunnel {
                            tunnel_id: handle.msg_id,
                            gateway: first_hop,
                            created_ms: now_ms(),
                            promoted_ms: None,
                            generation: 0,
                            messages_received: 0,
                            bytes_received: 0,
                        };
                        *budget = budget.saturating_sub(1);
                        self.inbound.lock().await.push(tunnel);
                        built += 1;
                        needed -= 1;
                        self.stats.write().await.tunnels_built += 1;
                        info!(
                            pool = %self.id,
                            "paired inbound tunnel initiated (reversed outbound path)"
                        );
                    }
                    Err(e) => {
                        warn!(pool = %self.id, error = %e, "paired inbound tunnel build failed");
                        self.stats.write().await.tunnels_failed += 1;
                    }
                }
            }
        }
        if needed == 0 {
            let total = self.inbound.lock().await.len();
            info!(
                pool = %self.id,
                built,
                current,
                total,
                target,
                "ensured inbound tunnel count (paired)"
            );
            return Ok(built);
        }

        let per_cycle = needed
            .min(TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS)
            .min(*budget);
        if per_cycle > 0 {
            if let Some(slot) = pass_snapshot.as_deref_mut() {
                if slot.is_none() {
                    *slot = Some(PoolPassPeerSnapshot::capture(ctx, netdb).await);
                }
            }
        }
        let pass_ref = pass_snapshot.as_deref().and_then(|o| o.as_ref());
        for _ in 0..per_cycle {
            // Every build chooses fresh peers, just as on the outbound side, and a
            // suspect path is never recreated hop for hop.
            let requested = varied_inbound_length(tunnel_length, length_variance);
            let mut peers = self
                .select_inbound_peers_with_snapshot(
                    ctx,
                    netdb,
                    tunnel_mgr,
                    requested,
                    &existing_chains,
                    pass_ref,
                )
                .await;
            if peers.is_empty() {
                warn!(pool = %self.id, "no peers available for inbound tunnel building");
                break;
            }
            note_chain_selection(requested, peers.len());
            if strict_length && peers.len() < requested {
                // The inbound side follows the same strict-length deferral as the
                // outbound side, and a shorter path is never substituted.
                if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Builds) {
                    i2p_metrics::METRICS.tunnel_strict_deferred.inc();
                }
                debug!(
                    pool = %self.id,
                    requested,
                    got = peers.len(),
                    "strict tunnel length unavailable; deferring inbound build"
                );
                break;
            }

            let mut handle = {
                let first_hop = peers[0];
                {
                    let t0 = std::time::Instant::now();
                    let h = tunnel_mgr
                        .initiate_build_with_bandwidth(
                            ctx,
                            netdb,
                            first_hop,
                            peers.clone(),
                            true,
                            self.pool_id,
                            bandwidth_request,
                        )
                        .await;
                    // Requires, a request counts toward build latency only after it
                    // leaves the router; a local refusal for want of a session or
                    // path would otherwise drag the EWMA and the concurrency cap it
                    // feeds.
                    if h.is_ok() {
                        note_build_request_ms(t0.elapsed().as_millis() as u64);
                    }
                    h
                }
            };
            if let Err(e) = &handle {
                warn!(pool = %self.id, error = %e, "inbound tunnel build failed");
                self.stats.write().await.tunnels_failed += 1;
                let requested = varied_inbound_length(tunnel_length, length_variance);
                peers = self
                    .select_inbound_peers_with_snapshot(
                        ctx,
                        netdb,
                        tunnel_mgr,
                        requested,
                        &existing_chains,
                        pass_ref,
                    )
                    .await;
                if peers.is_empty() {
                    continue;
                }
                note_chain_selection(requested, peers.len());
                if strict_length && peers.len() < requested {
                    if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Builds) {
                        i2p_metrics::METRICS.tunnel_strict_deferred.inc();
                    }
                    debug!(
                        pool = %self.id,
                        requested,
                        got = peers.len(),
                        "strict tunnel length unavailable; deferring inbound build"
                    );
                    continue;
                }
                let first_hop = peers[0];
                handle = {
                    let t0 = std::time::Instant::now();
                    let h = tunnel_mgr
                        .initiate_build_with_bandwidth(
                            ctx,
                            netdb,
                            first_hop,
                            peers.clone(),
                            true,
                            self.pool_id,
                            bandwidth_request,
                        )
                        .await;
                    // Only a request that actually departed the router contributes
                    // to the build-latency EWMA, so a local refusal caused by a
                    // missing session or path cannot depress the concurrency cap
                    // that follows it.
                    if h.is_ok() {
                        note_build_request_ms(t0.elapsed().as_millis() as u64);
                    }
                    h
                };
                if let Err(e2) = &handle {
                    warn!(pool = %self.id, error = %e2, "inbound tunnel build failed (fresh peers)");
                    self.stats.write().await.tunnels_failed += 1;
                    continue;
                }
            }
            let handle = handle.expect("build handle checked above");
            let first_hop = peers[0];
            // Later builds in this cycle must avoid this chain as well, just as they
            // avoid the tunnels already standing.
            existing_chains.push(peers.clone());

            let tunnel = PoolInboundTunnel {
                tunnel_id: handle.msg_id,
                gateway: first_hop,
                created_ms: now_ms(),
                promoted_ms: None,
                generation: 0,
                messages_received: 0,
                bytes_received: 0,
            };
            *budget = budget.saturating_sub(1);
            self.inbound.lock().await.push(tunnel);
            built += 1;
            self.stats.write().await.tunnels_built += 1;
        }

        let total_inbound = self.inbound.lock().await.len();
        info!(
            pool = %self.id,
            built,
            current,
            total = total_inbound,
            target,
            "ensured inbound tunnel count"
        );

        Ok(built)
    }

    /// Selects outbound hops with the reply-gateway identity resolved from the
    /// manager, following the `OBEP -> reply_IBGW` relation.
    async fn select_outbound_peers_with_snapshot(
        &self,
        ctx: &RouterContext,
        netdb: &NetDb,
        tunnel_mgr: &TunnelManager,
        count: usize,
        existing_chains: &[Vec<[u8; 32]>],
        pass_snapshot: Option<&PoolPassPeerSnapshot>,
    ) -> Vec<[u8; 32]> {
        let reply_ri = match tunnel_mgr.reply_gateway_ident(ctx, self.pool_id).await {
            Some(hash) => netdb.get(&hash).await,
            None => None,
        };
        self.select_peers_in_mode_with_snapshot(
            ctx,
            netdb,
            count,
            existing_chains,
            PeerSelectionOptions {
                mode: PeerSelectionMode::Outbound,
                wrapper_obep: None,
                reply_ibgw: reply_ri.as_ref(),
            },
            pass_snapshot,
        )
        .await
    }

    /// Selects inbound hops: client pools are always wrapped, while a cold
    /// exploratory pool with no outbound wrapper falls back to direct bootstrap. A
    /// wrapped selection is returned in its final gateway-first order (`peers[0] =
    /// IBGW`, `peers[n-1] = u_0`), ready for `initiate_build`.
    #[cfg_attr(not(test), allow(dead_code))]
    async fn select_inbound_peers(
        &self,
        ctx: &RouterContext,
        netdb: &NetDb,
        tunnel_mgr: &TunnelManager,
        count: usize,
        existing_chains: &[Vec<[u8; 32]>],
    ) -> Vec<[u8; 32]> {
        self.select_inbound_peers_with_snapshot(ctx, netdb, tunnel_mgr, count, existing_chains, None)
            .await
    }

    async fn select_inbound_peers_with_snapshot(
        &self,
        ctx: &RouterContext,
        netdb: &NetDb,
        tunnel_mgr: &TunnelManager,
        count: usize,
        existing_chains: &[Vec<[u8; 32]>],
        pass_snapshot: Option<&PoolPassPeerSnapshot>,
    ) -> Vec<[u8; 32]> {
        let is_exploratory = self.id == "exploratory";
        let wrapper_ident = tunnel_mgr
            .build_wrapper_obep_ident(ctx, &self.pool_id)
            .await;
        let mode = if wrapper_ident.is_some() || !is_exploratory {
            PeerSelectionMode::InboundWrapped
        } else {
            PeerSelectionMode::InboundDirectBootstrap
        };
        let wrapper_ri = match wrapper_ident {
            Some(hash) => netdb.get(&hash).await,
            None => None,
        };
        self.select_peers_in_mode_with_snapshot(
            ctx,
            netdb,
            count,
            existing_chains,
            PeerSelectionOptions {
                mode,
                wrapper_obep: wrapper_ri.as_ref(),
                reply_ibgw: None,
            },
            pass_snapshot,
        )
        .await
    }

    /// Selects peers for building a tunnel.
    ///
    /// The first hop must have an active NTCP2 session, since tunnel build messages
    /// travel over established sessions, while the remaining hops are picked at
    /// random from the NetDB because the first hop reaches them over its own
    /// sessions. When not enough random peers are available, further active peers
    /// fill the gaps, and the chain is shortened only if these are exhausted as well.
    ///
    /// `existing_chains` holds the hop chains of this direction's live tunnels in
    /// the same pool: a client pool's new tunnel avoids their peers and `/16` or
    /// `/32` masks so that one host or subnet cannot own several parallel tunnels
    /// of the pool. When the network is too small for that, the remaining hops are
    /// filled without the cross-tunnel rule, while the intra-chain restrictions
    /// always hold.
    pub async fn select_peers_for_tunnel(
        &self,
        ctx: &RouterContext,
        netdb: &NetDb,
        count: usize,
        existing_chains: &[Vec<[u8; 32]>],
    ) -> Vec<[u8; 32]> {
        self.select_peers_in_mode(
            ctx,
            netdb,
            count,
            existing_chains,
            PeerSelectionOptions {
                mode: PeerSelectionMode::Outbound,
                wrapper_obep: None,
                reply_ibgw: None,
            },
        )
        .await
    }

    async fn select_peers_in_mode(
        &self,
        ctx: &RouterContext,
        netdb: &NetDb,
        count: usize,
        existing_chains: &[Vec<[u8; 32]>],
        options: PeerSelectionOptions<'_>,
    ) -> Vec<[u8; 32]> {
        self.select_peers_in_mode_with_snapshot(ctx, netdb, count, existing_chains, options, None)
            .await
    }

    async fn select_peers_in_mode_with_snapshot(
        &self,
        ctx: &RouterContext,
        netdb: &NetDb,
        count: usize,
        existing_chains: &[Vec<[u8; 32]>],
        options: PeerSelectionOptions<'_>,
        pass_snapshot: Option<&PoolPassPeerSnapshot>,
    ) -> Vec<[u8; 32]> {
        let PeerSelectionOptions {
            mode,
            wrapper_obep,
            reply_ibgw,
        } = options;
        let self_key = *ctx.identity().ident_hash();
        let now_secs = now_ms() / 1000;
        let router_published = if mode == PeerSelectionMode::InboundDirectBootstrap {
            match pass_snapshot {
                Some(snap) => snap.router_published,
                None => i2p_core::RouterInfo::deserialize(&ctx.local_routerinfo_bytes().await)
                    .map(|ri| !ri.published_transports().is_empty())
                    .unwrap_or(false),
            }
        } else {
            true
        };
        // The `D` congestion cap excludes peers from **client** tunnels only, so an
        // exploratory pool still accepts them.
        let is_client_pool = self.id != "exploratory";
        let (pool_peers, pool_masks) = if self.id == "exploratory" {
            (HashSet::new(), HashSet::new())
        } else {
            pool_footprint(netdb, existing_chains).await
        };
        let cross_tunnel = !pool_peers.is_empty() || !pool_masks.is_empty();
        let mut reachability_rejected = false;
        let blocklist = ctx.blocklist();
        let sybil = ctx.sybil();
        let profiles = ctx.profiles();
        let owned_subnet_counts;
        let owned_active_flags;
        type CandidatePool<'a> = (
            Vec<i2p_core::RouterInfo>,
            Vec<i2p_core::RouterInfo>,
            &'a std::collections::HashMap<std::net::IpAddr, usize>,
            &'a std::collections::HashMap<[u8; 32], crate::profiles::SelectionFlags>,
        );
        let (mut active_ris, mut soft_keep, subnet_counts, active_flags): CandidatePool<'_> =
            match pass_snapshot {
            Some(snap) => {
                // As directs, the shared snapshot is filtered by reference first,
                // so rejected, congested, or bad peers are never cloned.
                let mut keep = Vec::new();
                let mut soft = Vec::new();
                let mut skipped_bad = 0usize;
                for ri in &snap.active_ris {
                    let pk = *ri.identity.ident_hash();
                    if blocklist.is_router_blocked(ri) || snap.sybil_flagged.contains(&pk) {
                        continue;
                    }
                    if ri.is_hidden() {
                        reachability_rejected = true;
                        continue;
                    }
                    if ri.identity.crypto_key_type()
                        != i2p_core::identity::CRYPTO_KEY_TYPE_ECIES_X25519_AEAD
                        || !hop_acceptable(ri, None, false, is_client_pool)
                        || ri.is_high_congestion(is_client_pool)
                    {
                        continue;
                    }
                    if snap.active_flags.get(&pk).map(|f| f.bad).unwrap_or(false) {
                        skipped_bad += 1;
                        tracing::trace!(peer=?pk, "skipping bad-profile peer (active)");
                        if snap
                            .active_flags
                            .get(&pk)
                            .map(|f| f.soft_bad)
                            .unwrap_or(false)
                        {
                            soft.push(ri.clone());
                        }
                        continue;
                    }
                    keep.push(ri.clone());
                }
                if skipped_bad > 0 {
                    tracing::debug!(
                        skipped_bad,
                        kept = keep.len(),
                        soft = soft.len(),
                        "bad-profile peers skipped"
                    );
                }
                (keep, soft, &snap.subnet_counts, &snap.active_flags)
            }
            None => {
                let active: Vec<[u8; 32]> = ctx.active_peer_set().await.into_iter().collect();
                netdb.set_active_sessions_hint(active.len());
                let mut ris = netdb.get_many(&active).await;
                let mut counts: std::collections::HashMap<std::net::IpAddr, usize> =
                    std::collections::HashMap::new();
                for ri in &ris {
                    if let Some(net) = subnet_address(ri) {
                        *counts.entry(net).or_insert(0) += 1;
                    }
                }
                owned_subnet_counts = counts;
                ris.retain(|ri| {
                    if blocklist.is_router_blocked(ri)
                        || sybil.is_flagged(ri.identity.ident_hash())
                    {
                        return false;
                    }
                    if ri.is_hidden() {
                        reachability_rejected = true;
                        return false;
                    }
                    ri.identity.crypto_key_type()
                        == i2p_core::identity::CRYPTO_KEY_TYPE_ECIES_X25519_AEAD
                        && hop_acceptable(ri, None, false, is_client_pool)
                });
                let caps: Vec<([u8; 32], String)> = ris
                    .iter()
                    .map(|ri| (*ri.identity.ident_hash(), ri.capabilities()))
                    .collect();
                let batch: Vec<(&[u8; 32], &str)> =
                    caps.iter().map(|(pk, c)| (pk, c.as_str())).collect();
                owned_active_flags = profiles.selection_snapshot(&batch).await;
                let mut keep = Vec::with_capacity(ris.len());
                let mut soft = Vec::new();
                let mut skipped_bad = 0usize;
                for ri in ris {
                    let pk = *ri.identity.ident_hash();
                    if owned_active_flags.get(&pk).map(|f| f.bad).unwrap_or(false) {
                        skipped_bad += 1;
                        tracing::trace!(peer=?pk, "skipping bad-profile peer (active)");
                        if owned_active_flags
                            .get(&pk)
                            .map(|f| f.soft_bad)
                            .unwrap_or(false)
                        {
                            soft.push(ri);
                        }
                        continue;
                    }
                    keep.push(ri);
                }
                if skipped_bad > 0 {
                    tracing::debug!(
                        skipped_bad,
                        kept = keep.len(),
                        soft = soft.len(),
                        "bad-profile peers skipped"
                    );
                }
                keep.retain(|ri| !ri.is_high_congestion(is_client_pool));
                soft.retain(|ri| !ri.is_high_congestion(is_client_pool));
                (keep, soft, &owned_subnet_counts, &owned_active_flags)
            }
        };
        // Under the reserved-hop check, two hops are never placed on the same `/24`
        // or `/56` subnet or in the same `family` when `avoid_same_family` is
        // enabled.
        let (avoid_same, high_bw, bw_request) = {
            let c = self.config.read().await;
            (c.avoid_same_family, c.is_high_bandwidth, c.bandwidth_request)
        };
        let prop168_target_kbps = bw_request.and_then(|r| r.min_kbps.or(r.req_kbps));
        // When Proposal 168 `m` or `r` is configured on the pool, peers whose
        // published `bandwidth_class` cap can satisfy the target are prioritised, with
        // known-sufficient peers first, unknown caps next, and peers known to fall below
        // the target last; otherwise destination pools keep the high-bandwidth `O`,
        // `P`, or `X` tiering.
        if let Some(target_kbps) = prop168_target_kbps {
            let mut sufficient = Vec::new();
            let mut unknown = Vec::new();
            let mut below = Vec::new();
            for ri in active_ris {
                let pk = *ri.identity.ident_hash();
                let bw_class = active_flags.get(&pk).map(|f| f.bw_class).unwrap_or('\0');
                if bw_class == '\0' {
                    unknown.push(ri);
                } else if crate::context::peer_bandwidth_class_max_kbps(bw_class) >= target_kbps {
                    sufficient.push(ri);
                } else {
                    below.push(ri);
                }
            }
            let mut ordered = rank_first_hop_tier(profiles, active_flags, sufficient).await;
            ordered.extend(rank_first_hop_tier(profiles, active_flags, unknown).await);
            ordered.extend(rank_first_hop_tier(profiles, active_flags, below).await);
            active_ris = ordered;
        } else if high_bw && self.id != "exploratory" {
            let mut hb = Vec::new();
            let mut rest = Vec::new();
            for ri in active_ris {
                let pk = *ri.identity.ident_hash();
                if active_flags.get(&pk).map(|f| f.high_bandwidth).unwrap_or(false) {
                    hb.push(ri);
                } else {
                    rest.push(ri);
                }
            }
            // The order **inside** each tier is set by the profile organizer while
            // the tiers themselves stay ordered: destination pools draw
            // high-capacity peers first, so a draw must never place a low-capacity
            // peer ahead of a high-capacity one. The first hop comes from this
            // list, and `select_peers` ranks a fast, well-integrated gateway ahead
            // of a slow one **while shuffling randomly inside each of its own
            // tiers**, never a deterministic top-N by RTT.
            let mut hb = rank_first_hop_tier(profiles, active_flags, hb).await;
            let rest = rank_first_hop_tier(profiles, active_flags, rest).await;
            hb.extend(rest);
            active_ris = hb;
        } else {
            let mut i = active_ris.len();
            while i > 1 {
                let j = (rand::rng().next_u64() as usize) % i;
                active_ris.swap(i - 1, j);
                i -= 1;
            }
        }
        // Provides, when the strict bad-profile filter leaves fewer candidates than
        // the chain needs, peers whose only penalty is temporary, such as a recent
        // decline, a failed tunnel test, or a silent non-reply, are re-admitted;
        // otherwise a local reply-path failure that charged every reachable peer
        // would return an empty chain for the entire 330-second
        // `DECLINED_RECENTLY_INTERVAL` window and bring tunnel building to a halt.
        // The good peers remain first, and the relaxed set receives its own shuffle
        // so no penalty can pin a position.
        if active_ris.len() < count && !soft_keep.is_empty() {
            shuffle_in_place(&mut soft_keep);
            tracing::debug!(
                pool = %self.id,
                strict = active_ris.len(),
                relaxed = soft_keep.len(),
                needed = count,
                "hop selection falls back to temporarily penalized peers"
            );
            active_ris.extend(soft_keep);
        }
        let mut used: HashSet<[u8; 32]> = HashSet::new();
        used.insert(self_key);
        let mut result: Vec<[u8; 32]> = Vec::with_capacity(count);
        // These are the families of the hops chosen so far: two hops from one
        // operator family would let a single hostile family span the whole path. The
        // `family` property arrives from the network in arbitrary case, so it is
        // normalised here, since the earlier raw comparison never matched `MK16` against
        // `mk16`.
        let mut chosen_families: HashSet<String> = HashSet::new();
        // The `RouterInfo` of the previously chosen hop, kept for the per-hop
        // compatibility check.
        let mut prev_ri: Option<i2p_core::RouterInfo> = None;
        // The masked-IP keys of the hops chosen so far, collected only for chains
        // longer than one hop, since a one-hop chain needs no IP restriction.
        let mut masked: HashSet<MaskKey> = HashSet::new();
        let mut chosen_ris: Vec<i2p_core::RouterInfo> = Vec::with_capacity(count);
        // The first hop is an active-session peer, because a connected peer is
        // preferred there, and the subnet cap applies to it as well. In wrapped inbound
        // mode this hop is `u_0`, the hop nearest to us that forwards traffic directly
        // to the router, so it carries the active-session requirement; a one-hop chain
        // makes it the IBGW too and therefore requires a published gateway.
        let first_hop_tiers: &[u8] = if mode == PeerSelectionMode::InboundWrapped && count == 1 {
            &[0, 1]
        } else {
            &[0]
        };
        // Selection proceeds in two phases: first strictly outside the footprint of
        // the pool's live tunnels, and then, when no such peer exists on a small
        // network, accepting a peer of a sibling tunnel rather than shortening the
        // chain.
        'first_hop: for strict in [true, false] {
            if !strict && (!cross_tunnel || !result.is_empty()) {
                break;
            }
            for tier in first_hop_tiers.iter().copied() {
                for ri in &active_ris {
                    let pk = *ri.identity.ident_hash();
                    if used.contains(&pk) {
                        continue;
                    }
                    if avoid_same {
                        if let Some(net) = subnet_address(ri) {
                            if subnet_counts.get(&net).copied().unwrap_or(0)
                                > MAX_NUM_CONNECTIONS_FROM_SUBNET_FOR_PEER
                            {
                                tracing::debug!(
                                    peer=?pk,
                                    net=?net,
                                    "skipping first hop: subnet connection cap reached"
                                );
                                continue;
                            }
                        }
                    }
                    let keys = if count > 1 {
                        mask_keys(ri, DEFAULT_IP_RESTRICTION)
                    } else {
                        Vec::new()
                    };
                    if keys.iter().any(|k| masked.contains(k)) {
                        continue;
                    }
                    if strict
                        && cross_tunnel
                        && (pool_peers.contains(&pk)
                            || keys.iter().any(|k| pool_masks.contains(k)))
                    {
                        continue;
                    }
                    let extra_ok = match mode {
                        PeerSelectionMode::Outbound => {
                            count != 1 || obep_reply_compatible(ri, reply_ibgw, now_secs)
                        }
                        PeerSelectionMode::InboundWrapped => {
                            if count == 1 {
                                inbound_gateway_published(ri, tier == 0)
                                    && inbound_gateway_compatible(ri, wrapper_obep, now_secs)
                            } else {
                                !ri.reachable_transports_at(now_secs).is_empty()
                            }
                        }
                        PeerSelectionMode::InboundDirectBootstrap => true,
                    };
                    if !extra_ok {
                        reachability_rejected = true;
                        continue;
                    }
                    match Self::verified_family(ctx, ri).await {
                        FamilyClaim::Forged => continue,
                        FamilyClaim::Member(family) => {
                            if chosen_families.contains(&family) {
                                debug!(peer=?pk, family=%family, "skipping first hop: family already in the path");
                                continue;
                            }
                            chosen_families.insert(family);
                        }
                        FamilyClaim::None => {}
                    }
                    used.insert(pk);
                    result.push(pk);
                    for k in keys {
                        masked.insert(k);
                    }
                    prev_ri = Some(ri.clone());
                    chosen_ris.push(ri.clone());
                    break 'first_hop;
                }
            }
        }
        if result.is_empty() {
            if reachability_rejected
                && i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Builds)
            {
                i2p_metrics::METRICS.tunnel_reachability_short.inc();
            }
            return result; // No first hop was available, so selection ends with an empty chain.
        }
        // For hops two through `n`, candidates are ranked with the profile
        // organizer's `select_peers` method, ordering fast peers first, then
        // high-capacity peers, then those not failing, over the remaining active
        // sessions **plus** a NetDB sample. The old code drained every hop from the
        // shuffled active list and reached the ranking only when the pool held
        // fewer peers than hops, so any router with four or more sessions ignored
        // its own fast and high-capacity tiers.
        let needed = count.saturating_sub(result.len());
        let active_candidate_pks: HashSet<[u8; 32]> = active_ris
            .iter()
            .map(|ri| *ri.identity.ident_hash())
            .collect();
        let mut candidate_ris: Vec<i2p_core::RouterInfo> = active_ris
            .into_iter()
            .filter(|ri| !used.contains(ri.identity.ident_hash()))
            .collect();
        if needed > 0 {
            let exclude: Vec<[u8; 32]> = used.iter().cloned().collect();
            candidate_ris.extend(netdb.random_peers(needed * 4, &exclude).await);
        }
        // Candidates must satisfy ECIES-only compatibility, the per-hop
        // compatibility check, and the masked-IP restriction against the hops chosen so
        // far.
        let mut seen_pks: HashSet<[u8; 32]> = HashSet::new();
        let mut filtered_ris: Vec<i2p_core::RouterInfo> = Vec::with_capacity(candidate_ris.len());
        for ri in candidate_ris {
            let pk = *ri.identity.ident_hash();
            if !seen_pks.insert(pk) {
                continue;
            }
            if blocklist.is_router_blocked(&ri) || sybil.is_flagged(&pk) {
                continue;
            }
            if ri.identity.crypto_key_type()
                != i2p_core::identity::CRYPTO_KEY_TYPE_ECIES_X25519_AEAD
            {
                continue;
            }
            if ri.is_hidden() {
                reachability_rejected = true;
            }
            if !hop_acceptable(&ri, prev_ri.as_ref(), avoid_same, is_client_pool) {
                continue;
            }
            if count > 1
                && mask_keys(&ri, DEFAULT_IP_RESTRICTION)
                    .iter()
                    .any(|k| masked.contains(k))
            {
                continue;
            }
            filtered_ris.push(ri);
        }
        let candidate_ris = filtered_ris;
        // The ranked candidates go through the same single-lock batch, which learns
        // their capabilities and keeps the flags needed for the high-bandwidth filter
        // and the not-failing fallback below.
        let caps: Vec<([u8; 32], String)> = candidate_ris
            .iter()
            .map(|ri| (*ri.identity.ident_hash(), ri.capabilities()))
            .collect();
        let batch: Vec<(&[u8; 32], &str)> = caps.iter().map(|(pk, c)| (pk, c.as_str())).collect();
        let cand_flags = profiles.selection_snapshot(&batch).await;
        // The high-bandwidth tier, whose members carry `O`, `P`, or `X`, is tried
        // first by destination pools, falling back to the ordinary selector when it
        // yields too few peers; membership is tested with a hash-set probe rather
        // than a `Vec::contains` scan for each candidate. The tier is only
        // **ordered** first and never used as a filter: the old `retain` dropped
        // every low-bandwidth candidate as soon as enough high-bandwidth ones
        // existed, before the per-hop compatibility, family, mask, and cross-tunnel
        // rules below could run, and when those rules then rejected the fast peers
        // the chain was shortened even though eligible peers remained in the list.
        let hb_pks: HashSet<[u8; 32]> = if high_bw && self.id != "exploratory" && needed > 0 {
            cand_flags
                .iter()
                .filter(|(_, f)| f.high_bandwidth)
                .map(|(pk, _)| *pk)
                .collect()
        } else {
            HashSet::new()
        };
        let candidates: Vec<[u8; 32]> = candidate_ris
            .iter()
            .map(|ri| *ri.identity.ident_hash())
            .collect();
        // Provides, one hash-to-`RouterInfo` index serves the fill loop below; the
        // old `candidate_ris.iter().find(...)` per hop cost `O(hops x candidates)`
        // and ran on every build pass.
        let candidate_by_hash: std::collections::HashMap<[u8; 32], &i2p_core::RouterInfo> =
            candidate_ris
                .iter()
                .map(|ri| (*ri.identity.ident_hash(), ri))
                .collect();
        // The ranked order comes first and everything else follows, because a thin
        // profile set must not shorten the chain, but **not** the peers that
        // `select_peers` deliberately filtered out; appending every unranked candidate
        // once reintroduced exactly the peers that had failed builds or been flagged
        // bad, leaving the ranking with no effect on hop selection at all.
        let mut order = profiles.select_peers(&candidates, needed.max(1)).await;
        let ranked: HashSet<[u8; 32]> = order.iter().copied().collect();
        for pk in &candidates {
            if ranked.contains(pk) {
                continue;
            }
            // The batch verdict is reused here instead of taking a fresh lock for each
            // candidate.
            if cand_flags.get(pk).map(|f| f.bad).unwrap_or(false) {
                continue;
            }
            order.push(*pk);
        }
        // The remaining hops use Proposal 168 class-aware tiering when it applies,
        // and otherwise place the high-bandwidth tier first; a stable partition preserves
        // the profile order inside each tier.
        if let Some(target_kbps) = prop168_target_kbps {
            let mut sufficient = Vec::new();
            let mut unknown = Vec::new();
            let mut below = Vec::new();
            for pk in order {
                let bw_class = cand_flags.get(&pk).map(|f| f.bw_class).unwrap_or('\0');
                if bw_class == '\0' {
                    unknown.push(pk);
                } else if crate::context::peer_bandwidth_class_max_kbps(bw_class) >= target_kbps {
                    sufficient.push(pk);
                } else {
                    below.push(pk);
                }
            }
            order = sufficient
                .into_iter()
                .chain(unknown)
                .chain(below)
                .collect();
        } else if needed > 0 && hb_pks.len() >= needed {
            let (hb, rest): (Vec<[u8; 32]>, Vec<[u8; 32]>) =
                order.into_iter().partition(|pk| hb_pks.contains(pk));
            order = hb.into_iter().chain(rest).collect();
        }
        // Selection again runs in two phases: the strict pass keeps the new chain
        // clear of every peer and `/16` mask already used by the pool's live tunnels,
        // while the relaxed pass fills the remaining hops from the same ranking when the
        // network cannot supply enough distinct peers.
        'fill: for strict in [true, false] {
            if !strict && (!cross_tunnel || result.len() >= count) {
                break;
            }
            while result.len() < count {
                let is_last = result.len() + 1 == count;
                // The final hop follows the preference tiers: for a wrapped inbound
                // IBGW, a published IPv4 gateway comes first, followed by any
                // published gateway compatible with the wrapper OBEP; for a direct
                // exploratory bootstrap with an unpublished local router, an
                // active-set peer is kept for the final hop and preferred when that
                // hop is chosen.
                let gateway_tiers: u8 = if (is_last && mode == PeerSelectionMode::InboundWrapped)
                    || (mode == PeerSelectionMode::InboundDirectBootstrap && !router_published)
                {
                    2
                } else {
                    1
                };
                let mut picked = false;
                for tier in 0..gateway_tiers {
                    for pk in order.iter().copied() {
                        if used.contains(&pk) {
                            continue;
                        }
                        let Some(ri) = candidate_by_hash.get(&pk).copied() else {
                            continue;
                        };
                        // Per-hop compatibility is checked against the hop chosen immediately before
                        // this one, not merely against the first hop.
                        if !hop_acceptable(ri, prev_ri.as_ref(), avoid_same, is_client_pool) {
                            if ri.is_hidden() {
                                reachability_rejected = true;
                            }
                            continue;
                        }
                        let keys = if count > 1 {
                            mask_keys(ri, DEFAULT_IP_RESTRICTION)
                        } else {
                            Vec::new()
                        };
                        if keys.iter().any(|k| masked.contains(k)) {
                            continue;
                        }
                        if strict
                            && cross_tunnel
                            && (pool_peers.contains(&pk)
                                || keys.iter().any(|k| pool_masks.contains(k)))
                        {
                            continue;
                        }
                        let prev = prev_ri.as_ref().expect("first hop selected");
                        let (transport_ok, reachability_failure) = match mode {
                            PeerSelectionMode::Outbound => {
                                let reach = forward_reach_ok(prev, ri, now_secs);
                                let gateway = !is_last
                                    || obep_reply_compatible(ri, reply_ibgw, now_secs);
                                let ok = reach && gateway;
                                (ok, !ok)
                            }
                            PeerSelectionMode::InboundWrapped => {
                                let reach = inward_reach_ok(ri, prev, now_secs);
                                let gateway = if !is_last {
                                    true
                                } else {
                                    inbound_gateway_published(ri, tier == 0)
                                        && inbound_gateway_compatible(
                                            ri,
                                            wrapper_obep,
                                            now_secs,
                                        )
                                };
                                let ok = reach && gateway;
                                (ok, !ok)
                            }
                            PeerSelectionMode::InboundDirectBootstrap => {
                                let reach = forward_reach_ok(prev, ri, now_secs);
                                let active_preferred = if !router_published && tier == 0 {
                                    let is_active = active_candidate_pks.contains(&pk);
                                    if is_last { is_active } else { !is_active }
                                } else {
                                    true
                                };
                                let ok = reach && active_preferred;
                                (ok, !reach)
                            }
                        };
                        if !transport_ok {
                            if reachability_failure {
                                reachability_rejected = true;
                            }
                            continue;
                        }
                        // No family may own two hops of one chain, since a family holding both ends
                        // would also see where the path begins and where it ends.
                        match Self::verified_family(ctx, ri).await {
                            FamilyClaim::Forged => continue,
                            FamilyClaim::Member(family) => {
                                if chosen_families.contains(&family) {
                                    debug!(peer=?pk, family=%family, "skipping hop: family already in the path");
                                    continue;
                                }
                                chosen_families.insert(family);
                            }
                            FamilyClaim::None => {}
                        }
                        used.insert(pk);
                        result.push(pk);
                        for k in keys {
                            masked.insert(k);
                        }
                        prev_ri = Some(ri.clone());
                        chosen_ris.push(ri.clone());
                        picked = true;
                        break;
                    }
                    if picked {
                        break;
                    }
                }
                if !picked {
                    break;
                }
            }
            if strict && cross_tunnel && result.len() < count {
                debug!(
                    pool = %self.id,
                    got = result.len(),
                    wanted = count,
                    "in-pool diversity exhausted; filling the remaining hops without the cross-tunnel rule"
                );
            }
            if result.len() >= count {
                break 'fill;
            }
        }
        // Even a shortened chain still gives its last selected hop the edge role,
        // which is the OBEP for an outbound tunnel and the IBGW after reversal for a
        // wrapped inbound one.
        match mode {
            PeerSelectionMode::InboundWrapped => {
                while let Some(last) = chosen_ris.last() {
                    if inbound_gateway_published(last, false)
                        && inbound_gateway_compatible(last, wrapper_obep, now_secs)
                    {
                        break;
                    }
                    chosen_ris.pop();
                    result.pop();
                    reachability_rejected = true;
                }
            }
            PeerSelectionMode::Outbound => {
                while let Some(last) = chosen_ris.last() {
                    if obep_reply_compatible(last, reply_ibgw, now_secs) {
                        break;
                    }
                    chosen_ris.pop();
                    result.pop();
                    reachability_rejected = true;
                }
            }
            PeerSelectionMode::InboundDirectBootstrap => {}
        }
        if mode == PeerSelectionMode::InboundWrapped {
            result.reverse();
        }
        if result.len() < count {
            debug!(
                pool = %self.id,
                wanted = count,
                got = result.len(),
                "shortening tunnel chain: insufficient peers"
            );
            if reachability_rejected
                && i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Builds)
            {
                i2p_metrics::METRICS.tunnel_reachability_short.inc();
            }
        }
        result
    }

    /// Checks a router's family claim through [`Self::family_key`] and verifies
    /// `family.sig` against the router's `FamiliesManager`: when the signing key is
    /// known, an invalid signature makes the whole claim forged and the peer is
    /// skipped; when no key is known, the conservative normalised-name rule still
    /// keeps two peers of the same claimed family out of one chain.
    async fn verified_family(ctx: &RouterContext, ri: &i2p_core::RouterInfo) -> FamilyClaim {
        let Some(family) = Self::family_key(ri) else {
            return FamilyClaim::None;
        };
        if ctx.families().extract_from_router_info(ri).await.is_none() {
            warn!(
                peer = ?ri.identity.ident_hash(),
                family = %family,
                "invalid family signature; skipping forged family claim"
            );
            return FamilyClaim::Forged;
        }
        FamilyClaim::Member(family)
    }

    /// Returns the lowercased and trimmed `family` property of a `RouterInfo`,
    /// when present.
///
/// The property is free-form text arriving from the network, so `MK16`, `mk16`,
/// and ` mk16 ` all name the same family, where the earlier raw comparison never
/// matched them; an empty value means no family at all. Whether the claim is
/// backed by a `family.sig` certificate is not checked here, since that belongs
/// to a separate verification step, and treating an unverified claim as a
/// conflict is the safe direction because it can only remove hops and never add a
/// hostile pair.
fn family_key(ri: &i2p_core::RouterInfo) -> Option<String> {
    let family = ri.properties.get("family")?.trim().to_ascii_lowercase();
    if family.is_empty() {
        None
    } else {
        Some(family)
    }
}

/// Promotes a pending tunnel to active in this pool so it begins carrying
/// traffic.
    #[allow(dead_code)] // Retained after review so callers can still promote a tunnel directly.
    pub async fn promote_tunnel(&self, tunnel_id: u32, first_hop: [u8; 32], is_inbound: bool) {
        let now = now_ms();
        if is_inbound {
            let mut inbound = self.inbound.lock().await;
            if let Some(t) = inbound.iter_mut().find(|t| t.tunnel_id == tunnel_id) {
                t.tunnel_id = tunnel_id;
                t.promoted_ms = Some(now);
                info!(
                    pool = %self.id,
                    tunnel_id,
                    "inbound tunnel promoted in pool"
                );
            } else {
                inbound.push(PoolInboundTunnel {
                    tunnel_id,
                    gateway: first_hop,
                    created_ms: now,
                    promoted_ms: Some(now),
                    generation: 0,
                    messages_received: 0,
                    bytes_received: 0,
                });
            }
        } else {
            let mut outbound = self.outbound.lock().await;
            if let Some(t) = outbound.iter_mut().find(|t| t.tunnel_id == tunnel_id) {
                t.tunnel_id = tunnel_id;
                t.promoted_ms = Some(now);
                info!(
                    pool = %self.id,
                    tunnel_id,
                    "outbound tunnel promoted in pool"
                );
            } else {
                outbound.push(PoolOutboundTunnel {
                    tunnel_id,
                    gateway_tunnel_id: 0,
                    first_hop,
                    created_ms: now,
                    promoted_ms: Some(now),
                    generation: 0,
                    messages_sent: 0,
                    bytes_sent: 0,
                });
            }
        }
        // The first tunnel to become usable in each direction marks the startup
        // latency that the pool's readiness wait and first build control.
        let gauge = if is_inbound {
            &i2p_metrics::METRICS.tunnel_first_usable_in_ms
        } else {
            &i2p_metrics::METRICS.tunnel_first_usable_out_ms
        };
        stamp_first_usable(gauge, now);
    }

    /// Removes a tunnel from the pool, as when it has failed and should no longer
    /// be counted.
    #[allow(dead_code)] // Retained after review so explicit removal remains available to callers.
    pub async fn remove_tunnel(&self, tunnel_id: u32) {
        let mut outbound = self.outbound.lock().await;
        outbound.retain(|t| t.tunnel_id != tunnel_id);
        drop(outbound);

        let mut inbound = self.inbound.lock().await;
        inbound.retain(|t| t.tunnel_id != tunnel_id);
    }

    /// Removes expired tunnels from the pool and returns the counts pruned in the
    /// outbound and inbound directions.
    pub async fn prune_expired(&self) -> (usize, usize) {
        let config = self.config.read().await;
        let max_age = config.tunnel_max_age_ms;
        drop(config);

        let now = now_ms();

        let mut outbound = self.outbound.lock().await;
        let before = outbound.len();
        // Expiry is anchored to creation, since every hop drops the tunnel at
        // creation plus the expiration timeout; anchoring it to promotion once kept
        // tunnels in service for the build duration plus the full timeout, up to a
        // minute or two after every hop had already dropped them, so sends into that
        // window were silently lost.
        outbound.retain(|t| {
            now.saturating_sub(t.created_ms) <= max_age
        });
        let pruned_outbound = before - outbound.len();
        drop(outbound);

        let mut inbound = self.inbound.lock().await;
        let before = inbound.len();
        inbound.retain(|t| {
            now.saturating_sub(t.created_ms) <= max_age
        });
        let pruned_inbound = before - inbound.len();

        if pruned_outbound > 0 || pruned_inbound > 0 {
            info!(
                pool = %self.id,
                pruned_outbound,
                pruned_inbound,
                "pruned expired tunnels from pool"
            );
        }

        (pruned_outbound, pruned_inbound)
    }

    /// Synchronises the pool's entries with the `TunnelManager`: established build
    /// identifiers are marked as promoted, and build attempts that silently
    /// disappeared, whether failed or pruned from pending, are dropped. An established
    /// entry binds to the generation of its live manager row, so a reused build
    /// identifier carrying a new generation removes the stale entry and lets adoption
    /// add the current row; the first genuinely usable tunnel of each direction is
    /// stamped on `ctx`.
    pub async fn sync_with_manager(&self, tunnel_mgr: &TunnelManager, ctx: &RouterContext) {
        let snapshot = tunnel_mgr.established_snapshot().await;
        let out_rows: HashMap<u32, EstablishedTunnelMeta> = snapshot
            .outbound
            .iter()
            .filter(|r| r.meta.pool == self.pool_id)
            .map(|r| (r.build_id, r.meta))
            .collect();
        let in_rows: HashMap<u32, EstablishedTunnelMeta> = snapshot
            .inbound
            .iter()
            .filter(|r| r.meta.pool == self.pool_id)
            .map(|r| (r.build_id, r.meta))
            .collect();
        let now = now_ms();
        {
            let mut outbound = self.outbound.lock().await;
            let before = outbound.len();
            outbound.retain_mut(|t| {
                let row = out_rows.get(&t.tunnel_id);
                if row.is_some_and(|row| t.generation != 0 && t.generation != row.generation) {
                    return false;
                }
                row.is_some()
                    || snapshot.in_flight.contains(&t.tunnel_id)
                    || now.saturating_sub(t.created_ms) < DEFAULT_PENDING_TUNNEL_MAX_AGE_MS
            });
            if outbound.len() != before {
                debug!(
                    pool = %self.id,
                    dropped = before - outbound.len(),
                    "dropped failed outbound build attempts (sync)"
                );
            }
            for t in outbound.iter_mut() {
                if let Some(row) = out_rows.get(&t.tunnel_id) {
                    if t.generation == 0 {
                        t.generation = row.generation;
                    }
                    if t.promoted_ms.is_none() {
                        t.promoted_ms = Some(now);
                        info!(
                            pool = %self.id,
                            build_id = t.tunnel_id,
                            "outbound tunnel established (pool sync)"
                        );
                    }
                }
            }
        }
        {
            let mut inbound = self.inbound.lock().await;
            let before = inbound.len();
            inbound.retain_mut(|t| {
                let row = in_rows.get(&t.tunnel_id);
                if row.is_some_and(|row| t.generation != 0 && t.generation != row.generation) {
                    return false;
                }
                row.is_some()
                    || snapshot.in_flight.contains(&t.tunnel_id)
                    || now.saturating_sub(t.created_ms) < DEFAULT_PENDING_TUNNEL_MAX_AGE_MS
            });
            if inbound.len() != before {
                debug!(
                    pool = %self.id,
                    dropped = before - inbound.len(),
                    "dropped failed inbound build attempts (sync)"
                );
            }
            for t in inbound.iter_mut() {
                if let Some(row) = in_rows.get(&t.tunnel_id) {
                    if t.generation == 0 {
                        t.generation = row.generation;
                    }
                    if t.promoted_ms.is_none() {
                        t.promoted_ms = Some(now);
                        info!(
                            pool = %self.id,
                            build_id = t.tunnel_id,
                            "inbound tunnel established (pool sync)"
                        );
                    }
                }
            }
        }
        // Established tunnels this pool no longer tracks are adopted here: when a
        // build reply arrives after the pool dropped its pending entry, only the manager
        // promotes it, so the pool would otherwise keep counting one tunnel short and
        // build a duplicate while the real one carries traffic. Adoption keeps
        // `current`, `nearing`, and `pending`, and therefore the rotation window,
        // faithful to what the router actually owns; a tunnel already inside its last
        // minute is left alone, because the pool never counts it as current and adoption
        // would only add an entry that the next prune removes again.
        let (max_age, target) = {
            let cfg = self.config.read().await;
            // The adoption ceiling takes the larger of the two directional targets, so
            // a session that asked for two tunnels one way and three the other is not capped
            // at two.
            let target = cfg
                .inbound_count
                .unwrap_or(cfg.tunnel_count)
                .max(cfg.outbound_count.unwrap_or(cfg.tunnel_count));
            (cfg.tunnel_max_age_ms, target)
        };
        let adoptable = |created_ms: u64| now.saturating_sub(created_ms) < max_age.saturating_sub(60_000);
        if !out_rows.is_empty() {
            let mut outbound = self.outbound.lock().await;
            for row in snapshot
                .outbound
                .iter()
                .filter(|r| r.meta.pool == self.pool_id)
            {
                // Adoption uses the same ceiling as rotation and must not inflate the pool
                // past `target + 3`; when the two mechanisms once stacked, the exploratory pool
                // was measured at nine outbound tunnels against a target of four. Anything above
                // the ceiling is left to expire, and the ensure path rebuilds it from a fresh
                // selection if it is still needed.
                if outbound.len() >= target + TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS {
                    break;
                }
                if !adoptable(row.meta.created_ms)
                    || outbound.iter().any(|t| t.tunnel_id == row.build_id)
                {
                    continue;
                }
                info!(
                    pool = %self.id,
                    build_id = row.build_id,
                    age_s = now.saturating_sub(row.meta.created_ms) / 1000,
                    "adopted an established outbound tunnel the pool had lost"
                );
                outbound.push(PoolOutboundTunnel {
                    tunnel_id: row.build_id,
                    gateway_tunnel_id: row.gateway_tunnel_id,
                    first_hop: row.first_hop,
                    created_ms: row.meta.created_ms,
                    promoted_ms: Some(now),
                    generation: row.meta.generation,
                    messages_sent: 0,
                    bytes_sent: 0,
                });
            }
        }
        if !in_rows.is_empty() {
            let mut inbound = self.inbound.lock().await;
            for row in snapshot
                .inbound
                .iter()
                .filter(|r| r.meta.pool == self.pool_id)
            {
                if inbound.len() >= target + TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS {
                    break;
                }
                if !adoptable(row.meta.created_ms)
                    || inbound.iter().any(|t| t.tunnel_id == row.build_id)
                {
                    continue;
                }
                info!(
                    pool = %self.id,
                    build_id = row.build_id,
                    age_s = now.saturating_sub(row.meta.created_ms) / 1000,
                    "adopted an established inbound tunnel the pool had lost"
                );
                inbound.push(PoolInboundTunnel {
                    tunnel_id: row.build_id,
                    gateway: row.gateway,
                    created_ms: row.meta.created_ms,
                    promoted_ms: Some(now),
                    generation: row.meta.generation,
                    messages_received: 0,
                    bytes_received: 0,
                });
            }
        }
        let out_usable = {
            let outbound = self.outbound.lock().await;
            outbound.iter().any(|t| {
                out_rows.get(&t.tunnel_id).is_some_and(|row| {
                    pool_entry_is_usable(
                        &self.pool_id,
                        t.created_ms,
                        t.promoted_ms.is_some(),
                        t.generation,
                        row,
                        now,
                    )
                })
            })
        };
        if out_usable {
            ctx.note_first_usable_tunnel(false, now);
        }
        let in_usable = {
            let inbound = self.inbound.lock().await;
            inbound.iter().any(|t| {
                in_rows.get(&t.tunnel_id).is_some_and(|row| {
                    pool_entry_is_usable(
                        &self.pool_id,
                        t.created_ms,
                        t.promoted_ms.is_some(),
                        t.generation,
                        row,
                        now,
                    )
                })
            })
        };
        if in_usable {
            ctx.note_first_usable_tunnel(true, now);
        }
    }

    /// Returns how many established tunnels have approached the rotation
    /// threshold and are due for replacement.
    #[allow(dead_code)] // Retained after review so the rotation check stays callable from outside.
    pub async fn rotation_needed(&self) -> usize {
        let config = self.config.read().await;
        let max_age = config.tunnel_max_age_ms;
        let preempt_pct = config.preemptive_rotation_pct;
        let threshold = self.rotation_threshold(&config);
        drop(config);

        if preempt_pct == 0 {
            return 0;
        }

        let now = now_ms();

        let outbound = self.outbound.lock().await;
        let nearing = outbound
            .iter()
            .filter(|t| {
                let base = t.promoted_ms.unwrap_or(t.created_ms);
                let age = now.saturating_sub(base);
                age >= threshold && age < max_age
            })
            .count();
        drop(outbound);

        let inbound = self.inbound.lock().await;
        let nearing_in = inbound
            .iter()
            .filter(|t| {
                let base = t.promoted_ms.unwrap_or(t.created_ms);
                let age = now.saturating_sub(base);
                age >= threshold && age < max_age
            })
            .count();

        nearing + nearing_in
    }
}

/// Returns how many rotation builds the pool may still start without
/// inflating itself: replacement successors coexist with the tunnels they replace
/// until those expire, so a pack of nearing tunnels must not be replaced in one
/// go. Before this bound was set, a live measurement showed a target of ten with
/// **17** established inbound tunnels, all competing for the router-wide build
/// budget.
fn rotation_build_slots(entries: usize, target: usize) -> usize {
    (target + TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS).saturating_sub(entries)
}

/// Returns `(nearing, pending)`: how many established tunnels lie inside the
/// rotation window and how many builds are already in flight for this pool.
///
/// The old shape returned a bare boolean and refused to rotate while **any**
/// build was pending, so a pool built in one burst, as every pool starts, entered
/// the window with all its tunnels at once and could replace only one per
/// ten-second cycle; up to five then expired unreplaced, which also shrank the
/// published lease set. Pending builds are counted here instead, and the caller
/// turns the difference into the number of replacements, still capped per cycle
/// by `TUNNEL_POOL_MAX_NUM_BUILD_REQUESTS`.
fn rotation_due_count(
    entries: &[(Option<u64>, u64)],
    now: u64,
    threshold: u64,
    max_age: u64,
) -> (usize, usize) {
    let mut pending = 0usize;
    let mut nearing = 0usize;
    for (promoted, created) in entries {
        match promoted {
            None => pending += 1,
            Some(_) => {
                // Age is measured from creation, because every hop drops the tunnel
                // at creation plus the expiration timeout, so rotation must be
                // calculated against that anchor, which promotion only lags behind.
                let age = now.saturating_sub(*created);
                if age >= threshold && age < max_age {
                    nearing += 1;
                }
            }
        }
    }
    (nearing, pending)
}

/// Dual-indexed tunnel pool registry kept under one `RwLock` so lookups by
/// string name and by [`PoolId`] are both `O(1)` and always consistent.
#[derive(Default)]
struct PoolRegistry {
    by_name: HashMap<String, TunnelPool>,
    by_pool_id: HashMap<PoolId, TunnelPool>,
}

impl PoolRegistry {
    fn insert(&mut self, id: String, pool: TunnelPool) {
        if let Some(prev) = self.by_name.insert(id, pool.clone()) {
            self.by_pool_id.remove(&prev.pool_id());
        }
        self.by_pool_id.insert(pool.pool_id(), pool);
    }

    fn remove(&mut self, id: &str) -> Option<TunnelPool> {
        let removed = self.by_name.remove(id)?;
        self.by_pool_id.remove(&removed.pool_id());
        Some(removed)
    }

    fn get(&self, id: &str) -> Option<&TunnelPool> {
        self.by_name.get(id)
    }

    fn get_by_pool_id(&self, pool_id: &PoolId) -> Option<&TunnelPool> {
        self.by_pool_id.get(pool_id)
    }

    fn retain<F: FnMut(&String, &mut TunnelPool) -> bool>(&mut self, mut f: F) {
        let by_pool_id = &mut self.by_pool_id;
        self.by_name.retain(|id, pool| {
            let keep = f(id, pool);
            if !keep {
                by_pool_id.remove(&pool.pool_id());
            }
            keep
        });
    }

    fn values(&self) -> std::collections::hash_map::Values<'_, String, TunnelPool> {
        self.by_name.values()
    }

    fn keys(&self) -> std::collections::hash_map::Keys<'_, String, TunnelPool> {
        self.by_name.keys()
    }

    fn len(&self) -> usize {
        self.by_name.len()
    }
}

/// The manager that owns every tunnel pool in the router and keeps their
/// population in step with what the network can build.
#[derive(Clone)]
pub struct TunnelPoolManager {
    /// Every registered tunnel pool, indexed by string identifier and [`PoolId`].
    pools: Arc<RwLock<PoolRegistry>>,
    /// The round-robin position among deficient client pools, carried from one
    /// [`TunnelPoolManager::ensure_all_pools`] pass to the next.
    service_rotation: Arc<std::sync::atomic::AtomicUsize>,
    /// The wake-up of the maintenance loop, rung when a pool loses a tunnel, wakes
    /// from standby, or is registered, so that waiting out the timer sleep would
    /// not leave it short of tunnels for up to `12.5 s`. It is shared with the
    /// [`TunnelManager`] and with every pool the manager creates.
    deficit_notify: Arc<Notify>,
}

impl Default for TunnelPoolManager {
    fn default() -> Self {
        Self::with_deficit_notify(Arc::new(Notify::new()))
    }
}

impl TunnelPoolManager {
    /// Creates a manager whose maintenance wake-up is shared with
    /// [`TunnelManager::deficit_notify`], so a failing tunnel rings the same
    /// notification that a waking client pool rings.
    pub fn with_deficit_notify(deficit_notify: Arc<Notify>) -> Self {
        Self {
            pools: Arc::new(RwLock::new(PoolRegistry::default())),
            service_rotation: Arc::new(std::sync::atomic::AtomicUsize::new(0)),
            deficit_notify,
        }
    }

    /// Returns the wake-up handle on which the maintenance loop selects.
    pub fn deficit_notify(&self) -> Arc<Notify> {
        self.deficit_notify.clone()
    }

    /// Computes how many builds may be in flight at this moment from the router's
    /// bandwidth and the measured build latency.
    fn allowed_builds(&self, ctx: &RouterContext) -> usize {
        use std::sync::atomic::Ordering;
        let allowed = allowed_concurrent_builds(
            ctx.config().bandwidth_out_kbps,
            BUILD_REQUEST_MS.load(Ordering::Relaxed),
        );
        BUILD_CONCURRENCY_LIMIT.store(allowed as u64, Ordering::Relaxed);
        allowed
    }

    /// The startup gate of the maintenance loop, which waits until the router knows
    /// peers **and** holds at least one transport session.
    ///
    /// This once polled with a flat ten-second sleep, so a peer or session that
    /// appeared just after a check added almost a whole interval to the first pool
    /// build; both producers now broadcast, while the periodic re-check remains as
    /// a fallback. One event only opens the gate: the maintenance pass behind it
    /// still passes through the usual build budget and per-pool cap, so a
    /// notification cannot become a build storm.
    pub async fn await_startup_readiness(
        &self,
        ctx: &RouterContext,
        netdb: &NetDb,
        poll_every: std::time::Duration,
    ) {
        let peer_notify = netdb.peer_notify();
        let session_notify = ctx.session_ready_notify();
        loop {
            // Both waiters are armed *before* the counts are read, because
            // `notify_waiters` wakes only registered waiters, so an insertion between the
            // read and the select would otherwise cost a full interval.
            let peer_wait = peer_notify.notified();
            let session_wait = session_notify.notified();
            tokio::pin!(peer_wait, session_wait);
            peer_wait.as_mut().enable();
            session_wait.as_mut().enable();
            let peer_count = netdb.count().await;
            let session_count = ctx.session_count().await;
            if Self::startup_ready(peer_count, session_count) {
                return;
            }
            tracing::debug!(
                netdb_peers = peer_count,
                active_sessions = session_count,
                "tunnel pool manager waiting for peers and sessions at startup..."
            );
            tokio::select! {
                _ = &mut peer_wait => {}
                _ = &mut session_wait => {}
                _ = tokio::time::sleep(poll_every) => {}
            }
        }
    }

    /// The readiness condition: more than one peer, since a lone entry is usually
    /// our own `RouterInfo`, together with at least one session through which a build
    /// can be sent.
    fn startup_ready(peer_count: usize, session_count: usize) -> bool {
        peer_count > 1 && session_count > 0
    }

    /// Registers a new tunnel pool under its identifier.
    pub async fn register_pool(&self, pool: TunnelPool) {
        let id = pool.id().to_string();
        self.pools.write().await.insert(id.clone(), pool);
        info!(pool = %id, "registered tunnel pool");
    }

    /// Removes a tunnel pool from the registry by its identifier.
    #[allow(dead_code)] // Retained after review so pool removal remains available to callers.
    pub async fn remove_pool(&self, id: &str) {
        self.pools.write().await.remove(id);
        info!(pool = %id, "removed tunnel pool");
    }

    /// Returns the tunnel pool registered under the given identifier, when one
    /// exists.
    pub async fn get_pool(&self, id: &str) -> Option<TunnelPool> {
        self.pools.read().await.get(id).cloned()
    }

    /// Returns the identifiers of every registered pool.
    pub async fn pool_ids(&self) -> Vec<String> {
        self.pools.read().await.keys().cloned().collect()
    }

    /// Takes consistent per-pool tunnel counts at one `now_ms`.
    ///
    /// Usability follows the manager's own rules: an entry must be promoted, bound to
    /// the live manager row's generation of the same pool, not suspect, and younger
    /// than 600 seconds from creation. `active_*` still counts every promoted tunnel,
    /// so expiring or stale entries remain visible as listed but unusable. One manager
    /// lock and one traversal feed both the `tunnel_pools[]` rows and the
    /// `tunnels_usable_*` resources.
    pub async fn usable_snapshot(
        &self,
        tunnel_mgr: Option<&TunnelManager>,
        now_ms: u64,
    ) -> TunnelPoolsSnapshot {
        let rows = match tunnel_mgr {
            Some(m) => Some(m.established_snapshot().await),
            None => None,
        };
        self.usable_snapshot_from_established(rows.as_ref(), now_ms)
            .await
    }

    /// Performs the same work as [`Self::usable_snapshot`] while reusing an
    /// already captured [`crate::tunnel::EstablishedTunnelSnapshot`], so `/api/status`
    /// avoids taking `TunnelManager::inner` a second time.
    pub(crate) async fn usable_snapshot_from_established(
        &self,
        rows: Option<&crate::tunnel::EstablishedTunnelSnapshot>,
        now_ms: u64,
    ) -> TunnelPoolsSnapshot {
        let out_rows: HashMap<u32, EstablishedTunnelMeta> = rows
            .map(|r| {
                r.outbound
                    .iter()
                    .map(|t| (t.build_id, t.meta))
                    .collect()
            })
            .unwrap_or_default();
        let in_rows: HashMap<u32, EstablishedTunnelMeta> = rows
            .map(|r| {
                r.inbound
                    .iter()
                    .map(|t| (t.build_id, t.meta))
                    .collect()
            })
            .unwrap_or_default();
        let mut pools: Vec<TunnelPool> = {
            let guard = self.pools.read().await;
            guard.values().cloned().collect()
        };
        pools.sort_by(|a, b| a.id.cmp(&b.id));
        let mut snapshots = Vec::with_capacity(pools.len());
        let mut total_out = 0usize;
        let mut total_in = 0usize;
        for pool in pools {
            let config = pool.config().await;
            let outbound = pool.outbound.lock().await;
            let outbound_total = outbound.len();
            let active_out = outbound
                .iter()
                .filter(|t| t.promoted_ms.is_some())
                .count();
            let usable_out = outbound
                .iter()
                .filter(|t| {
                    out_rows.get(&t.tunnel_id).is_some_and(|row| {
                        pool_entry_is_usable(
                            &pool.pool_id,
                            t.created_ms,
                            t.promoted_ms.is_some(),
                            t.generation,
                            row,
                            now_ms,
                        )
                    })
                })
                .count();
            drop(outbound);
            let inbound = pool.inbound.lock().await;
            let inbound_total = inbound.len();
            let active_in = inbound
                .iter()
                .filter(|t| t.promoted_ms.is_some())
                .count();
            let usable_in = inbound
                .iter()
                .filter(|t| {
                    in_rows.get(&t.tunnel_id).is_some_and(|row| {
                        pool_entry_is_usable(
                            &pool.pool_id,
                            t.created_ms,
                            t.promoted_ms.is_some(),
                            t.generation,
                            row,
                            now_ms,
                        )
                    })
                })
                .count();
            drop(inbound);
            total_out += usable_out;
            total_in += usable_in;
            snapshots.push(PoolTunnelSnapshot {
                id: pool.id.clone(),
                pool_id: pool.pool_id,
                config,
                outbound_total,
                inbound_total,
                active_out,
                active_in,
                usable_out,
                usable_in,
            });
        }
        TunnelPoolsSnapshot {
            pools: snapshots,
            usable_out: total_out,
            usable_in: total_in,
        }
    }

    /// Registers the tunnel pool of a hosted destination if it is missing and
    /// returns it; the destination hash is the pool identity, so its tunnels serve
    /// only that destination's leases and sends.
    pub async fn ensure_destination_pool(&self, hash: PoolId, cfg: TunnelPoolConfig) -> TunnelPool {
        let id = format!("dest-{}", hex::encode(&hash[..6]));
        if let Some(pool) = self.pools.read().await.get(&id) {
            return pool.clone();
        }
        let pool = TunnelPool::with_pool_id(id.clone(), hash, cfg)
            .with_deficit_notify(self.deficit_notify.clone());
        self.pools.write().await.insert(id.clone(), pool.clone());
        info!(pool = %id, hash = ?hash, "registered destination tunnel pool");
        // A fresh client pool has no tunnels at all, so the maintenance loop is
        // rung to start building without waiting out the timer sleep.
        self.deficit_notify.notify_one();
        pool
    }

    /// Returns the pool that serves a hosted destination, identified by its
    /// hash.
    pub async fn pool_of(&self, pool_id: &PoolId) -> Option<TunnelPool> {
        self.pools.read().await.get_by_pool_id(pool_id).cloned()
    }

    /// Records client traffic for the pool serving a hosted destination and wakes
    /// the maintenance loop if that pool was hibernating.
    pub async fn touch_activity(&self, pool_id: &PoolId) {
        if let Some(pool) = self.pool_of(pool_id).await {
            pool.touch_activity();
        }
    }

    /// Returns the idle time in milliseconds for the pool serving `pool_id`, if
    /// such a pool exists.
    pub async fn pool_idle_ms(&self, pool_id: &PoolId) -> Option<u64> {
        self.pool_of(pool_id).await.map(|p| p.idle_ms())
    }

    /// Reports whether the pool serving `pool_id` has carried client traffic
    /// since it was created.
    pub async fn pool_has_traffic(&self, pool_id: &PoolId) -> Option<bool> {
        self.pool_of(pool_id).await.map(|p| p.has_traffic())
    }

    /// Reports whether the pool serving `pool_id` is currently in idle
    /// standby.
    pub async fn is_pool_in_standby(&self, pool_id: &PoolId) -> bool {
        self.pool_of(pool_id)
            .await
            .is_some_and(|p| p.in_standby())
    }

    /// Removes one destination pool by its identity hash, as happens during idle
    /// proxy destination rotation.
    pub async fn remove_destination_pool(&self, pool_id: &PoolId) -> bool {
        let mut pools = self.pools.write().await;
        let before = pools.len();
        pools.retain(|id, pool| !(id.starts_with("dest-") && pool.pool_id() == *pool_id));
        pools.len() < before
    }

    /// Drops destination pools whose identity hash is no longer hosted, leaving
    /// their tunnels to expire naturally as a stopped pool does; the `PoolId`s of the
    /// removed pools are returned so callers can retire them in [`TunnelManager`] and
    /// avoid leaking zombie inbound endpoints.
    pub async fn retain_destination_pools(&self, live: &HashSet<PoolId>) -> Vec<PoolId> {
        let mut pools = self.pools.write().await;
        let mut removed = Vec::new();
        pools.retain(|id, pool| {
            if id.starts_with("dest-") && !live.contains(&pool.pool_id()) {
                removed.push(pool.pool_id());
                false
            } else {
                true
            }
        });
        if !removed.is_empty() {
            info!(removed = removed.len(), "removed tunnel pools of unhosted destinations");
        }
        removed
    }

    /// Returns the number of registered pools.
    pub async fn pool_count(&self) -> usize {
        self.pools.read().await.len()
    }

    /// Ensures that every pool holds its configured number of tunnels.
    ///
    /// Client and exploratory pools are kept apart, yet every pool's builds pass
    /// through one router-wide allowance that caps how many may be in flight; the pool
    /// order is client-first so a scarce budget always serves destinations before the
    /// router's own exploratory pool.
    ///
    /// What the order does *within* a pass matters as much as the client priority.
    /// Directions with no usable tunnel are served first, and deficient client
    /// pools take turns between passes ([`build_service_order`]), so a budget of
    /// one or two builds cannot keep feeding the same pool. A missing exploratory
    /// direction is restored first, capped to one reserved slot on a budget of at
    /// most two when clients exist, so the clients keep the other slot.
    pub async fn ensure_all_pools(
        &self,
        ctx: &RouterContext,
        tunnel_mgr: &TunnelManager,
        netdb: &NetDb,
    ) -> Result<(usize, usize)> {
        if ctx.is_shutdown_requested() {
            return Ok((0, 0));
        }
        let allowed = self.allowed_builds(ctx);
        let in_flight = tunnel_mgr.in_flight_build_ids().await.len();
        let mut budget = allowed.saturating_sub(in_flight);
        // The pool handles are snapshotted instead of holding the table read lock
        // across the whole pass: `ensure_*_count` awaits the tunnel manager, the
        // NetDB, and the transports for each direction, and a destination being
        // registered, or dropped by `retain_destination_pools`, must not wait for a
        // build cycle to finish. A pool removed in the middle of a pass is simply
        // serviced once more, and its tunnels expire normally.
        let mut order: Vec<TunnelPool> = {
            let pools = self.pools.read().await;
            pools.values().cloned().collect()
        };
        order.sort_by_key(|p| pool_service_key(&p.id));
        let client_pools = order
            .iter()
            .filter(|p| p.id != "exploratory")
            .count();
        // Usable counts decide which direction most needs the next build, because a
        // pool whose tunnels are all expiring or suspect is as empty as one that
        // never built any; they are captured in a single lock pass across all
        // pools.
        let pool_ids: Vec<PoolId> = order.iter().map(|p| p.pool_id()).collect();
        let usable = tunnel_mgr.usable_counts_for_pools(&pool_ids).await;
        // Following, one shared raw active-peer snapshot is captured lazily on the
        // first direction that actually has a build to start (`per_cycle > 0`),
        // avoiding NetDB and profile walks when every pool is already full.
        let mut pass_snapshot: Option<PoolPassPeerSnapshot> = None;
        let rotation = self
            .service_rotation
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let exploratory_idx = (client_pools < order.len()).then_some(order.len() - 1);
        let mut total_out = 0usize;
        let mut total_in = 0usize;

        for (idx, direction) in build_service_order(&usable, client_pools, rotation) {
            let pool = &order[idx];
            // A tight budget reserves at most one slot for restoring an empty
            // exploratory direction, leaving any remaining slot for clients waiting
            // on that support path.
            let empty_direction = match direction {
                BuildDirection::Out => usable[idx].0 == 0,
                BuildDirection::In => usable[idx].1 == 0,
            };
            let cap_reserved_slot = Some(idx) == exploratory_idx
                && client_pools > 0
                && budget > 0
                && budget <= 2
                && empty_direction;
            let mut call_budget = if cap_reserved_slot {
                budget.min(1)
            } else {
                budget
            };
            let outcome = match direction {
                BuildDirection::Out => {
                    pool.ensure_outbound_count_with_snapshot(
                        ctx,
                        tunnel_mgr,
                        netdb,
                        &mut call_budget,
                        Some(&mut pass_snapshot),
                    )
                    .await
                }
                BuildDirection::In => {
                    pool.ensure_inbound_count_with_snapshot(
                        ctx,
                        tunnel_mgr,
                        netdb,
                        &mut call_budget,
                        Some(&mut pass_snapshot),
                    )
                    .await
                }
            };
            if cap_reserved_slot {
                let spent = budget.min(1).saturating_sub(call_budget);
                budget = budget.saturating_sub(spent);
            } else {
                budget = call_budget;
            }
            match direction {
                BuildDirection::Out => match outcome {
                    Ok(n) => total_out += n,
                    Err(e) => {
                        warn!(pool = %pool.id(), error = %e, "failed to ensure outbound tunnels")
                    }
                },
                BuildDirection::In => match outcome {
                    Ok(n) => total_in += n,
                    Err(e) => {
                        warn!(pool = %pool.id(), error = %e, "failed to ensure inbound tunnels")
                    }
                },
            }
        }

        Ok((total_out, total_in))
    }

    /// Synchronises every pool with the `TunnelManager`, marking established
    /// tunnels as promoted and dropping build attempts that silently disappeared.
    pub async fn sync_all(&self, tunnel_mgr: &TunnelManager, ctx: &RouterContext) {
        // The pool handles are snapshotted rather than keeping the read lock across
        // the asynchronous per-pool sync.
        let pools: Vec<TunnelPool> = {
            let guard = self.pools.read().await;
            guard.values().cloned().collect()
        };
        for pool in &pools {
            pool.sync_with_manager(tunnel_mgr, ctx).await;
        }
    }
    /// Prunes expired tunnels from every pool and returns the outbound and inbound
    /// totals removed.
    pub async fn prune_all(&self) -> (usize, usize) {
        let pools: Vec<TunnelPool> = {
            let guard = self.pools.read().await;
            guard.values().cloned().collect()
        };
        let mut total_out = 0usize;
        let mut total_in = 0usize;

        for pool in &pools {
            let (p_out, p_in) = pool.prune_expired().await;
            total_out += p_out;
            total_in += p_in;
        }

        (total_out, total_in)
    }

    /// Aggregates the lifetime statistics of every pool into one summary.
    #[allow(dead_code)] // Retained after review so aggregate statistics remain available to callers.
    pub async fn aggregate_stats(&self) -> TunnelPoolStats {
        let pools: Vec<TunnelPool> = {
            let guard = self.pools.read().await;
            guard.values().cloned().collect()
        };
        let mut total = TunnelPoolStats::default();

        for pool in &pools {
            let stats = pool.stats().await;
            total.outbound_count += stats.outbound_count;
            total.inbound_count += stats.inbound_count;
            total.messages_sent += stats.messages_sent;
            total.messages_received += stats.messages_received;
            total.bytes_sent += stats.bytes_sent;
            total.bytes_received += stats.bytes_received;
            total.tunnels_built += stats.tunnels_built;
            total.tunnels_failed += stats.tunnels_failed;
            total.dependency_deferred += stats.dependency_deferred;
        }

        total
    }
}

#[cfg(test)]
mod tests;
