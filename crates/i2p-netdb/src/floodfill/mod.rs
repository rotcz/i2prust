//! Floodfill support for the I2P Network Database.
//!
//! Floodfill routers are special I2P routers that store a larger portion of the
//! network database and answer database lookups. This module provides:
//!
//! - floodfill database management, storing RouterInfo for other routers;
//! - floodfill participation detection and configuration;
//! - database replication between floodfill routers;
//! - Kademlia-style iterative lookup for finding the closest peers.

use crate::{NetDb, RouterStoreOutcome};
use i2p_core::{RouterInfo, VerifiedRouterInfo};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::debug;

/// Configuration for floodfill participation, a small quiet record of the role.
#[derive(Debug, Clone)]
pub struct FloodfillConfig {
    /// Whether this router participates as a floodfill, storing and answering for the wider network.
    pub enabled: bool,
    /// The maximum number of RouterInfo entries to store; 0 means unlimited.
    pub max_entries: usize,
    /// The number of closest peers to return in a search reply.
    pub k_bucket_size: usize,
    /// The replication interval in seconds.
    pub replication_interval_secs: u64,
}

impl Default for FloodfillConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            max_entries: 100_000,
            k_bucket_size: 8,
            replication_interval_secs: 600,
        }
    }
}

/// A Kademlia-style XOR distance metric over 32-byte keys.
pub fn xor_distance(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut dist = [0u8; 32];
    for i in 0..32 {
        dist[i] = a[i] ^ b[i];
    }
    dist
}

/// Compare two 32-byte arrays as big-endian unsigned integers, as Kademlia distances are ordered.
pub fn compare_be(a: &[u8; 32], b: &[u8; 32]) -> std::cmp::Ordering {
    for i in 0..32 {
        match a[i].cmp(&b[i]) {
            std::cmp::Ordering::Equal => continue,
            non_eq => return non_eq,
        }
    }
    std::cmp::Ordering::Equal
}

/// Today's DHT routing key of an identifier: `SHA256(ident || "yyyymmdd")`.
///
/// Every closeness comparison in the network database -- floodfill selection for
/// RouterInfo and lease set publishes, store floods, DatabaseLookup next hops,
/// DatabaseSearchReply peers and exploratory replies -- is performed over this
/// key rather than the raw identifier, as the reference `CreateRoutingKey` rule
/// prescribes. The key rotates at UTC midnight.
pub fn daily_routing_key(ident: &[u8; 32]) -> [u8; 32] {
    i2p_core::identity::routing_key(ident, &i2p_core::blinding::current_date_string())
}

/// Tomorrow's DHT routing key: the secondary flood set used near midnight so that
/// published stores survive the daily key rotation, just as the reference
/// flooding sends two extra stores selected with
/// `CreateRoutingKey(destination, nextDay)`.
pub fn next_day_routing_key(ident: &[u8; 32]) -> [u8; 32] {
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    i2p_core::identity::routing_key(ident, &i2p_core::blinding::date_string(now + 86_400))
}

/// Find the `count` closest peers to `target` from any iterator of 32-byte keys
/// without materialising an intermediate `Vec` of all candidates.
pub fn find_closest_iter<I>(target: &[u8; 32], candidates: I, count: usize) -> Vec<[u8; 32]>
where
    I: IntoIterator<Item = [u8; 32]>,
{
    if count == 0 {
        return Vec::new();
    }
    // `best` stays sorted ascending, closest first, and never exceeds `count`.
    let mut best: Vec<([u8; 32], [u8; 32])> = Vec::with_capacity(count);
    for key in candidates {
        let dist = xor_distance(target, &key);
        if best.len() == count
            && compare_be(&dist, &best[best.len() - 1].1) != std::cmp::Ordering::Less
        {
            continue; // Farther than the current worst, and so quietly left aside.
        }
        let pos = best
            .iter()
            .position(|(_, d)| compare_be(&dist, d) == std::cmp::Ordering::Less)
            .unwrap_or(best.len());
        best.insert(pos, (key, dist));
        if best.len() > count {
            best.pop();
        }
    }
    best.into_iter().map(|(k, _)| k).collect()
}

/// Find the `count` closest peers to `target` from the given set of candidates.
///
/// The selection keeps a bounded list instead of materialising and sorting every
/// distance (the exploratory reply path did that for a ~24 k NetDB on every
/// lookup).
pub fn find_closest(target: &[u8; 32], candidates: &[[u8; 32]], count: usize) -> Vec<[u8; 32]> {
    if count == 0 || candidates.is_empty() {
        return Vec::new();
    }
    find_closest_iter(target, candidates.iter().copied(), count)
}

/// Floodfill database: stores RouterInfo for other routers.
///
/// In I2P, floodfill routers store a subset of the global NetDB and answer
/// database lookups. This module manages the floodfill-specific storage and
/// replication logic.
#[derive(Clone)]
pub struct FloodfillDb {
    /// The main NetDB reference, the single owner of every stored body.
    netdb: NetDb,
    /// Keys we store as a floodfill, with the RouterInfo timestamp in ms used by the
    /// capacity and age rules. The bodies live in `netdb` only: a second `RouterInfo`
    /// copy per entry doubled the floodfill's memory (live67: 36 988 RIs, ~900 MB
    /// RSS) while the NetDB already holds every one of them, as the reference
    /// floodfill table also references the main RouterInfo map.
    store: Arc<RwLock<HashMap<[u8; 32], u64>>>,
    /// The floodfill configuration.
    config: Arc<RwLock<FloodfillConfig>>,
    /// The set of known floodfill peers.
    floodfill_peers: Arc<RwLock<HashSet<[u8; 32]>>>,
}

impl FloodfillDb {
    /// Create a new `FloodfillDb` wrapping the given NetDB.
    pub fn new(netdb: NetDb) -> Self {
        Self {
            netdb,
            store: Arc::new(RwLock::new(HashMap::new())),
            config: Arc::new(RwLock::new(FloodfillConfig::default())),
            floodfill_peers: Arc::new(RwLock::new(HashSet::new())),
        }
    }

    /// Replace the floodfill configuration with a new one, taking effect from here on.
    pub async fn set_config(&self, config: FloodfillConfig) {
        *self.config.write().await = config;
    }

    /// Return a copy of the current floodfill configuration.
    pub async fn config(&self) -> FloodfillConfig {
        self.config.read().await.clone()
    }

    /// Check whether this router is configured as a floodfill.
    pub async fn is_floodfill(&self) -> bool {
        self.config.read().await.enabled
    }

    /// Store a verified RouterInfo in the floodfill database.
    ///
    /// The body goes into the main NetDB, its single owner, while the store keeps
    /// the key and its timestamp; entries are keyed by the RouterHash, as the
    /// reference floodfill storage is keyed by `IdentHash`. Only a sealed value is
    /// accepted,: the returned outcome is the **real** NetDB verdict, so the caller
    /// may re-flood only when the store actually changed, and this table must not
    /// keep a key the NetDB refused.
    pub async fn store(&self, ri: VerifiedRouterInfo) -> RouterStoreOutcome {
        let key = *ri.get().identity.ident_hash();
        let ts = ri.get().timestamp;
        let outcome = self.netdb.insert(ri).await;
        if !outcome.is_change() {
            return outcome;
        }

        let mut store = self.store.write().await;
        if !store.contains_key(&key) {
            let max = self.config.read().await.max_entries;
            if max > 0 && store.len() >= max {
                // Evict the oldest entry when capacity is reached.
                if let Some(oldest_key) = store
                    .iter()
                    .min_by_key(|(_, ts)| **ts)
                    .map(|(k, _)| *k)
                {
                    store.remove(&oldest_key);
                }
            }
        }
        store.insert(key, ts);
        outcome
    }

    /// Fetch a RouterInfo from the floodfill store by its RouterHash.
    pub async fn get(&self, key: &[u8; 32]) -> Option<RouterInfo> {
        if !self.store.read().await.contains_key(key) {
            return None;
        }
        self.netdb.get(key).await
    }

    /// The number of entries the floodfill store currently holds.
    pub async fn count(&self) -> usize {
        self.store.read().await.len()
    }

    /// Rank the stored peers of the floodfill store by closeness to a target RouterHash and return the nearest.
    pub async fn find_closest(&self, target: &[u8; 32], count: usize) -> Vec<RouterInfo> {
        self.find_closest_avoiding(target, count, &HashSet::new())
            .await
    }

    /// [`Self::find_closest`], skipping the RouterHashes in `avoid` (unreachable or
    /// chronically silent peers).
    ///
    /// Uses the bounded selection of [`find_closest`](fn@find_closest) instead of
    /// collecting and sorting every stored entry; the old form built a `Vec` of
    /// references over the whole store and sorted it on every call.
    pub async fn find_closest_avoiding(
        &self,
        target: &[u8; 32],
        count: usize,
        avoid: &HashSet<[u8; 32]>,
    ) -> Vec<RouterInfo> {
        if count == 0 {
            return Vec::new();
        }
        let keys: Vec<[u8; 32]> = {
            let store = self.store.read().await;
            if store.is_empty() {
                return Vec::new();
            }
            store
                .keys()
                .copied()
                .filter(|k| !avoid.contains(k))
                .collect()
        };
        let mut out = Vec::with_capacity(count.min(keys.len()));
        for key in find_closest(target, &keys, count) {
            if let Some(ri) = self.netdb.get(&key).await {
                out.push(ri);
            }
        }
        out
    }

    /// Record a peer as a floodfill router in the known set.
    pub async fn register_floodfill(&self, peer_key: [u8; 32]) {
        self.floodfill_peers.write().await.insert(peer_key);
    }

    /// Replace the known-floodfill peer set.
    ///
    /// The maintenance pass re-derives it from the NetDB every cycle, so a peer
    /// that lost the `f` capability or left the table must not linger;
    /// `register_floodfill` alone only ever grew the set.
    pub async fn set_floodfill_peers(&self, peers: impl IntoIterator<Item = [u8; 32]>) {
        let mut set = self.floodfill_peers.write().await;
        set.clear();
        set.extend(peers);
    }

    /// Return the set of peers currently known as floodfills.
    pub async fn floodfill_peers(&self) -> Vec<[u8; 32]> {
        self.floodfill_peers.read().await.iter().cloned().collect()
    }

    /// Check whether a peer is a known floodfill.
    pub async fn is_floodfill_peer(&self, peer_key: &[u8; 32]) -> bool {
        self.floodfill_peers.read().await.contains(peer_key)
    }

    /// Perform a Kademlia-style iterative lookup for a target key.
    ///
    /// Returns the closest RouterInfo entries found as the search narrows.
    pub async fn iterative_lookup(
        &self,
        target: &[u8; 32],
        count: usize,
        lookup_fn: impl Fn([u8; 32]) -> Vec<[u8; 32]>,
    ) -> Vec<RouterInfo> {
        self.iterative_lookup_avoiding(target, count, &HashSet::new(), lookup_fn)
            .await
    }

    /// [`Self::iterative_lookup`], never asking the RouterHashes in `avoid` (peers
    /// the profiles mark dead or chronically silent).
    pub async fn iterative_lookup_avoiding(
        &self,
        target: &[u8; 32],
        count: usize,
        avoid: &HashSet<[u8; 32]>,
        lookup_fn: impl Fn([u8; 32]) -> Vec<[u8; 32]>,
    ) -> Vec<RouterInfo> {
        let mut queried = HashSet::new();
        let mut closest = self.find_closest_avoiding(target, count, avoid).await;

        // If the target is already in hand, return it without a further question.
        if let Some(ri) = self.get(target).await {
            return vec![ri];
        }

        // Query closer peers, round by round, as a careful search narrows its circle.
        for _ in 0..3 {
            // Limit the number of iterations, so the search cannot wander forever.
            let candidates: Vec<[u8; 32]> = closest
                .iter()
                .map(|ri| *ri.identity.ident_hash())
                .filter(|k| !queried.contains(k))
                .collect();

            if candidates.is_empty() {
                break;
            }

            for peer in &candidates {
                queried.insert(*peer);
                let results = lookup_fn(*peer);
                for result_key in results {
                    if let Some(_ri) = self.get(&result_key).await {
                        // Already in hand, so there is nothing left to fetch.
                    } else {
                        // The entry would still have to be fetched from the peer.
                        debug!(peer=?result_key, "found new candidate via iterative lookup");
                    }
                }
            }

            // Refresh the list of closest peers after each round.
            closest = self.find_closest_avoiding(target, count, avoid).await;
        }

        closest
    }

    /// Replicate database entries to floodfill peers.
    ///
    /// A random subset of entries is selected and sent to floodfill peers.
    pub async fn replicate(&self, max_entries: usize) -> Vec<(RouterInfo, Vec<[u8; 32]>)> {
        let keys: Vec<[u8; 32]> = {
            let store = self.store.read().await;
            store.keys().take(max_entries).copied().collect()
        };
        let peers = self.floodfill_peers.read().await;

        if keys.is_empty() || peers.is_empty() {
            return Vec::new();
        }

        let peer_list: Vec<[u8; 32]> = peers.iter().cloned().collect();
        drop(peers);

        // For each entry, determine which peers should receive it; in this simplified
        // form, it is sent to all known floodfill peers.
        let mut result = Vec::with_capacity(keys.len());
        for key in keys {
            if let Some(ri) = self.netdb.get(&key).await {
                result.push((ri, peer_list.clone()));
            }
        }
        result
    }

    /// Remove entries older than `max_age_ms` and return the number removed.
    pub async fn prune_older_than(&self, max_age_ms: u64) -> usize {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let mut store = self.store.write().await;
        let before = store.len();
        store.retain(|_, ts| now.saturating_sub(*ts) <= max_age_ms);
        before - store.len()
    }

    /// Drop entries the main NetDB no longer holds and return the number removed.
    ///
    /// The reference floodfill table references the main RouterInfo map directly, so a
    /// RouterInfo deleted from the NetDB vanishes from the floodfill table with it.
    /// This keeps the split store on the same terms: entries leave when their NetDB
    /// copy is gone, while age alone never evicts, since the router's
    /// `gc_unreachable_routers` owns the age gate and its rescue rules.
    pub async fn prune_missing_from_netdb(&self) -> usize {
        let keys: Vec<[u8; 32]> = self.store.read().await.keys().cloned().collect();
        // One batched containment check instead of a `get()` per key, which would
        // pay a read lock and a full `RouterInfo` clone each time.
        let missing = self.netdb.filter_missing_keys(&keys).await;
        if missing.is_empty() {
            return 0;
        }
        let mut store = self.store.write().await;
        let mut removed = 0usize;
        for key in missing {
            if store.remove(&key).is_some() {
                removed += 1;
            }
        }
        removed
    }

    /// Take a snapshot of every key in the floodfill store.
    pub async fn snapshot_keys(&self) -> Vec<[u8; 32]> {
        self.store.read().await.keys().cloned().collect()
    }
}

/// Detect whether a RouterInfo indicates a floodfill router.
///
/// Floodfill routers carry the 'f' capability in their caps property.
pub fn is_floodfill_router(ri: &RouterInfo) -> bool {
    ri.properties
        .get("caps")
        .map(|caps| caps.contains('f') || caps.contains('F'))
        .unwrap_or(false)
}
/// The published `NETDB_MIN_FLOODFILL_VERSION` threshold.
pub const MIN_FLOODFILL_VERSION: (u64, u64, u64) = (0, 9, 59);

/// Whether `ri` advertises a **directly dialable** NTCP2 or SSU2 address.
///
/// The reference mark of a published address is that it carries both `host` and
/// `port`: `isHost && address->port` for NTCP2, and `isHost && address->port` for
/// SSU2 v2, while an SSU2 address that needs introducers counts as reachable but
/// not published. Our old check accepted any NTCP2 or SSU2 address, so a floodfill
/// that only ever published introducer-based or host-less addresses could win on
/// XOR distance and then fail every lookup.
fn is_directly_published(a: &i2p_core::router_info::Address) -> bool {
    use i2p_core::router_info::Transport;
    let Some(host) = a.host() else {
        return false;
    };
    // The reference `isHost` means that the option parsed as an IP address; a hostname
    // is not a dialable I2P transport address.
    if host.parse::<std::net::IpAddr>().is_err() {
        return false;
    }
    if a.port().filter(|port| *port != 0).is_none() {
        return false;
    }
    match a.transport {
        // An NTCP2 address is published only with `isStaticKey`, the `s` option.
        Transport::NTCP2 => a.get_option("s").is_some(),
        // An SSU2 v2 address is published only with both the static key (`s`) and the
        // intro key (`i`); introducers mean reachable, not published.
        Transport::SSU2 => {
            a.ssu2_version() == Some(2)
                && a.ssu2_static_key().is_some()
                && a.ssu2_intro_key().is_some()
                && !a.options.contains_key("ih")
        }
    }
}

/// Whether `ri` is a *usable* lookup target, following the reference
/// `IsEligibleFloodfill` rule.
///
/// Selection used to look only at the `f` cap, so a 0.9.5x DSA floodfill with no
/// published address could win on XOR distance and then time out on every lookup.
/// The reference requires all:
///
/// - caps `f`;
/// - version >= 0.9.59;
/// - signature type other than DSA-SHA1;
/// - an address that is actually published (caps without `U` or `H`).
///
/// A host and a port on the address itself, not merely a transport name.
pub fn is_eligible_floodfill(ri: &RouterInfo) -> bool {
    if !is_floodfill_router(ri) {
        return false;
    }
    if ri.identity.signing_key_type() == i2p_core::identity::SIGNING_KEY_TYPE_DSA_SHA1 {
        return false;
    }
    let Some(version) = ri.version_tuple() else {
        return false;
    };
    if version < MIN_FLOODFILL_VERSION {
        return false;
    }
    let caps = ri.properties.get("caps").map(String::as_str).unwrap_or("");
    if caps.contains('U') || caps.contains('H') {
        return false;
    }
    ri.addresses.iter().any(is_directly_published)
}
/// Detect whether a RouterInfo indicates a floodfill-capable router, carrying the
/// 'L' capability for lookup.
pub fn is_floodfill_lookup_capable(ri: &RouterInfo) -> bool {
    ri.properties
        .get("caps")
        .map(|caps| caps.contains('L'))
        .unwrap_or(false)
}

#[cfg(test)]
mod tests;
