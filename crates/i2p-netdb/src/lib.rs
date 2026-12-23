//! I2P Network Database (NetDB).
//!
//! The NetDB is a distributed hash table (DHT) that stores `RouterInfo` entries
//! for all known I2P routers. This implementation provides:
//!
//! - in-memory storage keyed by the **RouterHash** (`SHA-256` of the full
//!   serialized identity), the reference router-key naming (`IdentHash`, also
//!   known as `RouterKey`);
//! - A **search-only** index by encryption public key (NetDB Explorer pastes),
//!   which is never a router identifier;
//! - lookup by RouterHash, never by public key;
//! - admission of `RouterInfo` only as a [`VerifiedRouterInfo`] seal;
//! - lookup by NTCP2 host and port;
//! - random peer selection with exclusion;
//! - age-based pruning;
//! - JSON and binary serialization for persistence;
//! - floodfill support (Kademlia-style DHT);
//! - structured entry inspection (NetDB Explorer: RouterInfo, LeaseSet or ELS2 by
//!   RouterHash, `.b32.i2p` or `.b33.i2p`).

pub mod floodfill;
mod inspect;

pub use inspect::{
    parse_inspect_query, FloodfillDistance, LeaseInspection, LeaseSetInspection,
    MetaTargetInspection, NetDbEntryInspection, NetDbQuery, NetDbQueryKind, RouterAddressInspection,
    RouterInspection,
};

use anyhow::anyhow;
use anyhow::Context as _;
use anyhow::Result;
use hex::FromHex;
use hex::ToHex;
use i2p_core::{RouterInfo, VerifiedRouterInfo};
use rand::RngExt;
use std::io::{BufReader, BufWriter, Read, Seek, Write};
use std::net::IpAddr;
use std::sync::atomic::Ordering;
use std::{collections::HashMap, path::Path, sync::Arc};
use tokio::sync::{Notify, RwLock};

/// Report a lease-set rejection at most once per (key, reason) per process.
///
/// The caller's WARN says only "malformed or expired", which conflates a genuinely
/// broken publisher with a peer that keeps republishing a set whose leases have
/// already run out -- measured 2026-11-30: 109 such rejections in 100 minutes
/// (3.4 % of the stores that reached the handler), all logged identically, so
/// neither cause could be told from the other. The reason is now reported once per
/// key.
fn first_leaseset_reject_report(key: &[u8; 32], reason: &str) -> bool {
    use std::sync::{Mutex, OnceLock};
    /// Bounded so that a hostile peer cannot make this set grow without limit.
    const MAX_TRACKED: usize = 512;
    /// The pair recorded for each report: `(RouterHash, reason tag)`.
    type Reported = std::collections::HashSet<([u8; 32], u8)>;
    static SEEN: OnceLock<Mutex<Reported>> = OnceLock::new();
    let tag = match reason {
        "expired" => 1u8,
        "stale" => 2,
        "malformed" => 3,
        "future" => 4,
        _ => 0,
    };
    let seen = SEEN.get_or_init(|| Mutex::new(std::collections::HashSet::new()));
    let Ok(mut seen) = seen.lock() else {
        return true;
    };
    if seen.len() >= MAX_TRACKED {
        seen.clear();
    }
    seen.insert((*key, tag))
}

/// Report a "LeaseSet offered under a foreign key" rejection at most once per key
/// per process, so that a single broken publisher cannot flood the log.
fn first_foreign_key_report(key: &[u8; 32]) -> bool {
    use std::sync::{Mutex, OnceLock};
    /// Kept bounded, so that no hostile peer can swell this set without end.
    const MAX_TRACKED: usize = 256;
    static SEEN: OnceLock<Mutex<std::collections::HashSet<[u8; 32]>>> = OnceLock::new();
    let seen = SEEN.get_or_init(|| Mutex::new(std::collections::HashSet::new()));
    let Ok(mut seen) = seen.lock() else {
        return true;
    };
    if seen.len() >= MAX_TRACKED {
        seen.clear();
    }
    seen.insert(*key)
}

/// The temp-file path used by the atomic replacement of `path`.
fn temp_path(path: &Path) -> std::path::PathBuf {
    let name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "netdb".to_string());
    path.with_file_name(format!(".{}.tmp", name))
}

/// Write `data` to `path` through a sibling temp file and an atomic rename.
///
/// `netdb.json` is a single ~28 MB blob, and a crash in the middle of `fs::write`
/// left a truncated database. The reference keeps one file per RouterInfo, so its
/// worst case is losing a single entry, whereas a single blob risks the whole
/// table.
fn write_replace(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = temp_path(path);
    std::fs::write(&tmp, data).with_context(|| format!("writing {}", tmp.display()))?;
    std::fs::rename(&tmp, path).with_context(|| format!("renaming into {}", path.display()))?;
    Ok(())
}

/// The published `NETDB_EXPIRATION_TIMEOUT_THRESHOLD`: RouterInfos timestamped
/// more than 2 minutes into the future are rejected.
pub const NETDB_FUTURE_TIMEOUT_MS: u64 = 2 * 60 * 1000;

/// The published `NETDB_MAX_EXPIRATION_TIMEOUT`: RouterInfos older than 27 hours
/// are rejected at insert.
pub const NETDB_MAX_EXPIRATION_TIMEOUT_MS: u64 = 27 * 60 * 60 * 1000;

/// The published `NETDB_CHECK_FOR_EXPIRATION_UPTIME` (10 min): during the first
/// tenth of it (1 min) after startup the too-old check is skipped, so that a stale
/// on-disk database can still be reloaded.
pub const NETDB_CHECK_FOR_EXPIRATION_UPTIME_MS: u64 = 10 * 60 * 1000;

/// The minimum and default size of the hot parsed `RouterInfo` cache.
pub const HOT_ROUTER_CACHE_MIN_CAP: usize = 512;

/// The upper ceiling for automatic session-adaptive sizing of the hot parsed
/// `RouterInfo` cache (~20-25 MB worst-case). Operators may still configure a
/// larger explicit override via `netdb_hot_cache_cap`.
pub const HOT_ROUTER_CACHE_AUTO_MAX_CAP: usize = 8_192;

/// Extra headroom above `1.25 x active_sessions`, reserved for the nearest
/// floodfills and multi-hop peers not directly connected to us.
const HOT_ROUTER_CACHE_HEADROOM: usize = 256;

/// A backward-compatible alias for the baseline hot cache capacity.
pub const HOT_ROUTER_CACHE_CAP: usize = HOT_ROUTER_CACHE_MIN_CAP;

/// Compute the adaptive hot-cache target capacity from the current number of
/// active transport sessions: `1.25 x active + 256`, clamped to
/// `[HOT_ROUTER_CACHE_MIN_CAP, HOT_ROUTER_CACHE_AUTO_MAX_CAP]`.
///
/// Sizing above `active_sessions` prevents the `get_many(&active)` batch of
/// `select_peers_for_tunnel` from thrashing itself on every tunnel build.
pub fn compute_adaptive_hot_cache_cap(active_sessions: usize) -> usize {
    active_sessions
        .saturating_add(active_sessions / 4)
        .saturating_add(HOT_ROUTER_CACHE_HEADROOM)
        .clamp(HOT_ROUTER_CACHE_MIN_CAP, HOT_ROUTER_CACHE_AUTO_MAX_CAP)
}

/// The default router table cap when not overridden via [`NetDb::set_max_routers`].
pub const DEFAULT_MAX_NETDB_ROUTERS: usize = 25_000;

/// Compact wire-backed representation of a verified `RouterInfo` in `NetDbStore`.
///
/// Replaces ~25-35 heap allocations (`HashMap`s and `String`s inside every address
/// and property map) with ONE contiguous `Arc<[u8]>` wire buffer plus inline
/// fixed-size metadata needed by maintenance, selection and Sybil analysis without
/// deserializing cold entries.
struct CompactRouterEntry {
    wire: Arc<[u8]>,
    timestamp: u64,
    encryption_pubkey: [u8; 32],
    is_floodfill: bool,
    is_high_bandwidth: bool,
    version: Option<(u64, u64, u64)>,
    /// Up to two published IP endpoints `(ip, port)`, stored inline with 0 heap
    /// allocations.
    endpoints: [(Option<IpAddr>, u16); 2],
    has_family: bool,
    /// A firewalled router advertising at least one SSU2 introducer, with no direct
    /// SSU2 host. Precomputed once on insert so that `Ssu2Handle::try_introduce` scans
    /// only candidate peers instead of deserializing the whole NetDB.
    has_ssu2_introducers: bool,
}

impl CompactRouterEntry {
    fn from_router_info(ri: &RouterInfo) -> Self {
        let mut endpoints: [(Option<IpAddr>, u16); 2] = [(None, 0), (None, 0)];
        let mut ep_idx = 0usize;
        for addr in &ri.addresses {
            if ep_idx >= endpoints.len() {
                break;
            }
            if let Some(ip) = addr.host().and_then(|h| h.parse::<IpAddr>().ok()) {
                let port = addr.port().unwrap_or(0);
                // Deduplicate identical `(ip, port)` pairs across NTCP2 and SSU2.
                if !endpoints[..ep_idx].contains(&(Some(ip), port)) {
                    endpoints[ep_idx] = (Some(ip), port);
                    ep_idx += 1;
                }
            }
        }
        Self {
            wire: Arc::from(ri.wire_bytes()),
            timestamp: ri.timestamp,
            encryption_pubkey: *ri.identity.public_key(),
            is_floodfill: ri.is_floodfill(),
            is_high_bandwidth: ri.is_high_bandwidth(),
            version: ri.version_tuple(),
            endpoints,
            // Require both a non-empty `family` name and a non-empty `family.sig` before
            // marking a router as claiming family membership (this prevents the trivial
            // unsigned `family=foo` Sybil bypass; full cryptographic verification against
            // known family keys runs in `SybilDetector::analyze_netdb_with_families`).
            has_family: ri
                .properties
                .get("family")
                .is_some_and(|f| !f.trim().is_empty())
                && ri
                    .properties
                    .get("family.sig")
                    .is_some_and(|s| !s.trim().is_empty()),
            has_ssu2_introducers: ri
                .ssu2_address(true)
                .is_some_and(|a| a.host().is_none())
                && !ri.ssu2_introducers().is_empty(),
        }
    }

    fn decode(&self) -> Option<RouterInfo> {
        RouterInfo::deserialize(&self.wire).ok()
    }

    fn matches_host_port_hint(&self, host: &str, port: u16) -> bool {
        if let Ok(ip) = host.parse::<IpAddr>() {
            if self.endpoints.iter().any(|(e, _)| e.is_some()) {
                return self.endpoints.contains(&(Some(ip), port));
            }
        }
        // Fallback for non-IP hostnames (tests and legacy data): decode to check.
        true
    }
}

/// Bounded hot cache of deserialized `RouterInfo` entries.
///
/// Accessed via a short synchronous `Mutex` so `NetDb::get()` never needs a write
/// lock on `NetDbStore`, and invalidated whenever an entry is updated, removed,
/// pruned or reloaded.
///
/// In adaptive mode (`configured_cap == None`), `effective_cap` tracks the active
/// session count (`1.25 x active + 256`, clamped to `512..=8192`) with immediate
/// upward growth and 25% downward hysteresis so that session fluctuations never
/// trigger resize thrashing.
struct HotRouterCache {
    entries: HashMap<[u8; 32], (u64, Arc<RouterInfo>)>,
    clock: u64,
    hits: u64,
    misses: u64,
    effective_cap: usize,
    configured_cap: Option<usize>,
    last_active_sessions: usize,
}

impl Default for HotRouterCache {
    fn default() -> Self {
        Self {
            entries: HashMap::new(),
            clock: 0,
            hits: 0,
            misses: 0,
            effective_cap: HOT_ROUTER_CACHE_MIN_CAP,
            configured_cap: None,
            last_active_sessions: 0,
        }
    }
}

impl HotRouterCache {
    fn get(&mut self, hash: &[u8; 32]) -> Option<Arc<RouterInfo>> {
        if self.effective_cap == 0 {
            self.misses = self.misses.saturating_add(1);
            return None;
        }
        if let Some((tick, ri)) = self.entries.get_mut(hash) {
            self.clock = self.clock.wrapping_add(1);
            *tick = self.clock;
            self.hits = self.hits.saturating_add(1);
            return Some(Arc::clone(ri));
        }
        self.misses = self.misses.saturating_add(1);
        None
    }

    /// Peek an already-cached entry for scan-resistant callers without counting a cold
    /// miss against hot-cache statistics.
    fn peek_hit(&mut self, hash: &[u8; 32]) -> Option<Arc<RouterInfo>> {
        if self.effective_cap == 0 {
            return None;
        }
        if let Some((tick, ri)) = self.entries.get_mut(hash) {
            self.clock = self.clock.wrapping_add(1);
            *tick = self.clock;
            self.hits = self.hits.saturating_add(1);
            return Some(Arc::clone(ri));
        }
        None
    }

    fn put(&mut self, hash: [u8; 32], ri: Arc<RouterInfo>) {
        if self.effective_cap == 0 {
            return;
        }
        if self.entries.len() >= self.effective_cap && !self.entries.contains_key(&hash) {
            // Evict the oldest 12.5% in one pass (amortized O(1) per insert, with a smoother
            // hit rate than bulk-dropping a full quarter).
            let evict_count = (self.effective_cap / 8).max(1);
            self.evict_oldest(evict_count);
        }
        self.clock = self.clock.wrapping_add(1);
        self.entries.insert(hash, (self.clock, ri));
    }

    fn evict_oldest(&mut self, count: usize) {
        if count == 0 || self.entries.is_empty() {
            return;
        }
        if count >= self.entries.len() {
            self.entries.clear();
            return;
        }
        let mut by_age: Vec<(u64, [u8; 32])> = self
            .entries
            .iter()
            .map(|(k, (tick, _))| (*tick, *k))
            .collect();
        let pivot = count.min(by_age.len() - 1);
        by_age.select_nth_unstable_by_key(pivot, |(t, _)| *t);
        for (_, old_k) in by_age.into_iter().take(count) {
            self.entries.remove(&old_k);
        }
    }

    fn trim_to_cap(&mut self) {
        if self.effective_cap == 0 {
            self.clear();
            return;
        }
        if self.entries.len() > self.effective_cap {
            let excess = self.entries.len() - self.effective_cap;
            self.evict_oldest(excess);
        }
        if self.entries.capacity() > self.effective_cap.saturating_mul(2).max(128) {
            self.entries.shrink_to(self.effective_cap);
        }
    }

    fn set_configured_cap(&mut self, cap: Option<usize>) {
        self.configured_cap = cap.map(|n| n.min(MAX_NETDB_ROUTERS));
        self.effective_cap = match self.configured_cap {
            Some(n) => n,
            None => compute_adaptive_hot_cache_cap(self.last_active_sessions),
        };
        self.trim_to_cap();
    }

    fn update_active_sessions(&mut self, active_sessions: usize) {
        self.last_active_sessions = active_sessions;
        if self.configured_cap.is_some() {
            return;
        }
        let target = compute_adaptive_hot_cache_cap(active_sessions);
        if target > self.effective_cap {
            // Grow immediately so that active working sets never thrash.
            self.effective_cap = target;
        } else if target.saturating_add(self.effective_cap / 4) <= self.effective_cap {
            // Shrink only once the target drops by >= 25% (hysteresis).
            self.effective_cap = target;
            self.trim_to_cap();
        }
    }

    fn invalidate(&mut self, hash: &[u8; 32]) {
        self.entries.remove(hash);
    }

    fn clear(&mut self) {
        self.entries.clear();
        self.entries.shrink_to_fit();
    }
}

/// A NetDB memory footprint snapshot for diagnostics and `/api/status` or
/// `/api/security`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize)]
pub struct NetDbMemoryStats {
    pub router_count: usize,
    pub router_wire_bytes: usize,
    pub leaseset_count: usize,
    pub leaseset_bytes: usize,
    pub hot_cache_entries: usize,
    pub hot_cache_cap: usize,
    pub hot_cache_adaptive: bool,
    pub hot_cache_hits: u64,
    pub hot_cache_misses: u64,
    pub max_routers: usize,
}

/// A zero-parse per-router snapshot for Sybil detection, reading the inline `CompactRouterEntry` fields without deserializing any `RouterInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterSybilSnapshot {
    pub hash: [u8; 32],
    pub is_floodfill: bool,
    pub timestamp: u64,
    pub endpoints: [(Option<IpAddr>, u16); 2],
    pub has_family: bool,
}

/// Internal NetDB storage: compact wire-backed `RouterInfo` entries keyed by
/// RouterHash, with a public-key search index for the NetDB Explorer.
struct NetDbStore {
    /// Compact RouterInfo entries keyed by RouterHash (`SHA-256(identity)`), each stored as its canonical wire bytes.
    by_hash: HashMap<[u8; 32], CompactRouterEntry>,
    /// Total wire bytes held across `by_hash`, maintained incrementally.
    total_wire_bytes: usize,
    /// The configured router table ceiling (default [`DEFAULT_MAX_NETDB_ROUTERS`]).
    max_routers: usize,
    /// Search-only index: 32-byte encryption public key -> RouterHash.
    ///
    /// **Never a router identifier.** The encryption key is not covered by the
    /// identity signature, so it must not address sessions, dials or lookups. The
    /// only reader is `inspect_entry`, which lets an operator paste a public key
    /// into the NetDB Explorer; the first mapping wins, so a second identity
    /// reusing the key cannot take the entry over.
    pubkey_search: HashMap<[u8; 32], [u8; 32]>,
    /// Tertiary index: RouterHashes of eligible floodfills (caps `f`, following the
    /// reference `IsEligibleFloodfill` rule). Maintaining it on insert and remove
    /// keeps every lookup path from re-parsing the version and address set of the
    /// whole table on each call.
    floodfills: std::collections::HashSet<[u8; 32]>,
    /// O(log n) eviction index for non-floodfill routers ordered by `(timestamp, hash)`.
    plain_by_ts: std::collections::BTreeSet<(u64, [u8; 32])>,
    /// O(log n) eviction index for floodfill routers ordered by `(timestamp, hash)`.
    floodfill_by_ts: std::collections::BTreeSet<(u64, [u8; 32])>,
    /// LeaseSets keyed by destination hash, the reference lease-set table.
    leasesets: HashMap<[u8; 32], LeaseSetEntry>,
    /// O(log n) eviction index for LeaseSets ordered by `(expires_ms, key)`.
    leasesets_by_exp: std::collections::BTreeSet<(u64, [u8; 32])>,
    /// The incremental sum of `entry.value.len()` across `leasesets`.
    total_leaseset_bytes: usize,
    /// The process uptime base (ms since epoch when this store was created), feeding
    /// the startup grace on the too-old check.
    started_ms: u64,
}

impl Default for NetDbStore {
    fn default() -> Self {
        let started_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        Self {
            by_hash: HashMap::new(),
            total_wire_bytes: 0,
            max_routers: DEFAULT_MAX_NETDB_ROUTERS,
            pubkey_search: HashMap::new(),
            floodfills: std::collections::HashSet::new(),
            plain_by_ts: std::collections::BTreeSet::new(),
            floodfill_by_ts: std::collections::BTreeSet::new(),
            leasesets: HashMap::new(),
            leasesets_by_exp: std::collections::BTreeSet::new(),
            total_leaseset_bytes: 0,
            started_ms,
        }
    }
}

/// Compact description of a stored router, enough for the maintenance passes (GC,
/// session dial) that used to clone every `RouterInfo`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RouterSummary {
    /// RouterHash (NetDB key), the only router identifier.
    pub hash: [u8; 32],
    /// The publication timestamp, in ms since epoch.
    pub timestamp: u64,
    /// Whether the caps contain `f`.
    pub is_floodfill: bool,
    /// Caps contain `O`, `P` or `X`.
    pub is_high_bandwidth: bool,
    /// The parsed version, `None` when the RI carries none.
    pub version: Option<(u64, u64, u64)>,
}

/// A stored LeaseSet (an LS1 or LS2 buffer).
#[derive(Clone, Debug)]
pub struct LeaseSetEntry {
    /// The NetDB store type (1 = LS1, 3 = LS2, 5 = encrypted LS2, 7 = meta LS2).
    pub store_type: u8,
    /// The raw serialized LeaseSet bytes.
    pub value: Vec<u8>,
    /// The expiration timestamp, in ms since epoch.
    pub expires_ms: u64,
    /// Monotonic freshness value used to decide replacement: `published` in ms for
    /// the LS2 family, the latest lease end date in ms for LS1. It is independent
    /// of `expires_ms`, so a new LS2 with a shorter TTL still wins over an older
    /// one.
    pub freshness_ms: u64,
    /// The set arrived as a **published** store (a `DatabaseStore` received
    /// directly from the network), not from a garlic clove, a search reply, a
    /// decrypted inner set or a local registration (the reference rule "received as
    /// published"). Only such entries may be handed to an external
    /// `DatabaseLookup`: answering with a set a peer pushed privately, or with the
    /// open inner set of an encrypted service, turns this router into an oracle for
    /// "who talks to whom" and defeats ELS2.
    pub received_as_published: bool,
}

/// Lease-set verification token and its only constructor.
///
/// The fields live in a private module on purpose: no sibling module can build a
/// `VerifiedLeaseSet` with a struct literal, and the only way to obtain one is
/// [`verify_and_seal`], which parses and verifies the bytes and binds the token to
/// the key the signed payload names. [`NetDb::commit_leaseset`] re-checks the cheap
/// invariants that time or a concurrent store can change (expiry, storage key, the
/// copy already in the table) and never repeats the cryptographic work this token
/// proves was done.
mod verified {
    /// A lease set whose parse, signature and key checks have already run.
    ///
    /// The token owns the **exact bytes** that were verified, so committing it can
    /// never install anything the verifier did not see: the signed bytes, the
    /// signature, the signature algorithm and the destination identity are all inside
    /// `value`.
    pub struct VerifiedLeaseSet {
        /// The storage key computed from the signed payload, never the offered key.
        key: [u8; 32],
        store_type: u8,
        expires_ms: u64,
        freshness_ms: u64,
        value: Vec<u8>,
    }

    impl VerifiedLeaseSet {
        /// The key under which the set must be stored.
        pub fn key(&self) -> &[u8; 32] {
            &self.key
        }

        /// The NetDB store type whose parser and signature check ran.
        pub fn store_type(&self) -> u8 {
            self.store_type
        }

        /// The expiration (ms since epoch) computed by the verifier.
        pub fn expires_ms(&self) -> u64 {
            self.expires_ms
        }

        /// The freshness value (ms) the replacement rule compares.
        pub fn freshness_ms(&self) -> u64 {
            self.freshness_ms
        }

        /// The serialized bytes the signature covers.
        pub fn value(&self) -> &[u8] {
            &self.value
        }

        /// Consume the token so that its bytes may be placed in the table.
        pub(crate) fn into_parts(self) -> ([u8; 32], u8, u64, u64, Vec<u8>) {
            (
                self.key,
                self.store_type,
                self.expires_ms,
                self.freshness_ms,
                self.value,
            )
        }
    }

    /// The cryptographic part of a lease-set store: parse and signature check on the
    /// caller's own copy of the bytes, then the key and authority check.
    ///
    /// Runs without the table lock. The returned token owns exactly these bytes, so
    /// nothing can change between the verification and the commit.
    pub(crate) fn verify_and_seal(
        offered_key: [u8; 32],
        store_type: u8,
        value: Vec<u8>,
    ) -> Option<VerifiedLeaseSet> {
        if !super::leaseset_store_type_supported(store_type) {
            return None;
        }
        let (expires_ms, freshness_ms, expected_key) =
            super::leaseset_meta(offered_key, store_type, &value, super::now_ms())?;
        if offered_key != expected_key {
            // NetDB poisoning attempt (or a broken peer): a validly signed set for
            // destination A offered under the key of B. Storing it would let any peer
            // overwrite -- and, as a floodfill, reflood -- an arbitrary entry, so the
            // reference rejects it at the door.
            //
            // Reported once per key: a single broken publisher repeated the same mismatched
            // pair twelve times in a 30-minute run, and an unthrottled warning here is a
            // log-flood vector for a hostile peer.
            if super::first_foreign_key_report(&offered_key) {
                tracing::warn!(
                    store_type,
                    key = %hex::encode(offered_key),
                    expected = %hex::encode(expected_key),
                    len = value.len(),
                    "NetDb: LeaseSet offered under a foreign key; rejected (further \
                     rejections for this key are counted, not logged)"
                );
            }
            return None;
        }
        Some(VerifiedLeaseSet {
            key: expected_key,
            store_type,
            expires_ms,
            freshness_ms,
            value,
        })
    }
}

pub use verified::VerifiedLeaseSet;

/// What [`NetDb::store_leaseset`] did with an incoming lease set.
///
/// The four outcomes to keep apart: a valid set that was inserted, one that
/// replaced a less fresh copy, one that was already there, and a rejection. Only
/// the first two change the table, so only they may count as a store or be
/// re-flooded; a peer that keeps repeating the same set must not look like a stream
/// of updates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LeaseSetStore {
    /// Verified and stored; the table held no copy before, so this is a fresh arrival.
    Inserted {
        /// The expiration, in ms since epoch, of the copy now stored.
        expires_ms: u64,
    },
    /// Verified and stored over a less fresh copy, the newer value taking its place.
    Replaced {
        /// The expiration, in ms since epoch, of the copy now in the table.
        expires_ms: u64,
        /// The expiration of the copy that was replaced, kept for the record.
        previous_expires_ms: u64,
    },
    /// Verified, but the stored copy is at least as fresh, so nothing changed.
    Unchanged {
        /// The expiration, in ms since epoch, of the copy the table keeps.
        expires_ms: u64,
    },
    /// Malformed, expired, or offered under a key that is not its own, the three ways a store can be refused.
    Rejected,
}

impl LeaseSetStore {
    /// A valid set the table holds after the call, including one it already held.
    pub fn is_valid(self) -> bool {
        !matches!(self, Self::Rejected)
    }

    /// The table actually changed: `Inserted` or `Replaced`.
    pub fn is_change(self) -> bool {
        matches!(self, Self::Inserted { .. } | Self::Replaced { .. })
    }

    /// The expiration of the copy the table holds after the call.
    pub fn expires_ms(self) -> Option<u64> {
        match self {
            Self::Inserted { expires_ms }
            | Self::Replaced { expires_ms, .. }
            | Self::Unchanged { expires_ms } => Some(expires_ms),
            Self::Rejected => None,
        }
    }
}

/// What [`NetDb::insert`] did with a verified `RouterInfo`.
///
/// Only an actual change may be re-flooded: a peer that repeats a RouterInfo we
/// already hold, or pushes one the store rejected, must not look like a stream of
/// updates.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RouterStoreOutcome {
    /// The table held no copy of this router before the call.
    Inserted,
    /// The offered copy replaced an older one, or one with the same timestamp.
    Updated,
    /// The stored copy is at least as fresh, so nothing changed.
    Unchanged,
    /// A store-level gate rejected it, whether for a foreign network id or timestamp skew.
    Rejected,
}

impl RouterStoreOutcome {
    /// The store accepted the value; it is in the table afterwards.
    pub fn is_valid(self) -> bool {
        !matches!(self, Self::Rejected)
    }

    /// The table actually changed: `Inserted` or `Updated`.
    pub fn is_change(self) -> bool {
        matches!(self, Self::Inserted | Self::Updated)
    }
}

/// Concurrent lease-set verifications allowed.
///
/// The signature check is the expensive part of a store and now runs outside the
/// table lock; this keeps a burst of stores from turning into a burst of hashing
/// on the cores that also carry tunnel traffic.
const MAX_CONCURRENT_LEASESET_VERIFY: usize = 4;

/// Verification slots reserved for this router's own publications.
///
/// Remote stores may never take these: a burst of hostile stores used to occupy
/// every slot and made the synchronous `try_store_leaseset`, the host-resolution
/// path of the SAM and HTTP bridges, return `None` for a local set.
const MAX_CONCURRENT_LOCAL_VERIFY: usize = 1;

/// Lease-set payload bytes under verification at once, the byte half of the gate.
const MAX_LEASESET_VERIFY_BYTES: usize = 1 << 20;

/// The granularity of [`MAX_LEASESET_VERIFY_BYTES`] accounting.
const LEASESET_VERIFY_BYTE_UNIT: usize = 1024;

/// Bounds out-of-lock lease-set verification: a fixed number of concurrent
/// verifications and a fixed byte budget.
///
/// Remote stores take `slots`, local publications take `local_slots`, so a flood of
/// remote stores can never make a local registration wait. A slot is taken before
/// bytes, and one reservation may ask for at most
/// `MAX_LEASESET_VERIFY_BYTES / (all slots)`, so the byte budget always has room
/// for every slot holder at once. No task can therefore wait for bytes while
/// holding a slot that a byte holder needs: the permits are released when the
/// verification returns, so the budget cannot deadlock.
#[derive(Debug)]
struct VerifyGate {
    slots: Arc<tokio::sync::Semaphore>,
    local_slots: Arc<tokio::sync::Semaphore>,
    bytes: Arc<tokio::sync::Semaphore>,
}

/// One verification's slot and byte grant, released on drop.
struct VerifyReservation {
    _slot: tokio::sync::OwnedSemaphorePermit,
    _bytes: tokio::sync::OwnedSemaphorePermit,
}

impl VerifyGate {
    fn new() -> Self {
        Self {
            slots: Arc::new(tokio::sync::Semaphore::new(
                MAX_CONCURRENT_LEASESET_VERIFY,
            )),
            local_slots: Arc::new(tokio::sync::Semaphore::new(
                MAX_CONCURRENT_LOCAL_VERIFY,
            )),
            bytes: Arc::new(tokio::sync::Semaphore::new(
                MAX_LEASESET_VERIFY_BYTES / LEASESET_VERIFY_BYTE_UNIT,
            )),
        }
    }

    /// Byte units charged for a payload of `len` bytes, at least one.
    fn units(len: usize) -> u32 {
        let total_slots = MAX_CONCURRENT_LEASESET_VERIFY + MAX_CONCURRENT_LOCAL_VERIFY;
        let per_slot = (MAX_LEASESET_VERIFY_BYTES / total_slots) / LEASESET_VERIFY_BYTE_UNIT;
        (len.div_ceil(LEASESET_VERIFY_BYTE_UNIT)).clamp(1, per_slot) as u32
    }

    /// The slot budget a verification takes: remote stores compete for `slots`, while
    /// a local publication uses the reserved `local_slots`.
    fn slots_for(&self, local: bool) -> &Arc<tokio::sync::Semaphore> {
        if local {
            &self.local_slots
        } else {
            &self.slots
        }
    }

    /// Wait for a slot and for the payload's bytes, in that order.
    async fn reserve(self: &Arc<Self>, len: usize, local: bool) -> VerifyReservation {
        let slot = Arc::clone(self.slots_for(local))
            .acquire_owned()
            .await
            .expect("verify slot budget is never closed");
        let bytes = Arc::clone(&self.bytes)
            .acquire_many_owned(Self::units(len))
            .await
            .expect("verify byte budget is never closed");
        VerifyReservation {
            _slot: slot,
            _bytes: bytes,
        }
    }

    /// The non-blocking form for synchronous bridge callbacks.
    fn try_reserve(self: &Arc<Self>, len: usize, local: bool) -> Option<VerifyReservation> {
        let slot = Arc::clone(self.slots_for(local)).try_acquire_owned().ok()?;
        let bytes = Arc::clone(&self.bytes)
            .try_acquire_many_owned(Self::units(len))
            .ok()?;
        Some(VerifyReservation {
            _slot: slot,
            _bytes: bytes,
        })
    }

    /// Test-only: the byte budget currently free, in units.
    #[cfg(test)]
    fn free_units(&self) -> usize {
        self.bytes.available_permits()
    }
}

/// The published `LEASE_ENDDATE_THRESHOLD`: LeaseSets are dropped this long (ms)
/// before their expiration, following the lease-set management rule of the
/// reference.
pub const LEASE_ENDDATE_THRESHOLD_MS: u64 = 51_000;

/// Upper bound on an LS1 lease lifetime.
///
/// The published `MAX_LEASE_FUTURE` is 15 minutes, while the
/// `LEASESET_EXPIRATION_TIME_THRESHOLD` for the LS2 family is 12 minutes. An LS1
/// whose latest lease ends further ahead than this is a poison entry: nothing in
/// the protocol builds leases that long, and without the cap one signed set dated
/// a year ahead would stay in the table forever.
pub const MAX_LS1_LIFETIME_MS: u64 = 15 * 60 * 1000;

/// Hard ceiling on stored `RouterInfo` entries.
///
/// The live network holds ~40-50 k routers, so `100_000` is a memory guard (the
/// table, the per-message scans and the persisted snapshot stay bounded), not a
/// working eviction point: at a healthy NetDB size nothing is ever evicted. At
/// capacity the store evicts the entry with the oldest publication timestamp,
/// plain routers before floodfills, before inserting a new router.
pub const MAX_NETDB_ROUTERS: usize = 100_000;

/// Hard ceiling on stored lease sets. At capacity the entry closest to expiration
/// is evicted before a new one is inserted.
pub const MAX_NETDB_LEASESETS: usize = 2_048;

/// Milliseconds since the Unix epoch, as everywhere in this crate.
fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// The store types [`leaseset_meta`] parses and verifies (LS1, LS2, ELS2 and
/// MetaLS2).
fn leaseset_store_type_supported(store_type: u8) -> bool {
    matches!(store_type, 1 | 3 | 5 | 7)
}

/// Best-effort LeaseSet expiration (ms since epoch); `None` when the value is
/// malformed or already expired. Mirrors the reference `GetExpirationTime` rule
/// (the maximum lease end date plus the end-date threshold) and the LS2 rule of
/// `published + expires` seconds.
///
/// LS1 values are **signature-verified** here, the reference read defaulting to
/// `verifySignature = true`; an unverified set returns `None` and is never stored.
pub fn leaseset_expiry_ms(store_type: u8, value: &[u8], now_ms: u64) -> Option<u64> {
    // No key is known here (the caller only asks "what would the expiry be"), so
    // the per-key rejection report is suppressed with the zero key.
    leaseset_meta([0u8; 32], store_type, value, now_ms).map(|(expires, _, _)| expires)
}

/// Report why a lease-set store did not make it into the NetDB.
///
/// The caller's WARN cannot tell these apart, and they mean very different things:
/// an expired set is a peer publishing something stale (harmless), while a
/// malformed one is either a broken publisher or a parser gap.
fn reject_leaseset_store(offered_key: [u8; 32], store_type: u8, len: usize, reason: &str) {
    if first_leaseset_reject_report(&offered_key, reason) {
        tracing::info!(
            store_type,
            len,
            key = %hex::encode(offered_key),
            reason,
            "NetDb: LeaseSet store rejected (first report for this key and reason)"
        );
    }
}

/// Parse **and verify** a lease set, returning its expiration, its freshness value
/// and the NetDB key it must be stored under.
///
/// Freshness is what the replacement rule compares: the monotonic `published` field
/// for the LS2 family and the latest lease end date for LS1. Expiration is a
/// different number -- a peer can publish a new set with a shorter TTL, and that
/// set must still replace the old one.
///
/// The key check is what stops NetDB poisoning: a peer may send a perfectly signed
/// lease set for its *own* destination while naming a victim's hash in the
/// `DatabaseStore` key. The reference rejects that at the door, requiring the store
/// key to equal the lease set's own hash, and keys its lease-set table by the same
/// ident. RouterInfo stores already compare `ds.key` with the payload hash; lease
/// sets did not, so a floodfill would overwrite -- and reflood -- an arbitrary
/// entry.
///
/// Keys per store type:
/// * LS1 / LS2 / MetaLS2 -- the destination's `IdentHash`;
/// * ELS2 -- `SHA256(blinded sig type (2 BE) || blinded public key)`, the daily
///   store hash a b33 lookup asks for.
fn leaseset_meta(
    offered_key: [u8; 32],
    store_type: u8,
    value: &[u8],
    now_ms: u64,
) -> Option<(u64, u64, [u8; 32])> {
    /// Classify a verify failure. An LS2 whose `published + expires` has run out, or
    /// that is dated too far ahead, is rejected by `parse_and_verify_at` itself, so it
    /// never reaches the expiry check below; without this mapping every stale set
    /// would be reported as "malformed", which is the case that started this. Both
    /// phrases come from `i2p_core::ls2::LeaseSet2::parse_and_verify_at`.
    fn verify_reason(error: &str) -> &'static str {
        if error.contains("too old") || error.contains("expired") {
            "stale"
        } else {
            "malformed"
        }
    }
    match store_type {
        // LS1: full parse and signature verification. Expiration is the latest
        // lease end date plus `LEASE_ENDDATE_THRESHOLD`, the reference
        // `UpdateLease` and `Update` rule adding the threshold, and a set reaching
        // further ahead than `MAX_LS1_LIFETIME_MS` is a poison entry.
        1 => {
            let ls = match i2p_core::lease_set1::LeaseSet1::parse_and_verify(value) {
                Ok(ls) => ls,
                Err(_) => {
                    reject_leaseset_store(offered_key, store_type, value.len(), "malformed");
                    return None;
                }
            };
            let max_end = ls.expiration_ms();
            if max_end == 0 || max_end <= now_ms {
                reject_leaseset_store(offered_key, store_type, value.len(), "expired");
                return None;
            }
            if max_end > now_ms.saturating_add(MAX_LS1_LIFETIME_MS) {
                reject_leaseset_store(offered_key, store_type, value.len(), "future");
                return None;
            }
            Some((
                max_end.saturating_add(LEASE_ENDDATE_THRESHOLD_MS),
                max_end,
                *ls.destination.ident_hash(),
            ))
        }
        // LS2 family (standard 3, encrypted 5, meta 7): full parse and signature
        // verification, as the reference LeaseSet2 constructor requires, with expiration
        // `published + expires` seconds. Parse failures are logged with the exact reason:
        // silently dropping a set that clients keep re-requesting was a multi-hour
        // blocker in live21 (a legacy DSA-signed LS2 was rejected, while the log only
        // said "malformed or expired").
        3 | 5 | 7 => {
            let now_secs = now_ms / 1000;
            let parsed: Result<(u64, u64, [u8; 32]), String> = match store_type {
                3 => i2p_core::ls2::LeaseSet2::parse_and_verify_at(value, now_secs)
                    .map(|ls| {
                        (
                            ls.expiration_secs(),
                            ls.published_secs as u64,
                            *ls.destination.ident_hash(),
                        )
                    })
                    .map_err(|e| e.to_string()),
                5 => i2p_core::els2::EncryptedLeaseSet2::parse_and_verify_at(value, now_secs)
                    .map(|ls| {
                        (
                            ls.expiration_secs(),
                            ls.published_secs as u64,
                            i2p_core::blinding::store_hash_for(
                                ls.blinded_sig_type,
                                &ls.blinded_key,
                            ),
                        )
                    })
                    .map_err(|e| e.to_string()),
                _ => i2p_core::ls2::MetaLeaseSet2::parse_and_verify_at(value, now_secs)
                    .map(|ls| {
                        (
                            ls.expiration_secs(),
                            ls.published_secs as u64,
                            *ls.destination.ident_hash(),
                        )
                    })
                    .map_err(|e| e.to_string()),
            };
            let (end_secs, published_secs, key) = match parsed {
                Ok(v) => v,
                Err(error) => {
                    reject_leaseset_store(
                        offered_key,
                        store_type,
                        value.len(),
                        verify_reason(&error),
                    );
                    tracing::debug!(
                        store_type,
                        len = value.len(),
                        %error,
                        "NetDb: LeaseSet parse/verify failed"
                    );
                    return None;
                }
            };
            let end = end_secs * 1000;
            if end <= now_ms {
                reject_leaseset_store(offered_key, store_type, value.len(), "expired");
                return None;
            }
            Some((end, published_secs * 1000, key))
        }
        _ => None,
    }
}

/// The key a serialized lease set **claims** to live under, read from the signed
/// header without running any cryptography.
///
/// A `DatabaseStore` that names a key other than the payload's own is the
/// NetDB-poisoning case: rejecting it here keeps such a store from taking a
/// verification slot or spending a signature check. `None` means the header is
/// unreadable, and the full verifier owns the rejection and its logging.
fn claimed_leaseset_key(store_type: u8, value: &[u8]) -> Option<[u8; 32]> {
    use i2p_core::identity::IdentityEx;
    match store_type {
        // LS1, LS2 and MetaLS2 all begin with the destination identity.
        1 | 3 | 7 => IdentityEx::from_bytes(value).map(|id| *id.ident_hash()),
        5 => i2p_core::els2::EncryptedLeaseSet2::parse(value).ok().map(|els| {
            i2p_core::blinding::store_hash_for(els.blinded_sig_type, &els.blinded_key)
        }),
        _ => None,
    }
}

/// True when `value` names a key other than `offered` and the header is readable.
/// Reported once per key, like the full verifier's check.
fn leaseset_offered_under_foreign_key(offered: &[u8; 32], store_type: u8, value: &[u8]) -> bool {
    match claimed_leaseset_key(store_type, value) {
        Some(claimed) if claimed != *offered => {
            if first_foreign_key_report(offered) {
                tracing::warn!(
                    store_type,
                    key = %hex::encode(offered),
                    expected = %hex::encode(claimed),
                    len = value.len(),
                    "NetDb: LeaseSet offered under a foreign key; rejected before \
                     verification (further rejections for this key are counted)"
                );
            }
            true
        }
        _ => false,
    }
}

impl NetDbStore {
    /// Insert a verified entry, keeping the secondary index consistent (the
    /// parameter is a [`VerifiedRouterInfo`], so nothing unverified can enter the
    /// table).
    ///
    /// Entries timestamped more than [`NETDB_FUTURE_TIMEOUT_MS`] into the future are
    /// rejected; the reference marks them unreachable and deletes them in the same
    /// pass, which is equivalent to not storing them.
    fn insert(&mut self, verified: VerifiedRouterInfo) -> RouterStoreOutcome {
        let ri = verified.get();
        // Never ingest a RouterInfo published for another I2P network, even when
        // the key type and signature are valid. A missing `netId` is tolerated at
        // the store level (for on-disk databases and the bootstrap path), while the
        // router's admission gates require it.
        if let Some(net_id) = ri.net_id().filter(|id| *id != 2) {
            tracing::warn!(
                net_id,
                "NetDb: rejecting RouterInfo from a foreign network"
            );
            return RouterStoreOutcome::Rejected;
        }
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        if ri.timestamp > now.saturating_add(NETDB_FUTURE_TIMEOUT_MS) {
            tracing::warn!(
                ts = ri.timestamp,
                now,
                delta_ms = ri.timestamp.saturating_sub(now),
                "NetDb: rejecting RouterInfo with future timestamp"
            );
            return RouterStoreOutcome::Rejected;
        }
        // Following `AddRouterInfo` in the reference: reject RIs older than
        // `NETDB_MAX_EXPIRATION_TIMEOUT` (27 h), except within the first minute of
        // uptime, which lets a stale on-disk database reload.
        if ri.timestamp.saturating_add(NETDB_MAX_EXPIRATION_TIMEOUT_MS) < now
            && now.saturating_sub(self.started_ms)
                >= NETDB_CHECK_FOR_EXPIRATION_UPTIME_MS / 10
        {
            tracing::warn!(
                ts = ri.timestamp,
                now,
                age_ms = now.saturating_sub(ri.timestamp),
                "NetDb: rejecting too-old RouterInfo (i2pd NETDB_MAX_EXPIRATION_TIMEOUT)"
            );
            return RouterStoreOutcome::Rejected;
        }
        let hash = *ri.identity.ident_hash();
        // A replayed, older RouterInfo must not replace a fresher copy of the same
        // peer. Equal timestamps are still accepted, so a re-published entry can
        // refresh its addresses.
        let outcome = match self.by_hash.get(&hash) {
            Some(existing) if ri.timestamp < existing.timestamp => {
                tracing::debug!(
                    ts = ri.timestamp,
                    stored_ts = existing.timestamp,
                    "NetDb: rejecting RouterInfo older than the stored copy"
                );
                return RouterStoreOutcome::Unchanged;
            }
            Some(_) => RouterStoreOutcome::Updated,
            None => RouterStoreOutcome::Inserted,
        };
        // The table has a hard ceiling; a new router evicts the oldest entry so
        // that a peer cannot grow the NetDB without bound.
        if matches!(outcome, RouterStoreOutcome::Inserted) {
            let cap = self.max_routers.clamp(1, MAX_NETDB_ROUTERS);
            self.enforce_router_cap(cap);
        }
        let pk = *ri.identity.public_key();
        // The identity hash is derivable from the *whole* identity, but nothing
        // proves that the signer owns the encryption key. The first mapping wins
        // (the index is a search aid only); the intruder is logged and only its own
        // entry is stored.
        match self.pubkey_search.get(&pk) {
            Some(&existing) if existing != hash => {
                tracing::warn!(
                    key = %hex::encode(existing),
                    intruder = %hex::encode(hash),
                    "NetDb: RouterInfo reuses an encryption key already bound to another identity"
                );
            }
            _ => {
                self.pubkey_search.insert(pk, hash);
            }
        }
        let is_eligible_ff = floodfill::is_eligible_floodfill(ri);
        let entry = CompactRouterEntry::from_router_info(ri);
        let new_ts = entry.timestamp;
        let new_bytes = entry.wire.len();
        if let Some(prev) = self.by_hash.insert(hash, entry) {
            self.total_wire_bytes = self.total_wire_bytes.saturating_sub(prev.wire.len());
            self.plain_by_ts.remove(&(prev.timestamp, hash));
            self.floodfill_by_ts.remove(&(prev.timestamp, hash));
        }
        self.total_wire_bytes = self.total_wire_bytes.saturating_add(new_bytes);
        // Keep the floodfill and timestamp eviction indices in step with the stored copy.
        if is_eligible_ff {
            self.floodfills.insert(hash);
            self.floodfill_by_ts.insert((new_ts, hash));
        } else {
            self.floodfills.remove(&hash);
            self.plain_by_ts.insert((new_ts, hash));
        }
        outcome
    }

    /// Evict the oldest plain entry while the table is at `max` in O(log n) time
    /// without decoding the evicted `RouterInfo`.
    ///
    /// Floodfills are the lookup hubs of the DHT: evicting one costs far more than
    /// dropping a plain router, so the oldest **non-floodfill** entry goes first. Only
    /// a table made up entirely of floodfills evicts the oldest floodfill.
    fn enforce_router_cap(&mut self, max: usize) {
        if self.by_hash.len() < max {
            return;
        }
        // O(1) self-healing guard in case a caller mutated `by_hash` directly
        // without going through `insert` (e.g., white-box tests).
        if self.plain_by_ts.len() + self.floodfill_by_ts.len() != self.by_hash.len() {
            self.plain_by_ts.clear();
            self.floodfill_by_ts.clear();
            for (&hash, entry) in &self.by_hash {
                if self.floodfills.contains(&hash) {
                    self.floodfill_by_ts.insert((entry.timestamp, hash));
                } else {
                    self.plain_by_ts.insert((entry.timestamp, hash));
                }
            }
        }
        let evicted = self
            .plain_by_ts
            .first()
            .or_else(|| self.floodfill_by_ts.first())
            .map(|&(_, hash)| hash);
        if let Some(evicted) = evicted {
            self.remove_entry(&evicted);
            tracing::debug!(
                evicted = %hex::encode(evicted),
                "NetDb: router table at capacity; evicted the oldest entry"
            );
        }
    }

    /// Evict the earliest-expiring lease set while the table is at `max` in O(log n) time.
    fn enforce_leaseset_cap(&mut self, max: usize) {
        if self.leasesets.len() < max {
            return;
        }
        if self.leasesets_by_exp.len() != self.leasesets.len() {
            self.leasesets_by_exp.clear();
            for (&key, entry) in &self.leasesets {
                self.leasesets_by_exp.insert((entry.expires_ms, key));
            }
        }
        if let Some((exp, evicted)) = self.leasesets_by_exp.pop_first() {
            if let Some(old) = self.leasesets.remove(&evicted) {
                self.total_leaseset_bytes =
                    self.total_leaseset_bytes.saturating_sub(old.value.len());
                debug_assert_eq!(old.expires_ms, exp);
            }
            tracing::debug!(
                evicted = %hex::encode(evicted),
                "NetDb: lease-set table at capacity; evicted the earliest-expiring entry"
            );
        }
    }

    /// Get compact wire bytes by RouterHash, without decoding them.
    fn get_wire(&self, hash: &[u8; 32]) -> Option<Arc<[u8]>> {
        self.by_hash.get(hash).map(|e| Arc::clone(&e.wire))
    }

    /// Decode a stored `RouterInfo` by RouterHash (the cold path; callers should
    /// prefer [`NetDb::get`], which uses the hot parsed cache).
    fn get_decoded(&self, hash: &[u8; 32]) -> Option<RouterInfo> {
        self.by_hash.get(hash).and_then(CompactRouterEntry::decode)
    }

    /// Resolve a RouterHash from the search-only encryption public-key index.
    fn resolve_pubkey_for_search(&self, pk: &[u8; 32]) -> Option<[u8; 32]> {
        self.pubkey_search.get(pk).copied()
    }

    /// Remove an entry and all of its index links without deserializing its wire bytes.
    fn remove_entry(&mut self, hash: &[u8; 32]) -> Option<CompactRouterEntry> {
        let entry = self.by_hash.remove(hash)?;
        self.total_wire_bytes = self.total_wire_bytes.saturating_sub(entry.wire.len());
        self.floodfills.remove(hash);
        self.plain_by_ts.remove(&(entry.timestamp, *hash));
        self.floodfill_by_ts.remove(&(entry.timestamp, *hash));
        if self.pubkey_search.get(&entry.encryption_pubkey) == Some(hash) {
            self.pubkey_search.remove(&entry.encryption_pubkey);
        }
        Some(entry)
    }

    /// Remove an entry together with its link in the search index, decoding the
    /// removed `RouterInfo` for callers that need it.
    fn remove(&mut self, hash: &[u8; 32]) -> Option<RouterInfo> {
        self.remove_entry(hash).and_then(|e| e.decode())
    }

    /// Shrink hash-table capacities when the live count drops below half of the
    /// allocated capacity, returning heap memory after bulk pruning.
    fn shrink_if_sparse(&mut self) {
        if self.by_hash.capacity() > self.by_hash.len().saturating_mul(2).max(256) {
            self.by_hash.shrink_to_fit();
        }
        if self.pubkey_search.capacity() > self.pubkey_search.len().saturating_mul(2).max(256) {
            self.pubkey_search.shrink_to_fit();
        }
        if self.floodfills.capacity() > self.floodfills.len().saturating_mul(2).max(128) {
            self.floodfills.shrink_to_fit();
        }
    }

    /// Remove entries older than `max_age_ms` milliseconds, dropping their index links with them.
    fn prune_older_than(&mut self, max_age_ms: u64) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let mut kept_bytes = 0usize;
        let plain_by_ts = &mut self.plain_by_ts;
        let floodfill_by_ts = &mut self.floodfill_by_ts;
        self.by_hash.retain(|hash, entry| {
            let keep = now.saturating_sub(entry.timestamp) <= max_age_ms;
            if keep {
                kept_bytes += entry.wire.len();
            } else {
                plain_by_ts.remove(&(entry.timestamp, *hash));
                floodfill_by_ts.remove(&(entry.timestamp, *hash));
            }
            keep
        });
        self.total_wire_bytes = kept_bytes;
        // Drop dangling index entries left behind by the removed bodies.
        let by_hash = &self.by_hash;
        self.pubkey_search
            .retain(|_, hash| by_hash.contains_key(hash));
        self.floodfills.retain(|hash| by_hash.contains_key(hash));
        self.shrink_if_sparse();
    }

    /// A byte-identical copy of a set this table already holds, if it is still
    /// fresh. The bytes are what the signature covers, so an identical value has an
    /// identical signature, algorithm and identity: it was verified when it was
    /// stored, and re-verifying it would be wasted cryptography on a set the peer
    /// is merely repeating. Any difference at all returns `None` and takes the
    /// normal verification path.
    ///
    /// Also reports whether the stored copy is already published, so that a store
    /// arriving as published can upgrade a copy learned privately without
    /// re-running the verification.
    fn exact_stored_copy(
        &self,
        key: &[u8; 32],
        store_type: u8,
        value: &[u8],
        now: u64,
    ) -> Option<(u64, bool)> {
        let entry = self.leasesets.get(key)?;
        if entry.store_type != store_type || entry.value.as_slice() != value {
            return None;
        }
        // An expired copy must not short-circuit the normal path: that path rejects it
        // and says why, instead of reporting it as unchanged.
        (entry.expires_ms > now).then_some((entry.expires_ms, entry.received_as_published))
    }

    /// Commit a token produced by verification under the short write.
    ///
    /// Verification ran outside the lock, so this re-checks what time or a
    /// concurrent store can have changed and nothing else: the offered key is still
    /// the key the signer names, the set has not run out while waiting for the
    /// write, and the copy in the table is compared **now**. Two verifications that
    /// finish in reverse order therefore both land here, and the older one sees the
    /// newer one already stored.
    fn commit_leaseset(
        &mut self,
        offered_key: [u8; 32],
        verified: VerifiedLeaseSet,
        now: u64,
        received_as_published: bool,
    ) -> LeaseSetStore {
        // Defensive: the token can only be built by `leaseset_meta` for a supported type
        // and with the key the payload names, but the mutation must not depend on a
        // caller having kept that invariant.
        let key = *verified.key();
        let store_type = verified.store_type();
        let expires_ms = verified.expires_ms();
        let freshness_ms = verified.freshness_ms();
        if offered_key != key || !leaseset_store_type_supported(store_type) {
            return LeaseSetStore::Rejected;
        }
        if expires_ms <= now {
            reject_leaseset_store(offered_key, store_type, verified.value().len(), "expired");
            return LeaseSetStore::Rejected;
        }
        let is_new = !self.leasesets.contains_key(&key);
        let previous = self
            .leasesets
            .get(&key)
            .map(|e| (e.expires_ms, e.freshness_ms));
        // A copy never loses its published status by being refreshed, and a
        // published store upgrades a privately learned copy.
        let published = received_as_published
            || self
                .leasesets
                .get(&key)
                .map(|e| e.received_as_published)
                .unwrap_or(false);
        match previous {
            // Keep the freshest copy, judged by the monotonic `published` field
            // (LS2) or the latest lease end (LS1), never by the expiration, which a
            // peer controls independently.
            Some((previous_expires_ms, previous_freshness_ms))
                if previous_freshness_ms >= freshness_ms =>
            {
                if published {
                    if let Some(entry) = self.leasesets.get_mut(&key) {
                        entry.received_as_published = true;
                    }
                }
                LeaseSetStore::Unchanged {
                    expires_ms: previous_expires_ms,
                }
            }
            previous => {
                // A hard ceiling on stored sets; the entry closest to expiration
                // goes first, so the table keeps the most useful copies.
                if is_new {
                    self.enforce_leaseset_cap(MAX_NETDB_LEASESETS);
                }
                let (key, store_type, _, freshness_ms, value) = verified.into_parts();
                let new_len = value.len();
                if let Some(old) = self.leasesets.insert(
                    key,
                    LeaseSetEntry {
                        store_type,
                        value,
                        expires_ms,
                        freshness_ms,
                        received_as_published: published,
                    },
                ) {
                    self.total_leaseset_bytes =
                        self.total_leaseset_bytes.saturating_sub(old.value.len());
                    self.leasesets_by_exp.remove(&(old.expires_ms, key));
                }
                self.leasesets_by_exp.insert((expires_ms, key));
                self.total_leaseset_bytes = self.total_leaseset_bytes.saturating_add(new_len);
                match previous {
                    Some((previous_expires_ms, _)) => LeaseSetStore::Replaced {
                        expires_ms,
                        previous_expires_ms,
                    },
                    None => LeaseSetStore::Inserted { expires_ms },
                }
            }
        }
    }

    fn get_leaseset(&self, key: &[u8; 32]) -> Option<(u8, Vec<u8>)> {
        // Never serve an expired set, even between GC passes, as the reference lookup
        // rule says: expired lease sets are not sent back.
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        self.leasesets
            .get(key)
            .filter(|e| e.expires_ms > now)
            .map(|e| (e.store_type, e.value.clone()))
    }

    /// Mark an existing entry as received from a published store (the same bytes
    /// later arrived over the published path).
    fn mark_leaseset_published(&mut self, key: &[u8; 32]) {
        if let Some(entry) = self.leasesets.get_mut(key) {
            entry.received_as_published = true;
        }
    }

    /// A lease set an external `DatabaseLookup` may be answered: the entry must
    /// have arrived as a published store.
    fn get_published_leaseset(&self, key: &[u8; 32]) -> Option<(u8, Vec<u8>)> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        self.leasesets
            .get(key)
            .filter(|e| e.received_as_published && e.expires_ms > now)
            .map(|e| (e.store_type, e.value.clone()))
    }

    /// Drop one stored LeaseSet. Used when a decrypted ELS2 carries an inner set that
    /// can no longer be stored: keeping the dead outer copy makes every later
    /// resolution re-decrypt it instead of asking the network.
    fn remove_leaseset(&mut self, key: &[u8; 32]) -> bool {
        if let Some(old) = self.leasesets.remove(key) {
            self.total_leaseset_bytes =
                self.total_leaseset_bytes.saturating_sub(old.value.len());
            self.leasesets_by_exp.remove(&(old.expires_ms, *key));
            true
        } else {
            false
        }
    }

    /// Remove expired LeaseSets and return the number removed.
    fn prune_leasesets(&mut self) -> usize {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis() as u64;
        let before = self.leasesets.len();
        // Following the reference lease-set management: a set is dropped when
        // `ts > expiration - LEASE_ENDDATE_THRESHOLD`, 51 s before the end date, not
        // exactly at the deadline.
        let keep_after = now.saturating_add(LEASE_ENDDATE_THRESHOLD_MS);
        let mut removed_bytes = 0usize;
        let leasesets_by_exp = &mut self.leasesets_by_exp;
        self.leasesets.retain(|key, e| {
            let keep = e.expires_ms >= keep_after;
            if !keep {
                removed_bytes = removed_bytes.saturating_add(e.value.len());
                leasesets_by_exp.remove(&(e.expires_ms, *key));
            }
            keep
        });
        self.total_leaseset_bytes = self.total_leaseset_bytes.saturating_sub(removed_bytes);
        before - self.leasesets.len()
    }

    fn len(&self) -> usize {
        self.by_hash.len()
    }
}

/// The I2P Network Database.
///
/// Stores `RouterInfo` entries keyed by their **RouterHash** (`SHA-256` of the full
/// identity, the reference `IdentHash` or `RouterKey`), with a **search-only**
/// public-key index for the NetDB Explorer (never a routing or session identifier).
/// Thread-safe via `Arc<RwLock<...>>`.
#[derive(Clone)]
pub struct NetDb {
    inner: Arc<RwLock<NetDbStore>>,
    /// Bounded hot LRU cache of parsed `RouterInfo` structs, so active peers avoid
    /// repeated deserialization while cold entries stay compact wire bytes.
    hot_cache: Arc<std::sync::Mutex<HotRouterCache>>,
    /// Set on every RouterInfo-table mutation and cleared by `take_dirty`. The
    /// periodic save loop uses it to skip unchanged dumps (live14: the old loop
    /// rewrote the whole file every 30 s regardless).
    dirty: Arc<std::sync::atomic::AtomicBool>,
    /// Broadcast on every accepted LeaseSet store. Resolution loops used to poll
    /// this table with a 5 s `sleep`, so a lease set that arrived 50 ms after the
    /// check still waited out the whole tick.
    leaseset_notify: Arc<Notify>,
    /// Broadcast when a `RouterInfo` was added to the table. The tunnel-pool
    /// startup gate polled `count()` every 10 s, so the first usable peer arriving
    /// just after a check added almost the whole interval to the first pool build.
    peer_notify: Arc<Notify>,
    /// Bounds how much lease-set verification runs at once, a gate on the expensive
    /// work.
    verify_gate: Arc<VerifyGate>,
    /// Test-only: lease sets that entered out-of-lock verification, used to prove that
    /// the cryptography happens without the table lock and that an exact copy of
    /// already-verified bytes skips it.
    #[cfg(test)]
    verifications_started: Arc<std::sync::atomic::AtomicU64>,
}

impl Default for NetDb {
    fn default() -> Self {
        Self {
            inner: Arc::default(),
            hot_cache: Arc::default(),
            dirty: Arc::default(),
            leaseset_notify: Arc::default(),
            peer_notify: Arc::default(),
            verify_gate: Arc::new(VerifyGate::new()),
            #[cfg(test)]
            verifications_started: Arc::default(),
        }
    }
}

impl NetDb {
    /// Create a new empty NetDB, its tables waiting for the first record.
    pub fn new() -> Self {
        Self::default()
    }

    /// Configure the maximum number of `RouterInfo` entries kept in memory (clamped to
    /// `1..=MAX_NETDB_ROUTERS`).
    pub async fn set_max_routers(&self, max_routers: usize) {
        let cap = max_routers.clamp(1, MAX_NETDB_ROUTERS);
        let mut store = self.inner.write().await;
        store.max_routers = cap;
        while store.by_hash.len() > cap {
            store.enforce_router_cap(cap);
        }
        store.shrink_if_sparse();
        if let Ok(mut cache) = self.hot_cache.lock() {
            cache.clear();
        }
    }

    /// Configure the hot parsed `RouterInfo` cache ceiling:
    /// - `None` = automatic adaptive sizing from the active session count (`512..=8192`),
    /// - `Some(0)` = disable hot caching (always decode from compact wire),
    /// - `Some(n)` = a fixed ceiling clamped to `MAX_NETDB_ROUTERS`.
    pub fn set_hot_cache_cap(&self, cap: Option<usize>) {
        if let Ok(mut cache) = self.hot_cache.lock() {
            cache.set_configured_cap(cap);
        }
    }

    /// Feed the current active transport session count into the adaptive hot cache
    /// sizer. A no-op when an explicit `netdb_hot_cache_cap` override is set.
    pub fn set_active_sessions_hint(&self, active_sessions: usize) {
        if let Ok(mut cache) = self.hot_cache.lock() {
            cache.update_active_sessions(active_sessions);
        }
    }

    /// Snapshot the NetDB memory footprint and hot-cache hit and miss telemetry.
    pub async fn memory_stats(&self) -> NetDbMemoryStats {
        let store = self.inner.read().await;
        let leaseset_bytes = store.total_leaseset_bytes;
        let (hot_cache_entries, hot_cache_cap, hot_cache_adaptive, hot_cache_hits, hot_cache_misses) =
            self.hot_cache
                .lock()
                .map(|c| {
                    (
                        c.entries.len(),
                        c.effective_cap,
                        c.configured_cap.is_none(),
                        c.hits,
                        c.misses,
                    )
                })
                .unwrap_or((0, 0, true, 0, 0));
        NetDbMemoryStats {
            router_count: store.by_hash.len(),
            router_wire_bytes: store.total_wire_bytes,
            leaseset_count: store.leasesets.len(),
            leaseset_bytes,
            hot_cache_entries,
            hot_cache_cap,
            hot_cache_adaptive,
            hot_cache_hits,
            hot_cache_misses,
            max_routers: store.max_routers,
        }
    }

    /// A zero-parse snapshot of all stored routers for Sybil detection.
    pub async fn sybil_snapshots(&self) -> Vec<RouterSybilSnapshot> {
        let store = self.inner.read().await;
        store
            .by_hash
            .iter()
            .map(|(hash, e)| RouterSybilSnapshot {
                hash: *hash,
                is_floodfill: e.is_floodfill,
                timestamp: e.timestamp,
                endpoints: e.endpoints,
                has_family: e.has_family,
            })
            .collect()
    }

    /// True when the RouterInfo table changed since the previous call; atomically
    /// clears the flag.
    pub fn take_dirty(&self) -> bool {
        self.dirty.swap(false, Ordering::Relaxed)
    }

    /// Re-arm the dirty flag, used by the throttled save loop when a save was skipped
    /// because a recent one had already happened.
    pub fn mark_dirty(&self) {
        self.dirty.store(true, Ordering::Relaxed);
    }

    /// Insert a **verified** `RouterInfo` into the database.
    ///
    /// The seal is the only way in: a peer-supplied body must first be parsed and
    /// checked by [`RouterInfo::verify_seal`], so no public path can put unverified
    /// bytes in the table. The entry is keyed by the router's RouterHash, and the
    /// encryption public key is recorded in the search-only index for the NetDB
    /// Explorer.
    pub async fn insert(&self, ri: VerifiedRouterInfo) -> RouterStoreOutcome {
        let hash = *ri.get().identity.ident_hash();
        let outcome = self.inner.write().await.insert(ri);
        if outcome.is_change() {
            if let Ok(mut cache) = self.hot_cache.lock() {
                cache.invalidate(&hash);
            }
            self.mark_dirty();
            self.peer_notify.notify_waiters();
        }
        outcome
    }

    /// Retrieve a `RouterInfo` by its **RouterHash** (`SHA-256` of the serialized
    /// identity).
    ///
    /// Serves hot peers from the bounded parsed cache; cold entries decode from their
    /// compact wire buffer **outside** the NetDB read lock.
    pub async fn get(&self, key: &[u8; 32]) -> Option<RouterInfo> {
        if let Ok(mut cache) = self.hot_cache.lock() {
            if let Some(ri) = cache.get(key) {
                return Some((*ri).clone());
            }
        }
        let wire = self.inner.read().await.get_wire(key)?;
        let ri = RouterInfo::deserialize(&wire).ok()?;
        if let Ok(mut cache) = self.hot_cache.lock() {
            cache.put(*key, Arc::new(ri.clone()));
        }
        Some(ri)
    }

    /// Get raw verified wire bytes for a stored RouterInfo, with no parsing spent.
    pub async fn get_wire_bytes(&self, key: &[u8; 32]) -> Option<Arc<[u8]>> {
        self.inner.read().await.get_wire(key)
    }

    /// Whether a `RouterInfo` for the given RouterHash is stored.
    ///
    /// Unlike [`Self::get`] this clones nothing: the transit OBEP only needs to know
    /// that the next hop exists before queueing a forward for it.
    pub async fn contains_router(&self, key: &[u8; 32]) -> bool {
        self.inner.read().await.by_hash.contains_key(key)
    }

    /// Timestamp of the stored `RouterInfo` for the given RouterHash.
    ///
    /// Unlike [`Self::get`] this clones no `RouterInfo`: the `DatabaseStore`
    /// admission gate only needs to compare the incoming timestamp against the
    /// stored one before deciding whether the payload deserves signature
    /// verification at all.
    pub async fn router_timestamp(&self, key: &[u8; 32]) -> Option<u64> {
        self.inner.read().await.by_hash.get(key).map(|ri| ri.timestamp)
    }

    /// Return the subset of `keys` the database does not hold.
    ///
    /// One `read()` for the whole batch and no `RouterInfo` clone at all: the
    /// floodfill pruning pass used to call [`Self::get`] per key, deep-cloning
    /// every body just to test it for `None`.
    pub async fn filter_missing_keys(&self, keys: &[[u8; 32]]) -> Vec<[u8; 32]> {
        let store = self.inner.read().await;
        keys.iter()
            .filter(|k| !store.by_hash.contains_key(*k))
            .copied()
            .collect()
    }

    /// Return the subset of `keys` that is missing or older than `max_age_ms` relative
    /// to `now_ms`.
    ///
    /// One `read()` for the whole batch and no `RouterInfo` clone: a
    /// `DatabaseSearchReply` carries up to 16 hashes, and the freshness test used
    /// to deep-clone every stored body, addresses and the whole options map, just
    /// to read its timestamp.
    pub async fn filter_stale_or_missing(
        &self,
        keys: &[[u8; 32]],
        max_age_ms: u64,
        now_ms: u64,
    ) -> Vec<[u8; 32]> {
        let store = self.inner.read().await;
        keys.iter()
            .filter(|k| match store.by_hash.get(*k) {
                Some(ri) => now_ms.saturating_sub(ri.timestamp) > max_age_ms,
                None => true,
            })
            .copied()
            .collect()
    }

    /// Remove the entry with the given RouterHash, returning it if it was present.
    pub async fn remove(&self, hash: &[u8; 32]) -> Option<RouterInfo> {
        let removed = self.inner.write().await.remove(hash);
        if removed.is_some() {
            if let Ok(mut cache) = self.hot_cache.lock() {
                cache.invalidate(hash);
            }
            self.mark_dirty();
        }
        removed
    }

    /// Remove the entry with the given RouterHash without deserializing its
    /// `RouterInfo`, returning `true` when an entry was removed.
    pub async fn remove_no_decode(&self, hash: &[u8; 32]) -> bool {
        let removed = self.inner.write().await.remove_entry(hash).is_some();
        if removed {
            if let Ok(mut cache) = self.hot_cache.lock() {
                cache.invalidate(hash);
            }
            self.mark_dirty();
        }
        removed
    }

    /// Find a `RouterInfo` by NTCP2 host and port, as a dialer remembers an address.
    pub async fn find_by_ntcp2_host_port(&self, host: &str, port: u16) -> Option<RouterInfo> {
        let candidates: Vec<Arc<[u8]>> = {
            let store = self.inner.read().await;
            store
                .by_hash
                .values()
                .filter(|e| e.matches_host_port_hint(host, port))
                .map(|e| Arc::clone(&e.wire))
                .collect()
        };
        for wire in candidates {
            if let Ok(ri) = RouterInfo::deserialize(&wire) {
                if ri
                    .addresses
                    .iter()
                    .any(|a| a.host() == Some(host) && a.port() == Some(port))
                {
                    return Some(ri);
                }
            }
        }
        None
    }

    /// Load the database from a JSON file.
    ///
    /// Stored keys are hex-encoded 32-byte RouterHashes; on load the key is recomputed
    /// from each `RouterInfo`, so files written by older versions keyed by public key
    /// are migrated transparently. If the file does not exist, the database remains
    /// unchanged.
    pub async fn load_from<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        if !path.as_ref().exists() {
            return Ok(());
        }
        let data = std::fs::read(path)?;
        let raw: HashMap<String, RouterInfo> = serde_json::from_slice(&data)?;
        let mut store = NetDbStore::default();
        let mut dropped = 0usize;
        for (hex_key, ri) in raw {
            let _ = <[u8; 32]>::from_hex(&hex_key)
                .map_err(|e| anyhow!("invalid hex key '{}': {:?}", hex_key, e))?;
            // A snapshot is just bytes on disk; only a verified body enters the
            // table. The legacy JSON dump lost the received canonical bytes
            // (`raw_canonical` is not serialized), so a body whose publisher
            // ordered properties differently can fail here: it is dropped, and the
            // next binary save writes the survivors.
            match ri.verify_seal() {
                Some(verified) => {
                    let _ = store.insert(verified);
                }
                None => dropped += 1,
            }
        }
        if dropped > 0 {
            tracing::warn!(
                dropped,
                "NetDb: JSON snapshot entries failed signature verification and were dropped"
            );
        }
        *self.inner.write().await = store;
        if let Ok(mut cache) = self.hot_cache.lock() {
            cache.clear();
        }
        Ok(())
    }

    /// Save the database to a JSON file.
    ///
    /// Keys are hex-encoded 32-byte RouterHashes. Creates parent directories if they
    /// do not exist.
    pub async fn save_to<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let path = path.as_ref().to_path_buf();
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        let wires: Vec<([u8; 32], Arc<[u8]>)> = {
            let store = self.inner.read().await;
            store
                .by_hash
                .iter()
                .map(|(k, v)| (*k, Arc::clone(&v.wire)))
                .collect()
        };
        // Compact (non-pretty) JSON, decoded and serialized on a blocking thread.
        tokio::task::spawn_blocking(move || -> Result<()> {
            let mut map: HashMap<String, RouterInfo> = HashMap::with_capacity(wires.len());
            for (k, wire) in wires {
                if let Ok(ri) = RouterInfo::deserialize(&wire) {
                    map.insert(k.encode_hex::<String>(), ri);
                }
            }
            let data = serde_json::to_vec(&map)?;
            write_replace(&path, &data)?;
            Ok(())
        })
        .await??;
        Ok(())
    }

    /// Save the database in a compact binary format, which is the binary wire format
    /// itself.
    ///
    /// Format: `[count:4 BE]` followed by entries:
    /// `[key:32][routerinfo_len:4 BE][routerinfo_bytes]`
    ///
    /// Written **streaming** to a sibling temp file: directly copies the
    /// already-canonical compact wire bytes with zero per-router re-serialization.
    pub async fn save_binary<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let path = path.as_ref().to_path_buf();
        if let Some(p) = path.parent() {
            std::fs::create_dir_all(p)?;
        }
        const BATCH: usize = 512;
        let keys: Vec<[u8; 32]> = {
            let store = self.inner.read().await;
            store.by_hash.keys().copied().collect()
        };
        let inner = Arc::clone(&self.inner);
        tokio::task::spawn_blocking(move || -> Result<()> {
            let tmp = temp_path(&path);
            let file = std::fs::File::create(&tmp)
                .with_context(|| format!("creating {}", tmp.display()))?;
            let mut w = BufWriter::with_capacity(1 << 20, file);
            w.write_all(&0u32.to_be_bytes())?;
            let mut written: u32 = 0;
            for batch in keys.chunks(BATCH) {
                let mut buf: Vec<u8> = Vec::with_capacity(batch.len() * 900);
                {
                    let store = inner.blocking_read();
                    for k in batch {
                        let Some(entry) = store.by_hash.get(k) else {
                            continue; // Removed since the key snapshot was taken.
                        };
                        let ser = &entry.wire;
                        buf.extend_from_slice(k);
                        buf.extend_from_slice(&(ser.len() as u32).to_be_bytes());
                        buf.extend_from_slice(ser);
                        written += 1;
                    }
                }
                w.write_all(&buf)?;
            }
            w.flush()
                .with_context(|| format!("flushing {}", tmp.display()))?;
            let mut file = w
                .into_inner()
                .map_err(|e| anyhow::anyhow!("flushing {}: {}", tmp.display(), e))?;
            file.seek(std::io::SeekFrom::Start(0))
                .with_context(|| format!("seeking {}", tmp.display()))?;
            file.write_all(&written.to_be_bytes())
                .with_context(|| format!("writing header of {}", tmp.display()))?;
            file.sync_all()
                .with_context(|| format!("syncing {}", tmp.display()))?;
            drop(file);
            std::fs::rename(&tmp, &path)
                .with_context(|| format!("renaming into {}", path.display()))?;
            Ok(())
        })
        .await??;
        Ok(())
    }

    /// Load the database from a binary file using streaming buffered I/O, avoiding a
    /// 50+ MB full-file allocation spike at startup.
    ///
    /// The stored key field is ignored; the RouterHash is recomputed from each
    /// `RouterInfo`. If the file does not exist, the database remains unchanged.
    pub async fn load_binary<P: AsRef<Path>>(&self, path: P) -> Result<()> {
        let path = path.as_ref().to_path_buf();
        if !path.exists() {
            return Ok(());
        }
        let max_routers = self.inner.read().await.max_routers;
        let (store, dropped) = tokio::task::spawn_blocking(move || -> Result<(NetDbStore, usize)> {
            let file = std::fs::File::open(&path)
                .with_context(|| format!("opening {}", path.display()))?;
            let mut r = BufReader::with_capacity(256 * 1024, file);
            let mut count_buf = [0u8; 4];
            if r.read_exact(&mut count_buf).is_err() {
                return Err(anyhow!("binary netdb too short"));
            }
            let count = u32::from_be_bytes(count_buf) as usize;
            let mut store = NetDbStore {
                max_routers,
                ..NetDbStore::default()
            };
            let mut dropped = 0usize;
            let mut hdr = [0u8; 36];
            let mut entry_buf = Vec::with_capacity(2048);
            for _ in 0..count {
                if r.read_exact(&mut hdr).is_err() {
                    return Err(anyhow!("truncated entry header"));
                }
                let len = u32::from_be_bytes([hdr[32], hdr[33], hdr[34], hdr[35]]) as usize;
                // Guard against corrupt length fields, which could otherwise exhaust memory.
                if len > 65_535 {
                    return Err(anyhow!("routerinfo entry too large: {len}"));
                }
                entry_buf.resize(len, 0);
                if r.read_exact(&mut entry_buf).is_err() {
                    return Err(anyhow!("truncated routerinfo"));
                }
                if let Some(verified) = RouterInfo::deserialize(&entry_buf)
                    .ok()
                    .and_then(RouterInfo::verify_seal)
                {
                    let _ = store.insert(verified);
                } else {
                    dropped += 1;
                }
            }
            Ok((store, dropped))
        })
        .await??;
        if dropped > 0 {
            tracing::warn!(
                dropped,
                "NetDb: binary snapshot entries failed to parse or verify and were dropped"
            );
        }
        *self.inner.write().await = store;
        if let Ok(mut cache) = self.hot_cache.lock() {
            cache.clear();
        }
        Ok(())
    }

    /// Remove entries older than `max_age_ms` milliseconds, returning the number of removed entries.
    pub async fn prune_older_than(&self, max_age_ms: u64) -> usize {
        let removed = {
            let mut w = self.inner.write().await;
            let before = w.len();
            w.prune_older_than(max_age_ms);
            before - w.len()
        };
        if removed > 0 {
            if let Ok(mut cache) = self.hot_cache.lock() {
                cache.clear();
            }
            self.mark_dirty();
        }
        removed
    }

    /// Store a LeaseSet, following the reference `AddLeaseSet` rule.
    ///
    /// The parse and signature check run on the caller's immutable bytes
    /// **outside** the table lock, bounded by the verify gate; only the insert
    /// takes the short write. A byte-identical copy of a set this table already
    /// holds is accepted without repeating the cryptography: the signed bytes are
    /// the unit the signature covers, so an identical value has an identical
    /// signature, algorithm and identity. Any difference at all takes the normal
    /// verification path.
    pub async fn store_leaseset(
        &self,
        key: [u8; 32],
        store_type: u8,
        value: Vec<u8>,
    ) -> LeaseSetStore {
        self.store_leaseset_from(key, store_type, value, true).await
    }

    /// Store a LeaseSet obtained **outside** a published network store: a garlic
    /// clove, a search answer, the decrypted inner set of an ELS2, or a local
    /// registration with `dontPublishLeaseSet`.
    ///
    /// The set is fully usable inside the router (streaming resolves it like any
    /// other), but a floodfill answer never returns it: serving it would let anyone
    /// test which destinations this router's clients talked to, and would hand out the
    /// open inner set of an encrypted service.
    pub async fn store_private_leaseset(
        &self,
        key: [u8; 32],
        store_type: u8,
        value: Vec<u8>,
    ) -> LeaseSetStore {
        self.store_leaseset_from(key, store_type, value, false).await
    }

    /// [`Self::store_leaseset`] or [`Self::store_private_leaseset`] with the origin
    /// spelled out: `received_as_published` decides whether a floodfill may hand
    /// this entry to an external lookup.
    pub async fn store_leaseset_from(
        &self,
        key: [u8; 32],
        store_type: u8,
        value: Vec<u8>,
        received_as_published: bool,
    ) -> LeaseSetStore {
        self.store_leaseset_as(key, store_type, value, received_as_published, false)
            .await
            .0
    }

    /// Like [`Self::store_leaseset_from`], additionally returning the verified
    /// entry's monotonic `freshness_ms` (0 when unchanged or rejected), so that
    /// floodfill redistribution queues can reject stale version inversions without
    /// re-parsing the LeaseSet.
    pub async fn store_leaseset_from_with_freshness(
        &self,
        key: [u8; 32],
        store_type: u8,
        value: Vec<u8>,
        received_as_published: bool,
    ) -> (LeaseSetStore, u64) {
        self.store_leaseset_as(key, store_type, value, received_as_published, false)
            .await
    }

    /// Store a set this router published itself (its own destination, an I2CP host or
    /// a locally built ELS2).
    ///
    /// The verification uses a slot reserved for local publications, so a burst of
    /// remote stores can never make a local registration wait or fail.
    /// `received_as_published` keeps the meaning: a set the router publishes may be
    /// served to external lookups, while a `dontPublishLeaseSet` one may not.
    pub async fn store_local_leaseset(
        &self,
        key: [u8; 32],
        store_type: u8,
        value: Vec<u8>,
        received_as_published: bool,
    ) -> LeaseSetStore {
        self.store_leaseset_as(key, store_type, value, received_as_published, true)
            .await
            .0
    }

    async fn store_leaseset_as(
        &self,
        key: [u8; 32],
        store_type: u8,
        value: Vec<u8>,
        received_as_published: bool,
        local: bool,
    ) -> (LeaseSetStore, u64) {
        let now = now_ms();
        let identical = {
            let store = self.inner.read().await;
            store.exact_stored_copy(&key, store_type, &value, now)
        };
        let (outcome, freshness_ms) = match identical {
            Some((expires_ms, already_published)) => {
                if received_as_published && !already_published {
                    // The same bytes arrived as a published store, so the copy is
                    // now servable.
                    self.inner
                        .write()
                        .await
                        .mark_leaseset_published(&key);
                }
                (LeaseSetStore::Unchanged { expires_ms }, 0)
            }
            None => match self.verify_leaseset_as(key, store_type, value, local).await {
                Some(verified) => {
                    let freshness = verified.freshness_ms();
                    let mut store = self.inner.write().await;
                    (
                        store.commit_leaseset(key, verified, now_ms(), received_as_published),
                        freshness,
                    )
                }
                None => (LeaseSetStore::Rejected, 0),
            },
        };
        if outcome.is_valid() {
            self.leaseset_notify.notify_waiters();
        }
        (outcome, freshness_ms)
    }

    /// Parse and verify a lease set without touching the table lock.
    ///
    /// Returns a token bound to the exact verified bytes, which
    /// [`Self::commit_leaseset`] stores. `None` means the value is malformed,
    /// already expired, of an unknown type, or offered under a key that is not the
    /// signer's (the NetDB-poisoning vector). A foreign-key store never takes a
    /// verification slot: the header is checked first.
    pub async fn verify_leaseset(
        &self,
        offered_key: [u8; 32],
        store_type: u8,
        value: Vec<u8>,
    ) -> Option<VerifiedLeaseSet> {
        self.verify_leaseset_as(offered_key, store_type, value, false)
            .await
    }

    async fn verify_leaseset_as(
        &self,
        offered_key: [u8; 32],
        store_type: u8,
        value: Vec<u8>,
        local: bool,
    ) -> Option<VerifiedLeaseSet> {
        if leaseset_offered_under_foreign_key(&offered_key, store_type, &value) {
            return None;
        }
        let _reservation = self.verify_gate.reserve(value.len(), local).await;
        self.note_verification_started();
        verified::verify_and_seal(offered_key, store_type, value)
    }

    /// Store a verification token produced by [`Self::verify_leaseset`], committing its bytes under a short write.
    pub async fn commit_leaseset(
        &self,
        offered_key: [u8; 32],
        verified: VerifiedLeaseSet,
    ) -> LeaseSetStore {
        let outcome = {
            let mut store = self.inner.write().await;
            store.commit_leaseset(offered_key, verified, now_ms(), true)
        };
        if outcome.is_valid() {
            self.leaseset_notify.notify_waiters();
        }
        outcome
    }

    /// Test-only: count a lease set as it enters out-of-lock verification.
    #[cfg(test)]
    fn note_verification_started(&self) {
        self.verifications_started
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    }

    /// Production builds have nothing to count, so this arm does nothing.
    #[cfg(not(test))]
    fn note_verification_started(&self) {}

    /// Test-only: how many lease sets entered out-of-lock verification.
    #[cfg(test)]
    pub(crate) fn verifications_started(&self) -> u64 {
        self.verifications_started
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Woken on every accepted LeaseSet store: the b33 and ELS2 resolution loops
    /// await this instead of re-checking the table on a timer, so a store that lands
    /// 50 ms after a check is acted on immediately.
    pub fn leaseset_notify(&self) -> &Notify {
        &self.leaseset_notify
    }

    /// Wakes when a `RouterInfo` was added to the table.
    ///
    /// [`Notify::notify_waiters`] only wakes waiters that are registered, so a consumer
    /// must arm its [`tokio::sync::futures::Notified`] **before** it reads the count
    /// it is waiting to change; otherwise the insertion between the read and the wait
    /// is lost. The startup gate keeps its periodic re-check as the fallback.
    pub fn peer_notify(&self) -> &Notify {
        &self.peer_notify
    }

    /// Get a stored LeaseSet as `(store_type, raw value)`.
    pub async fn get_leaseset(&self, key: &[u8; 32]) -> Option<(u8, Vec<u8>)> {
        self.inner.read().await.get_leaseset(key)
    }

    /// Get a stored LeaseSet that may be handed to an **external**
    /// `DatabaseLookup`: only entries received as published stores qualify. Local
    /// resolution keeps using [`Self::get_leaseset`].
    pub async fn get_published_leaseset(&self, key: &[u8; 32]) -> Option<(u8, Vec<u8>)> {
        self.inner.read().await.get_published_leaseset(key)
    }

    /// Whether the stored copy of `key` may be served to an external
    /// `DatabaseLookup` (diagnostics and tests).
    pub async fn leaseset_is_published(&self, key: &[u8; 32]) -> bool {
        self.inner
            .read()
            .await
            .leasesets
            .get(key)
            .map(|e| e.received_as_published)
            .unwrap_or(false)
    }

    /// Return `(freshness_ms, expires_ms)` for `key` if and only if it is currently
    /// stored, marked as published, and not expired (floodfill freshness check).
    pub async fn leaseset_published_freshness(&self, key: &[u8; 32]) -> Option<(u64, u64)> {
        let now = now_ms();
        self.inner
            .read()
            .await
            .leasesets
            .get(key)
            .filter(|e| e.received_as_published && e.expires_ms > now)
            .map(|e| (e.freshness_ms, e.expires_ms))
    }

    /// Best-effort synchronous lease set read, used by the synchronous
    /// host-resolution callbacks of the SAM and HTTP bridges. Returns `None` when the
    /// entry is absent or the lock is momentarily held by a writer.
    pub fn try_get_leaseset(&self, key: &[u8; 32]) -> Option<(u8, Vec<u8>)> {
        self.inner.try_read().ok()?.get_leaseset(key)
    }

    /// Best-effort synchronous store, used by the synchronous host-resolution
    /// callbacks of the SAM and HTTP bridges.
    ///
    /// `None` means "not now": the table lock or the verify gate is busy, or the
    /// value is rejected, and the caller's own fallback stays in charge. Verification
    /// never runs under the lock: it happens between the `try_read` and the
    /// `try_write`.
    pub fn try_store_leaseset(
        &self,
        key: [u8; 32],
        store_type: u8,
        value: Vec<u8>,
    ) -> Option<LeaseSetStore> {
        self.try_store_leaseset_as(key, store_type, value, true)
    }

    /// [`Self::try_store_leaseset`] for a set obtained outside a published network
    /// store: the entry stays inside the router and is never served to an external
    /// lookup.
    pub fn try_store_private_leaseset(
        &self,
        key: [u8; 32],
        store_type: u8,
        value: Vec<u8>,
    ) -> Option<LeaseSetStore> {
        self.try_store_leaseset_as(key, store_type, value, false)
    }

    fn try_store_leaseset_as(
        &self,
        key: [u8; 32],
        store_type: u8,
        value: Vec<u8>,
        received_as_published: bool,
    ) -> Option<LeaseSetStore> {
        let now = now_ms();
        let identical = self
            .inner
            .try_read()
            .ok()?
            .exact_stored_copy(&key, store_type, &value, now);
        let outcome = match identical {
            Some((expires_ms, already_published)) => {
                if received_as_published && !already_published {
                    if let Ok(mut store) = self.inner.try_write() {
                        store.mark_leaseset_published(&key);
                    }
                }
                LeaseSetStore::Unchanged { expires_ms }
            }
            None => {
                if leaseset_offered_under_foreign_key(&key, store_type, &value) {
                    return Some(LeaseSetStore::Rejected);
                }
                let verified = {
                    let _reservation = self.verify_gate.try_reserve(value.len(), false)?;
                    self.note_verification_started();
                    verified::verify_and_seal(key, store_type, value)?
                };
                self.inner
                    .try_write()
                    .ok()?
                    .commit_leaseset(key, verified, now_ms(), received_as_published)
            }
        };
        if outcome.is_valid() {
            self.leaseset_notify.notify_waiters();
        }
        Some(outcome)
    }

    /// Drop one stored LeaseSet. Called when a cached encrypted lease set is known to
    /// carry an inner set that already died, so later resolutions ask the floodfills
    /// instead of re-decrypting the dead copy.
    pub async fn remove_leaseset(&self, key: &[u8; 32]) -> bool {
        self.inner.write().await.remove_leaseset(key)
    }

    /// Remove expired LeaseSets and return the number removed.
    pub async fn prune_leasesets(&self) -> usize {
        self.inner.write().await.prune_leasesets()
    }

    /// The current number of stored LeaseSets.
    pub async fn leaseset_count(&self) -> usize {
        self.inner.read().await.leasesets.len()
    }

    /// The current number of `RouterInfo` entries.
    pub async fn count(&self) -> usize {
        self.inner.read().await.len()
    }

    /// Age distribution of the NetDB: how many RouterInfos are younger than 1 h, 1-2 h,
    /// 2-6 h and older than 6 h.
    ///
    /// Exists so that the refresh task can be judged on the table itself rather than
    /// on request counts: if re-fetching works, entries move out of the old buckets
    /// instead of piling up in them (on 2026-11-29, 25 % of a 29 766-entry table was
    /// past the one-hour working threshold).
    pub async fn age_histogram(&self) -> (usize, usize, usize, usize) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        let store = self.inner.read().await;
        let mut buckets = (0usize, 0usize, 0usize, 0usize);
        for ri in store.by_hash.values() {
            let age_secs = now.saturating_sub(ri.timestamp) / 1000;
            if age_secs < 3600 {
                buckets.0 += 1;
            } else if age_secs < 7200 {
                buckets.1 += 1;
            } else if age_secs < 21_600 {
                buckets.2 += 1;
            } else {
                buckets.3 += 1;
            }
        }
        buckets
    }

    /// The **oldest** RouterInfos in the table, as `(RouterHash, publication timestamp)`
    /// tuples, capped at `limit`; empty when nothing is older than `cutoff_ms`.
    ///
    /// Feeds the NetDB refresh task. The reference implementations keep their tables
    /// usable by **re-fetching** entries rather than letting them age out, which is
    /// why their adaptive expiration (1 h for a floodfill) never turns into a mass
    /// deletion. We used to wait for the 27 h hard expiry and lose a whole cohort at
    /// once (37 500 -> 5 718 on 2026-11-29).
    ///
    /// Oldest-first makes the pass self-correcting without a cursor: once the returned
    /// entries are refreshed, their timestamps move forward and the next pass reaches
    /// the ones behind them. The timestamp is returned so that the caller can tell a
    /// successful refresh (newer timestamp) from a repeat request for the same copy.
    ///
    /// Only the RouterHash is returned: the old second field was the encryption
    /// public key, which must not be used to address a peer.
    pub async fn stale_router_keys(&self, cutoff_ms: u64, limit: usize) -> Vec<([u8; 32], u64)> {
        if limit == 0 {
            return Vec::new();
        }
        let store = self.inner.read().await;
        if store.plain_by_ts.len() + store.floodfill_by_ts.len() == store.by_hash.len() {
            // Fast O(limit) two-way merge over the already-sorted timestamp
            // indices (`plain_by_ts` and `floodfill_by_ts`) instead of scanning
            // the entire 48 k table every five seconds under the read lock.
            let mut plain = store.plain_by_ts.iter().peekable();
            let mut ff = store.floodfill_by_ts.iter().peekable();
            let mut out = Vec::with_capacity(limit.min(store.by_hash.len()));
            while out.len() < limit {
                let next_plain = plain.peek().copied().filter(|&&(ts, _)| ts < cutoff_ms);
                let next_ff = ff.peek().copied().filter(|&&(ts, _)| ts < cutoff_ms);
                match (next_plain, next_ff) {
                    (Some(p), Some(f)) => {
                        if p <= f {
                            plain.next();
                            out.push((p.1, p.0));
                        } else {
                            ff.next();
                            out.push((f.1, f.0));
                        }
                    }
                    (Some(p), None) => {
                        plain.next();
                        out.push((p.1, p.0));
                    }
                    (None, Some(f)) => {
                        ff.next();
                        out.push((f.1, f.0));
                    }
                    (None, None) => break,
                }
            }
            return out;
        }
        // Fallback when indices are out of sync: bounded O(n log limit) scan.
        let mut oldest: std::collections::BinaryHeap<(u64, [u8; 32])> =
            std::collections::BinaryHeap::with_capacity(limit + 1);
        for (hash, ri) in store.by_hash.iter() {
            if ri.timestamp >= cutoff_ms {
                continue;
            }
            if oldest.len() < limit {
                oldest.push((ri.timestamp, *hash));
            } else if oldest.peek().is_some_and(|&(newest, _)| ri.timestamp < newest) {
                oldest.pop();
                oldest.push((ri.timestamp, *hash));
            }
        }
        oldest
            .into_sorted_vec()
            .into_iter()
            .map(|(ts, hash)| (hash, ts))
            .collect()
    }

    /// Select up to `count` random distinct peers from the database, excluding any
    /// whose RouterHashes appear in `exclude`.
    ///
    /// The order of the returned peers is randomized. If fewer eligible peers exist
    /// than requested, all are returned.
    pub async fn random_peers(&self, count: usize, exclude: &[[u8; 32]]) -> Vec<RouterInfo> {
        if count == 0 {
            return Vec::new();
        }
        let exclude_set: std::collections::HashSet<[u8; 32]> = exclude.iter().cloned().collect();
        // Reservoir sampling over compact keys and wire `Arc`s: zero decoding until the
        // final `count` winners are chosen.
        let mut reservoir: Vec<([u8; 32], Arc<[u8]>)> = Vec::with_capacity(count.min(64));
        let mut seen = 0usize;
        {
            let store = self.inner.read().await;
            let mut rng = rand::rng();
            for (hash, entry) in store.by_hash.iter() {
                if exclude_set.contains(hash) {
                    continue;
                }
                seen += 1;
                if reservoir.len() < count {
                    reservoir.push((*hash, Arc::clone(&entry.wire)));
                } else {
                    let j = rng.random_range(0..seen);
                    if j < count {
                        reservoir[j] = (*hash, Arc::clone(&entry.wire));
                    }
                }
            }
        }
        let mut rng = rand::rng();
        let mut i = reservoir.len();
        while i > 1 {
            let j = rng.random_range(0..i);
            reservoir.swap(i - 1, j);
            i -= 1;
        }
        let mut out = Vec::with_capacity(reservoir.len());
        for (hash, wire) in reservoir {
            if let Ok(mut cache) = self.hot_cache.lock() {
                if let Some(ri) = cache.get(&hash) {
                    out.push((*ri).clone());
                    continue;
                }
            }
            if let Ok(ri) = RouterInfo::deserialize(&wire) {
                if let Ok(mut cache) = self.hot_cache.lock() {
                    cache.put(hash, Arc::new(ri.clone()));
                }
                out.push(ri);
            }
        }
        out
    }

    /// Find a `RouterInfo` whose RouterHash equals the given 32-byte hash.
    ///
    /// The RouterHash is `SHA-256` of the fully serialized identity, the reference
    /// `IdentHash`; this lookup is O(1).
    pub async fn find_by_identity_hash(&self, target: &[u8; 32]) -> Option<RouterInfo> {
        self.get(target).await
    }

    /// Get a snapshot of all RouterHashes in the database, in a stable order.
    ///
    /// Sorted on purpose: the periodic dial task walks the snapshot with a rotating
    /// cursor, and `HashMap` iteration order changes between calls, so entries
    /// could be visited twice or never. The sort runs outside the read lock.
    pub async fn snapshot_keys(&self) -> Vec<[u8; 32]> {
        let mut keys: Vec<[u8; 32]> = {
            let store = self.inner.read().await;
            store.by_hash.keys().copied().collect()
        };
        keys.sort_unstable();
        keys
    }

    /// Returns the `count` closest non-floodfill RouterHashes to `target_key`
    /// under a single read lock without allocating an intermediate `Vec` of all
    /// stored keys (eliminating 0.8–3.2 MiB per exploratory lookup at 25k–100k NetDB).
    pub async fn closest_non_floodfill(
        &self,
        target_key: &[u8; 32],
        count: usize,
        own_hash: &[u8; 32],
        excluded: &std::collections::HashSet<[u8; 32]>,
    ) -> Vec<[u8; 32]> {
        if count == 0 {
            return Vec::new();
        }
        let store = self.inner.read().await;
        let has_excluded = !excluded.is_empty();
        floodfill::find_closest_iter(
            target_key,
            store.by_hash.keys().copied().filter(|k| {
                !store.floodfills.contains(k)
                    && k != own_hash
                    && (!has_excluded || !excluded.contains(k))
            }),
            count,
        )
    }

    /// Unsorted non-floodfill RouterHashes for an exploratory lookup, in one
    /// read-lock acquisition.
    ///
    /// `find_closest` does not need its input sorted, so the exploratory reply path
    /// avoids both the full-table sort and the second lock of `snapshot_keys` plus
    /// `floodfill_hashes`. `snapshot_keys` stays sorted for cursor-based walks.
    pub async fn exploratory_candidates(
        &self,
        own_hash: &[u8; 32],
        excluded: &std::collections::HashSet<[u8; 32]>,
    ) -> Vec<[u8; 32]> {
        let store = self.inner.read().await;
        store
            .by_hash
            .keys()
            .copied()
            .filter(|k| !store.floodfills.contains(k) && k != own_hash && !excluded.contains(k))
            .collect()
    }

    /// RouterHashes of firewalled peers advertising SSU2 introducers.
    ///
    /// A zero-parse filter used by `Ssu2Handle::try_introduce`, so that periodic
    /// introduction scans touch only relevant entries instead of deserializing every
    /// router in the NetDB and evicting `hot_cache`.
    pub async fn ssu2_introducer_candidate_keys(&self) -> Vec<[u8; 32]> {
        let store = self.inner.read().await;
        store
            .by_hash
            .iter()
            .filter(|(_, e)| e.has_ssu2_introducers)
            .map(|(k, _)| *k)
            .collect()
    }

    /// RouterInfos for the given RouterHashes that exist in the database, skipping the rest.
    pub async fn get_many(&self, keys: &[[u8; 32]]) -> Vec<RouterInfo> {
        let mut out = Vec::with_capacity(keys.len());
        let mut misses: Vec<([u8; 32], Arc<[u8]>)> = Vec::new();
        {
            let store = self.inner.read().await;
            let mut cache = self.hot_cache.lock().ok();
            for k in keys {
                if let Some(ref mut c) = cache {
                    if let Some(ri) = c.get(k) {
                        out.push((*ri).clone());
                        continue;
                    }
                }
                if let Some(wire) = store.get_wire(k) {
                    misses.push((*k, wire));
                }
            }
        }
        for (k, wire) in misses {
            if let Ok(ri) = RouterInfo::deserialize(&wire) {
                if let Ok(mut cache) = self.hot_cache.lock() {
                    cache.put(k, Arc::new(ri.clone()));
                }
                out.push(ri);
            }
        }
        out
    }

    /// Scan-resistant variant of [`Self::get_many`]: serves hits from the hot cache,
    /// but decodes cold misses directly from their compact wire buffers **without**
    /// inserting them into the hot cache. Used by cold full-table walks (such as the
    /// pre-emptive dial scanner) so that scanning unreachable peers never evicts
    /// active sessions.
    pub async fn get_many_uncached(&self, keys: &[[u8; 32]]) -> Vec<RouterInfo> {
        let mut out = Vec::with_capacity(keys.len());
        let mut misses: Vec<Arc<[u8]>> = Vec::new();
        {
            let store = self.inner.read().await;
            let mut cache = self.hot_cache.lock().ok();
            for k in keys {
                if let Some(ref mut c) = cache {
                    if let Some(ri) = c.peek_hit(k) {
                        out.push((*ri).clone());
                        continue;
                    }
                }
                if let Some(wire) = store.get_wire(k) {
                    misses.push(wire);
                }
            }
        }
        for wire in misses {
            if let Ok(ri) = RouterInfo::deserialize(&wire) {
                out.push(ri);
            }
        }
        out
    }

    /// All known floodfill routers, those whose caps contain 'f'; this returns the
    /// RouterInfos of the floodfills that are usable lookup targets (caps `f` and
    /// the reference `IsEligibleFloodfill` rule: version >= 0.9.59, not DSA, an
    /// address published).
    pub async fn floodfill_routers(&self) -> Vec<RouterInfo> {
        let hashes = self.floodfill_hashes().await;
        self.get_many(&hashes).await
    }

    /// RouterHashes of the eligible floodfills without cloning any `RouterInfo`:
    /// callers that only need the set (exploratory lookups, distance ranking) use
    /// this instead of `floodfill_routers`.
    pub async fn floodfill_hashes(&self) -> Vec<[u8; 32]> {
        let store = self.inner.read().await;
        store.floodfills.iter().copied().collect()
    }

    /// Number of eligible floodfills.
    ///
    /// Callers that only need the count (status line, reseed threshold) use this: it
    /// reads the index length under the lock and allocates nothing.
    pub async fn floodfill_count(&self) -> usize {
        let store = self.inner.read().await;
        store.floodfills.len()
    }

    /// Compact per-entry snapshot for maintenance passes: reads inline metadata
    /// from `CompactRouterEntry` with zero deserialization.
    pub async fn summaries(&self) -> Vec<RouterSummary> {
        let store = self.inner.read().await;
        store
            .by_hash
            .iter()
            .map(|(hash, e)| RouterSummary {
                hash: *hash,
                timestamp: e.timestamp,
                is_floodfill: e.is_floodfill,
                is_high_bandwidth: e.is_high_bandwidth,
                version: e.version,
            })
            .collect()
    }

    /// Returns the `count` closest floodfill RouterHashes (by daily routing key)
    /// without decoding any `RouterInfo` or cloning the entire floodfill set.
    pub async fn closest_floodfill_hashes(&self, target: &[u8; 32], count: usize) -> Vec<[u8; 32]> {
        let dest_key = floodfill::daily_routing_key(target);
        self.closest_floodfill_hashes_for_key(&dest_key, count)
            .await
    }

    /// Returns the `count` closest floodfill RouterHashes to a precomputed routing
    /// key under one read lock without copying the floodfill index or decoding RIs.
    pub async fn closest_floodfill_hashes_for_key(
        &self,
        dest_key: &[u8; 32],
        count: usize,
    ) -> Vec<[u8; 32]> {
        if count == 0 {
            return Vec::new();
        }
        let store = self.inner.read().await;
        floodfill::find_closest_iter(dest_key, store.floodfills.iter().copied(), count)
    }

    /// The `count` floodfill routers closest (XOR distance over the daily routing key
    /// of `target`) to `target`.
    ///
    /// `target` is the raw identifier (RouterHash or destination hash); the metric uses
    /// `SHA256(target || yyyymmdd)`, since the reference always applies
    /// `CreateRoutingKey` inside its closest-floodfill selection, so floodfill
    /// selection rotates daily and our previous raw-XOR selection diverged from every
    /// reference peer.
    pub async fn closest_floodfills(&self, target: &[u8; 32], count: usize) -> Vec<RouterInfo> {
        let dest_key = floodfill::daily_routing_key(target);
        self.closest_floodfills_for_key(&dest_key, count).await
    }

    /// Floodfills closest to a precomputed routing key. Used for the next-day floods
    /// of the reference `Flood(ident, msg, andNextDay)` rule: two more floodfills are
    /// selected with tomorrow's routing key so that the store survives the UTC-midnight
    /// key rotation.
    pub async fn closest_floodfills_for_key(
        &self,
        dest_key: &[u8; 32],
        count: usize,
    ) -> Vec<RouterInfo> {
        // Rank the hash index directly under one read lock and fetch only the winners.
        let picks = self.closest_floodfill_hashes_for_key(dest_key, count).await;
        self.get_many(&picks).await
    }
}

#[cfg(test)]
mod tests;

/// Fixtures shared by the crate's unit tests: a deterministic, properly signed
/// RouterInfo (the NetDB only accepts sealed values, so every test body must really
/// verify).
#[cfg(test)]
pub(crate) mod test_support {
    use i2p_core::destination::LocalDestination;
    use i2p_core::ed25519_dalek::Signer as _;
    use i2p_core::RouterInfo;

    /// A deterministic destination whose signing key matches the identity in the
    /// returned RouterInfo body.
    pub(crate) fn destination(seed: u8) -> LocalDestination {
        LocalDestination::from_secrets(
            [seed; 32],
            [seed.wrapping_add(0x80); 32],
        )
    }

    /// Sign `ri` with `local`'s key over its canonical bytes, the signature covering every byte the wire will carry.
    pub(crate) fn sign(ri: &mut RouterInfo, local: &LocalDestination) {
        let canon = ri.canonical_bytes_without_sig();
        ri.signature = local.signing_key.sign(&canon).to_bytes().to_vec();
    }

    /// Sign and seal an already edited fixture, so that it may enter the NetDB as a verified value.
    pub(crate) fn seal(ri: RouterInfo, local: &LocalDestination) -> RouterInfo {
        let mut ri = ri;
        sign(&mut ri, local);
        ri
    }
}
