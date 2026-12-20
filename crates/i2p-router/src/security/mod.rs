//! Network security primitives: a persistent and runtime [`Blocklist`] and a
//! [`SybilDetector`].
//!
//! The [`Blocklist`] filters exact IPv4 and IPv6 addresses, CIDR prefixes, IP
//! ranges in the conventional `start-end` form, and 32-byte `RouterHash`es
//! written as 64-character hex or 44-character I2P base64; its verdicts are
//! enforced at SSU2 and NTCP2 ingress and dial, at NetDB admission, and during
//! floodfill and tunnel hop selection.
//!
//! The [`SybilDetector`] is a periodic zero-parse analyzer over
//! [`RouterSybilSnapshot`] records that looks for `/16` IPv4 and `/32` IPv6
//! subnet concentrations, shared-IP router clones, and abnormal DHT XOR
//! keyspace clustering among floodfills; flagged peers are excluded from
//! floodfill queries and tunnel hop selection, and are surfaced in
//! `/api/security`.

use anyhow::{anyhow, Result};
use i2p_core::router_info::RouterInfo;
use i2p_netdb::floodfill::daily_routing_key;
use i2p_netdb::RouterSybilSnapshot;
use serde::Serialize;
use std::collections::{HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, RwLock};

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Normalizes IPv4-mapped IPv6 addresses (`::ffff:a.b.c.d`) to plain IPv4,
/// so that IPv4 blocklist rules catch dual-stack sockets without fuss.
fn normalize_ip(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => IpAddr::V4(v4),
            None => IpAddr::V6(v6),
        },
        v4 => v4,
    }
}

/// The parsed target of a blocklist rule.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum BlockTarget {
    Ip(IpAddr),
    Ipv4Range(u32, u32),
    Ipv6Range(u128, u128),
    RouterHash([u8; 32]),
}

impl BlockTarget {
    /// The canonical text representation used in snapshots and API responses.
    pub fn canonical_string(&self) -> String {
        match self {
            Self::Ip(ip) => ip.to_string(),
            Self::Ipv4Range(start, end) => {
                format!("{}-{}", Ipv4Addr::from(*start), Ipv4Addr::from(*end))
            }
            Self::Ipv6Range(start, end) => {
                format!("{}-{}", Ipv6Addr::from(*start), Ipv6Addr::from(*end))
            }
            Self::RouterHash(h) => hex::encode(h),
        }
    }
}

#[derive(Debug, Clone)]
struct DynamicEntry {
    reason: String,
    added_secs: u64,
    expires_secs: Option<u64>,
}

#[derive(Default)]
struct BlocklistInner {
    static_ips: HashSet<IpAddr>,
    static_v4_ranges: Vec<(u32, u32)>,
    static_v6_ranges: Vec<(u128, u128)>,
    static_hashes: HashSet<[u8; 32]>,
    dynamic: HashMap<BlockTarget, DynamicEntry>,
    loaded_files: Vec<String>,
}

impl BlocklistInner {
    fn rebuild_merged_ranges(&mut self) {
        merge_u32_ranges(&mut self.static_v4_ranges);
        merge_u128_ranges(&mut self.static_v6_ranges);
    }

    fn insert_static(&mut self, target: BlockTarget) {
        match target {
            BlockTarget::Ip(ip) => {
                self.static_ips.insert(normalize_ip(ip));
            }
            BlockTarget::Ipv4Range(s, e) => {
                self.static_v4_ranges.push((s.min(e), s.max(e)));
            }
            BlockTarget::Ipv6Range(s, e) => {
                self.static_v6_ranges.push((s.min(e), s.max(e)));
            }
            BlockTarget::RouterHash(h) => {
                self.static_hashes.insert(h);
            }
        }
    }

    fn matches_ip(&self, ip: IpAddr, now: u64) -> bool {
        let ip = normalize_ip(ip);
        if self.static_ips.contains(&ip) {
            return true;
        }
        match ip {
            IpAddr::V4(v4) => {
                let v = u32::from(v4);
                if range_contains_u32(&self.static_v4_ranges, v) {
                    return true;
                }
            }
            IpAddr::V6(v6) => {
                let v = u128::from(v6);
                if range_contains_u128(&self.static_v6_ranges, v) {
                    return true;
                }
            }
        }
        for (target, entry) in &self.dynamic {
            if entry.expires_secs.is_some_and(|exp| now >= exp) {
                continue;
            }
            match (target, ip) {
                (BlockTarget::Ip(blocked), ip) if *blocked == ip => return true,
                (BlockTarget::Ipv4Range(s, e), IpAddr::V4(v4)) => {
                    let v = u32::from(v4);
                    if v >= *s && v <= *e {
                        return true;
                    }
                }
                (BlockTarget::Ipv6Range(s, e), IpAddr::V6(v6)) => {
                    let v = u128::from(v6);
                    if v >= *s && v <= *e {
                        return true;
                    }
                }
                _ => {}
            }
        }
        false
    }

    fn matches_hash(&self, hash: &[u8; 32], now: u64) -> bool {
        if self.static_hashes.contains(hash) {
            return true;
        }
        if let Some(entry) = self.dynamic.get(&BlockTarget::RouterHash(*hash)) {
            if entry.expires_secs.is_none_or(|exp| now < exp) {
                return true;
            }
        }
        false
    }
}

fn merge_u32_ranges(ranges: &mut Vec<(u32, u32)>) {
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u32, u32)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges.drain(..) {
        if let Some(last) = merged.last_mut() {
            if s <= last.1.saturating_add(1) {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    *ranges = merged;
}

fn merge_u128_ranges(ranges: &mut Vec<(u128, u128)>) {
    if ranges.len() <= 1 {
        return;
    }
    ranges.sort_unstable();
    let mut merged: Vec<(u128, u128)> = Vec::with_capacity(ranges.len());
    for (s, e) in ranges.drain(..) {
        if let Some(last) = merged.last_mut() {
            if s <= last.1.saturating_add(1) {
                last.1 = last.1.max(e);
                continue;
            }
        }
        merged.push((s, e));
    }
    *ranges = merged;
}

fn range_contains_u32(ranges: &[(u32, u32)], val: u32) -> bool {
    let idx = ranges.partition_point(|&(s, _)| s <= val);
    idx > 0 && val <= ranges[idx - 1].1
}

fn range_contains_u128(ranges: &[(u128, u128)], val: u128) -> bool {
    let idx = ranges.partition_point(|&(s, _)| s <= val);
    idx > 0 && val <= ranges[idx - 1].1
}

/// Parses one line of a blocklist rule.
///
/// The accepted forms are an exact IPv4 or IPv6 address such as `1.2.3.4`
/// or `2001:db8::1`; a CIDR prefix such as `1.2.3.0/24` or
/// `2001:db8::/32`; an explicit address range such as
/// `1.2.3.0-1.2.3.255`, optionally preceded by a label like
/// `comment:1.2.3.0-1.2.3.255`; and a RouterHash written as 64-character
/// hex or 44-character I2P base64, with an optional `hash:` or `comment:`
/// prefix.
pub fn parse_block_rule(raw: &str) -> Option<BlockTarget> {
    let line = raw
        .split('#')
        .next()
        .unwrap_or("")
        .split(';')
        .next()
        .unwrap_or("")
        .trim();
    if line.is_empty() {
        return None;
    }

    // A direct parse is attempted first, so that IPv6 addresses containing
    // `:` are not split on that character.
    if let Some(t) = parse_block_token(line) {
        return Some(t);
    }
    // The published blocklist convention allows a `comment:<entry>` label,
    // for instance `bogons:1.2.3.0-1.2.3.255`, `sybil:2001:db8::/32` or
    // `hash:<b64-or-hex>`; everything through the first `:` is stripped when
    // the prefix is an ASCII label containing no `.`, `/` or `-`.
    if let Some((prefix, rest)) = line.split_once(':') {
        let rest = rest.trim();
        let looks_like_label = !prefix.is_empty()
            && !prefix.contains('.')
            && !prefix.contains('/')
            && !prefix.bytes().all(|b| b.is_ascii_hexdigit());
        if looks_like_label {
            return parse_block_token(rest);
        }
    }
    None
}

fn parse_block_token(token: &str) -> Option<BlockTarget> {
    let token = token.trim();
    if token.is_empty() {
        return None;
    }
    // First, an exact IP address.
    if let Ok(ip) = token.parse::<IpAddr>() {
        return Some(BlockTarget::Ip(normalize_ip(ip)));
    }
    // Second, a CIDR prefix.
    if let Some((addr_str, prefix_str)) = token.split_once('/') {
        let prefix: u32 = prefix_str.trim().parse().ok()?;
        match addr_str.trim().parse::<IpAddr>().ok()? {
            IpAddr::V4(v4) if prefix <= 32 => {
                let ip = u32::from(v4);
                let mask = if prefix == 0 {
                    0u32
                } else {
                    !0u32 << (32 - prefix)
                };
                let start = ip & mask;
                let end = start | !mask;
                return Some(BlockTarget::Ipv4Range(start, end));
            }
            IpAddr::V6(v6) if prefix <= 128 => {
                let ip = u128::from(v6);
                let mask = if prefix == 0 {
                    0u128
                } else {
                    !0u128 << (128 - prefix)
                };
                let start = ip & mask;
                let end = start | !mask;
                return Some(BlockTarget::Ipv6Range(start, end));
            }
            _ => return None,
        }
    }
    // Third, an explicit IP range in the `start-end` form.
    if let Some((a, b)) = token.split_once('-') {
        if let (Ok(ip_a), Ok(ip_b)) = (a.trim().parse::<IpAddr>(), b.trim().parse::<IpAddr>()) {
            return match (normalize_ip(ip_a), normalize_ip(ip_b)) {
                (IpAddr::V4(va), IpAddr::V4(vb)) => {
                    let (sa, sb) = (u32::from(va), u32::from(vb));
                    Some(BlockTarget::Ipv4Range(sa.min(sb), sa.max(sb)))
                }
                (IpAddr::V6(va), IpAddr::V6(vb)) => {
                    let (sa, sb) = (u128::from(va), u128::from(vb));
                    Some(BlockTarget::Ipv6Range(sa.min(sb), sa.max(sb)))
                }
                _ => None,
            };
        }
    }
    // Fourth, a RouterHash written as 64 hex characters.
    if token.len() == 64 && token.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Ok(bytes) = hex::decode(token) {
            if let Ok(arr) = <[u8; 32]>::try_from(bytes) {
                return Some(BlockTarget::RouterHash(arr));
            }
        }
    }
    // Fifth, a RouterHash written as 44 characters of I2P base64.
    if token.len() == 44 {
        if let Ok(bytes) = i2p_core::i2p_base64::decode(token) {
            if let Ok(arr) = <[u8; 32]>::try_from(bytes) {
                return Some(BlockTarget::RouterHash(arr));
            }
        }
    }
    None
}

/// A dynamic block entry as reported in `/api/security`.
#[derive(Debug, Clone, Serialize)]
pub struct DynamicBlockView {
    pub target: String,
    pub reason: String,
    pub added_secs: u64,
    pub expires_secs: Option<u64>,
}

/// A snapshot of the blocklist state for `/api/security` and diagnostics.
#[derive(Debug, Clone, Default, Serialize)]
pub struct BlocklistSnapshot {
    pub static_ips: usize,
    pub static_v4_ranges: usize,
    pub static_v6_ranges: usize,
    pub static_hashes: usize,
    pub dynamic_entries: Vec<DynamicBlockView>,
    pub loaded_files: Vec<String>,
    pub blocked_hits: u64,
}

/// A thread-safe blocklist of IP addresses, CIDR prefixes, ranges and
/// `RouterHash` values.
#[derive(Default)]
pub struct Blocklist {
    inner: RwLock<BlocklistInner>,
    blocked_hits: AtomicU64,
}

impl Blocklist {
    pub fn new() -> Self {
        Self::default()
    }

    /// Loads rules from text in the published blocklist format and returns
    /// the number of valid rules added.
    pub fn load_from_str(&self, content: &str) -> usize {
        let mut parsed = Vec::new();
        for line in content.lines() {
            if let Some(target) = parse_block_rule(line) {
                parsed.push(target);
            }
        }
        let count = parsed.len();
        if let Ok(mut w) = self.inner.write() {
            for t in parsed {
                w.insert_static(t);
            }
            w.rebuild_merged_ranges();
        }
        count
    }

    /// Loads a blocklist file from disk, where a missing file returns `Ok(0)`.
    pub fn load_from_file(&self, path: &Path) -> Result<usize> {
        if !path.exists() {
            return Ok(0);
        }
        let text = std::fs::read_to_string(path)?;
        let count = self.load_from_str(&text);
        if let Ok(mut w) = self.inner.write() {
            let p = path.display().to_string();
            if !w.loaded_files.contains(&p) {
                w.loaded_files.push(p);
            }
        }
        Ok(count)
    }

    /// Adds a dynamic rule at runtime, with an optional TTL in seconds; `None`
    /// lets the rule stand until the next restart.
    pub fn add_rule(&self, rule: &str, reason: &str, ttl_secs: Option<u64>) -> Result<String> {
        let target =
            parse_block_rule(rule).ok_or_else(|| anyhow!("invalid blocklist rule: {rule:?}"))?;
        let canonical = target.canonical_string();
        let now = now_secs();
        let entry = DynamicEntry {
            reason: reason.to_string(),
            added_secs: now,
            expires_secs: ttl_secs.map(|t| now.saturating_add(t)),
        };
        if let Ok(mut w) = self.inner.write() {
            w.dynamic.insert(target, entry);
        }
        Ok(canonical)
    }

    /// Removes a dynamic rule, or a static IP or hash rule, named by its string
    /// form.
    pub fn remove_rule(&self, rule: &str) -> Result<bool> {
        let target =
            parse_block_rule(rule).ok_or_else(|| anyhow!("invalid blocklist rule: {rule:?}"))?;
        let mut removed = false;
        if let Ok(mut w) = self.inner.write() {
            removed |= w.dynamic.remove(&target).is_some();
            match target {
                BlockTarget::Ip(ip) => removed |= w.static_ips.remove(&normalize_ip(ip)),
                BlockTarget::RouterHash(h) => removed |= w.static_hashes.remove(&h),
                _ => {}
            }
        }
        Ok(removed)
    }

    /// Drops the dynamic rules whose time has expired.
    pub fn prune_expired(&self) -> usize {
        let now = now_secs();
        let Ok(mut w) = self.inner.write() else {
            return 0;
        };
        let before = w.dynamic.len();
        w.dynamic
            .retain(|_, e| e.expires_secs.is_none_or(|exp| now < exp));
        before - w.dynamic.len()
    }

    /// Checks whether `ip` is blocked by any static rule or any dynamic rule
    /// that has not yet expired.
    pub fn is_ip_blocked(&self, ip: IpAddr) -> bool {
        let now = now_secs();
        let blocked = self
            .inner
            .read()
            .map(|r| r.matches_ip(ip, now))
            .unwrap_or(false);
        if blocked {
            self.blocked_hits.fetch_add(1, Ordering::Relaxed);
        }
        blocked
    }

    /// Checks whether `hash` is blocked by any static rule or any dynamic rule
    /// that has not yet expired.
    pub fn is_hash_blocked(&self, hash: &[u8; 32]) -> bool {
        let now = now_secs();
        let blocked = self
            .inner
            .read()
            .map(|r| r.matches_hash(hash, now))
            .unwrap_or(false);
        if blocked {
            self.blocked_hits.fetch_add(1, Ordering::Relaxed);
        }
        blocked
    }

    /// Checks whether a `RouterInfo`'s hash or any of its published IP
    /// addresses matches the blocklist.
    pub fn is_router_blocked(&self, ri: &RouterInfo) -> bool {
        if self.is_hash_blocked(ri.identity.ident_hash()) {
            return true;
        }
        for addr in &ri.addresses {
            if let Some(ip) = addr.host().and_then(|h| h.parse::<IpAddr>().ok()) {
                if self.is_ip_blocked(ip) {
                    return true;
                }
            }
        }
        false
    }

    /// All `RouterHash` values currently blocked by static rules and active
    /// dynamic rules alike.
    pub fn blocked_hashes(&self) -> HashSet<[u8; 32]> {
        let now = now_secs();
        let Ok(r) = self.inner.read() else {
            return HashSet::new();
        };
        let mut out = r.static_hashes.clone();
        for (target, entry) in &r.dynamic {
            if entry.expires_secs.is_some_and(|exp| now >= exp) {
                continue;
            }
            if let BlockTarget::RouterHash(h) = target {
                out.insert(*h);
            }
        }
        out
    }

    /// A snapshot for diagnostics and `/api/security`.
    pub fn snapshot(&self) -> BlocklistSnapshot {
        let now = now_secs();
        let Ok(r) = self.inner.read() else {
            return BlocklistSnapshot::default();
        };
        let mut dynamic_entries: Vec<DynamicBlockView> = r
            .dynamic
            .iter()
            .filter(|(_, e)| e.expires_secs.is_none_or(|exp| now < exp))
            .map(|(t, e)| DynamicBlockView {
                target: t.canonical_string(),
                reason: e.reason.clone(),
                added_secs: e.added_secs,
                expires_secs: e.expires_secs,
            })
            .collect();
        dynamic_entries.sort_by(|a, b| a.target.cmp(&b.target));
        BlocklistSnapshot {
            static_ips: r.static_ips.len(),
            static_v4_ranges: r.static_v4_ranges.len(),
            static_v6_ranges: r.static_v6_ranges.len(),
            static_hashes: r.static_hashes.len(),
            dynamic_entries,
            loaded_files: r.loaded_files.clone(),
            blocked_hits: self.blocked_hits.load(Ordering::Relaxed),
        }
    }
}

// The Sybil detector, which watches for the telltale crowding of peers.

/// The minimum number of un-familied routers in one `/24` IPv4 block of 256
/// addresses that calls for a flag.
pub const SYBIL_V4_SLASH24_MIN: usize = 12;
/// The minimum number of un-familied floodfills in one `/24` IPv4 block
/// that calls for a flag.
pub const SYBIL_V4_SLASH24_FF_MIN: usize = 6;
/// The minimum number of un-familied routers in one `/48` IPv6 site prefix
/// that calls for a flag.
pub const SYBIL_V6_SLASH48_MIN: usize = 12;
/// The minimum number of un-familied floodfills in one `/48` IPv6 site
/// prefix that calls for a flag.
pub const SYBIL_V6_SLASH48_FF_MIN: usize = 6;
/// Coarse ISP and hosting prefixes (`/16` IPv4 and `/32` IPv6) emit only a
/// soft score and an informational alert, following the published weighting
/// in which a `/16` contributes `POINTS16 = 0.25` against a
/// `DEFAULT_BLOCK_THRESHOLD = 50.0`, so that legitimate routers hosted by a
/// provider such as Hetzner or OVH are never excluded on `/16` or `/32`
/// alone.
pub const SYBIL_V4_SLASH16_INFO_MIN: usize = 30;
pub const SYBIL_V6_SLASH32_INFO_MIN: usize = 30;
/// The number of distinct `RouterHash` values sharing one exact IP address
/// that triggers suspicion.
pub const SYBIL_SHARED_IP_MIN: usize = 4;
/// The minimum number of floodfills that must share at least
/// `SYBIL_KEYSPACE_PREFIX_BITS` leading bits of their raw `RouterHash` or
/// daily routing key, the signature of an Eclipse or DHT proximity attack.
pub const SYBIL_KEYSPACE_FF_CLUSTER_MIN: usize = 4;
pub const SYBIL_KEYSPACE_PREFIX_BITS: u32 = 18;
/// The minimum accumulated threat score that excludes a peer from floodfill
/// queries and hop selection.
pub const SYBIL_FLAG_SCORE_THRESHOLD: u32 = 10;
/// A safety ceiling on large NetDB snapshots of at least 200 routers: no
/// more than 15 percent of known routers are ever excluded, so that a noisy
/// snapshot cannot eclipse us against our own judgement.
const SYBIL_SAFETY_CAP_MIN_NETDB: usize = 200;
const SYBIL_SAFETY_CAP_PCT: usize = 15;

/// One detected Sybil anomaly as surfaced in `/api/security`.
#[derive(Debug, Clone, Serialize)]
pub struct SybilAlert {
    pub kind: String,
    pub detail: String,
    pub peer_count: usize,
    pub sample_hashes: Vec<String>,
}

/// A summary report of the latest Sybil analysis pass.
#[derive(Debug, Clone, Default, Serialize)]
pub struct SybilReport {
    pub last_scan_secs: u64,
    pub scanned_routers: usize,
    pub scanned_floodfills: usize,
    pub flagged_count: usize,
    pub alerts: Vec<SybilAlert>,
}

#[derive(Default)]
struct SybilState {
    flagged: HashSet<[u8; 32]>,
    report: SybilReport,
}

/// A basic Sybil and Eclipse detector working over compact NetDB router
/// snapshots.
#[derive(Default)]
pub struct SybilDetector {
    state: RwLock<SybilState>,
    scan_in_flight: AtomicBool,
    scan_done: tokio::sync::Notify,
    scan_runs: AtomicU64,
}

struct SybilScanGuard<'a>(&'a SybilDetector);

impl Drop for SybilScanGuard<'_> {
    fn drop(&mut self) {
        self.0.scan_in_flight.store(false, Ordering::Release);
        self.0.scan_done.notify_waiters();
    }
}

impl SybilDetector {
    pub fn new() -> Self {
        Self::default()
    }

    /// Analyzes a zero-parse NetDB snapshot and updates the active Sybil
    /// exclusion set, never flagging `own_hash`.
    pub fn analyze(&self, snapshots: &[RouterSybilSnapshot], own_hash: &[u8; 32]) -> SybilReport {
        let mut scores: HashMap<[u8; 32], u32> = HashMap::new();
        let mut alerts: Vec<SybilAlert> = Vec::new();

        // Peers are grouped by exact IP, by tight subnet (`/24` IPv4 and
        // `/48` IPv6), and by coarse ISP or hosting prefix (`/16` IPv4 and
        // `/32` IPv6, informational only). Each unique RouterHash is counted
        // at most once per rule and prefix, which keeps the IPv4 and IPv6
        // accounts independent and leaves the result invariant to endpoint
        // order or duplicate ports.
        type SubnetPeers<K> = HashMap<K, Vec<([u8; 32], bool, bool)>>;
        let mut by_ip: HashMap<IpAddr, Vec<[u8; 32]>> = HashMap::new();
        let mut by_v4_24: SubnetPeers<[u8; 3]> = HashMap::new();
        let mut by_v6_48: SubnetPeers<[u8; 6]> = HashMap::new();
        let mut by_v4_16: SubnetPeers<[u8; 2]> = HashMap::new();
        let mut by_v6_32: SubnetPeers<[u8; 4]> = HashMap::new();
        let mut floodfills: Vec<[u8; 32]> = Vec::new();
        let mut seen_routers: HashSet<[u8; 32]> = HashSet::with_capacity(snapshots.len());

        for snap in snapshots {
            if !seen_routers.insert(snap.hash) {
                continue;
            }
            if snap.is_floodfill {
                floodfills.push(snap.hash);
            }
            let mut seen_ips: [Option<IpAddr>; 2] = [None, None];
            let mut seen_n = 0usize;
            let mut seen_v4_24: Option<[u8; 3]> = None;
            let mut seen_v4_16: Option<[u8; 2]> = None;
            let mut seen_v6_48: Option<[u8; 6]> = None;
            let mut seen_v6_32: Option<[u8; 4]> = None;
            for (opt_ip, _) in snap.endpoints {
                let Some(raw_ip) = opt_ip else {
                    continue;
                };
                let ip = normalize_ip(raw_ip);
                if seen_ips[..seen_n].contains(&Some(ip)) {
                    continue;
                }
                seen_ips[seen_n] = Some(ip);
                seen_n += 1;
                by_ip.entry(ip).or_default().push(snap.hash);
                match ip {
                    IpAddr::V4(v4) => {
                        let o = v4.octets();
                        let p24 = [o[0], o[1], o[2]];
                        if seen_v4_24 != Some(p24) {
                            seen_v4_24 = Some(p24);
                            by_v4_24
                                .entry(p24)
                                .or_default()
                                .push((snap.hash, snap.is_floodfill, snap.has_family));
                        }
                        let p16 = [o[0], o[1]];
                        if seen_v4_16 != Some(p16) {
                            seen_v4_16 = Some(p16);
                            by_v4_16
                                .entry(p16)
                                .or_default()
                                .push((snap.hash, snap.is_floodfill, snap.has_family));
                        }
                    }
                    IpAddr::V6(v6) => {
                        let o = v6.octets();
                        let p48 = [o[0], o[1], o[2], o[3], o[4], o[5]];
                        if seen_v6_48 != Some(p48) {
                            seen_v6_48 = Some(p48);
                            by_v6_48
                                .entry(p48)
                                .or_default()
                                .push((snap.hash, snap.is_floodfill, snap.has_family));
                        }
                        let p32 = [o[0], o[1], o[2], o[3]];
                        if seen_v6_32 != Some(p32) {
                            seen_v6_32 = Some(p32);
                            by_v6_32
                                .entry(p32)
                                .or_default()
                                .push((snap.hash, snap.is_floodfill, snap.has_family));
                        }
                    }
                }
            }
        }

        // First, clones sharing an exact IP: four or more distinct identities on
        // one address.
        for (ip, mut hashes) in by_ip {
            if hashes.len() >= SYBIL_SHARED_IP_MIN {
                hashes.sort_unstable();
                for h in &hashes {
                    *scores.entry(*h).or_insert(0) += 10;
                }
                alerts.push(SybilAlert {
                    kind: "shared-ip-clone".to_string(),
                    detail: format!("{ip} hosts {} distinct router identities", hashes.len()),
                    peer_count: hashes.len(),
                    sample_hashes: hashes.iter().take(4).map(hex::encode).collect(),
                });
            }
        }

        // Second, tight `/24` IPv4 concentration among un-familied routers and
        // floodfills. When both the floodfill-cluster and total-cluster thresholds
        // fire on the same `/24`, each peer takes the maximum of the two applicable
        // scores, which is monotonic and avoids double counting.
        for (prefix, peers) in by_v4_24 {
            let mut un_familied: Vec<([u8; 32], bool)> = peers
                .into_iter()
                .filter(|(_, _, has_fam)| !*has_fam)
                .map(|(h, ff, _)| (h, ff))
                .collect();
            let ff_count = un_familied.iter().filter(|(_, ff)| *ff).count();
            let ff_hit = ff_count >= SYBIL_V4_SLASH24_FF_MIN;
            let total_hit = un_familied.len() >= SYBIL_V4_SLASH24_MIN;
            if ff_hit || total_hit {
                un_familied.sort_unstable_by_key(|(h, _)| *h);
                for (h, ff) in &un_familied {
                    let ff_score = if ff_hit { if *ff { 10 } else { 6 } } else { 0 };
                    let total_score = if total_hit { 10 } else { 0 };
                    *scores.entry(*h).or_insert(0) += ff_score.max(total_score);
                }
                if ff_hit {
                    alerts.push(SybilAlert {
                        kind: "subnet-v4-ff-cluster".to_string(),
                        detail: format!(
                            "{}.{}.{}.0/24 has {} un-familied floodfills ({} total routers)",
                            prefix[0],
                            prefix[1],
                            prefix[2],
                            ff_count,
                            un_familied.len()
                        ),
                        peer_count: un_familied.len(),
                        sample_hashes: un_familied
                            .iter()
                            .filter(|(_, ff)| *ff)
                            .take(4)
                            .map(|(h, _)| hex::encode(h))
                            .collect(),
                    });
                } else {
                    alerts.push(SybilAlert {
                        kind: "subnet-v4-cluster".to_string(),
                        detail: format!(
                            "{}.{}.{}.0/24 hosts {} un-familied routers",
                            prefix[0],
                            prefix[1],
                            prefix[2],
                            un_familied.len()
                        ),
                        peer_count: un_familied.len(),
                        sample_hashes: un_familied
                            .iter()
                            .take(4)
                            .map(|(h, _)| hex::encode(h))
                            .collect(),
                    });
                }
            }
        }

        // Third, tight `/48` IPv6 concentration, the mark of a single site or
        // organisation allocation, under the same monotonic max-score rule as
        // `/24` IPv4.
        for (prefix, peers) in by_v6_48 {
            let mut un_familied: Vec<([u8; 32], bool)> = peers
                .into_iter()
                .filter(|(_, _, has_fam)| !*has_fam)
                .map(|(h, ff, _)| (h, ff))
                .collect();
            let ff_count = un_familied.iter().filter(|(_, ff)| *ff).count();
            let ff_hit = ff_count >= SYBIL_V6_SLASH48_FF_MIN;
            let total_hit = un_familied.len() >= SYBIL_V6_SLASH48_MIN;
            let label = format!(
                "{:02x}{:02x}:{:02x}{:02x}:{:02x}{:02x}::/48",
                prefix[0], prefix[1], prefix[2], prefix[3], prefix[4], prefix[5]
            );
            if ff_hit || total_hit {
                un_familied.sort_unstable_by_key(|(h, _)| *h);
                for (h, ff) in &un_familied {
                    let ff_score = if ff_hit { if *ff { 10 } else { 6 } } else { 0 };
                    let total_score = if total_hit { 10 } else { 0 };
                    *scores.entry(*h).or_insert(0) += ff_score.max(total_score);
                }
                if ff_hit {
                    alerts.push(SybilAlert {
                        kind: "subnet-v6-ff-cluster".to_string(),
                        detail: format!(
                            "{label} has {ff_count} un-familied floodfills ({} total routers)",
                            un_familied.len()
                        ),
                        peer_count: un_familied.len(),
                        sample_hashes: un_familied
                            .iter()
                            .filter(|(_, ff)| *ff)
                            .take(4)
                            .map(|(h, _)| hex::encode(h))
                            .collect(),
                    });
                } else {
                    alerts.push(SybilAlert {
                        kind: "subnet-v6-cluster".to_string(),
                        detail: format!("{label} hosts {} un-familied routers", un_familied.len()),
                        peer_count: un_familied.len(),
                        sample_hashes: un_familied
                            .iter()
                            .take(4)
                            .map(|(h, _)| hex::encode(h))
                            .collect(),
                    });
                }
            }
        }

        // Next, coarse `/16` IPv4 and `/32` IPv6 prefixes contribute only a soft
        // informational signal of `+3`, never enough on its own to exclude
        // legitimate hosting or ISP nodes.
        for (prefix, peers) in by_v4_16 {
            let mut un_familied: Vec<[u8; 32]> = peers
                .into_iter()
                .filter(|(_, _, has_fam)| !*has_fam)
                .map(|(h, _, _)| h)
                .collect();
            if un_familied.len() >= SYBIL_V4_SLASH16_INFO_MIN {
                un_familied.sort_unstable();
                for h in &un_familied {
                    *scores.entry(*h).or_insert(0) += 3;
                }
                alerts.push(SybilAlert {
                    kind: "subnet-v4-16-info".to_string(),
                    detail: format!(
                        "{}.{}.0.0/16 hosts {} un-familied routers (informational)",
                        prefix[0],
                        prefix[1],
                        un_familied.len()
                    ),
                    peer_count: un_familied.len(),
                    sample_hashes: un_familied.iter().take(4).map(hex::encode).collect(),
                });
            }
        }
        for (prefix, peers) in by_v6_32 {
            let mut un_familied: Vec<[u8; 32]> = peers
                .into_iter()
                .filter(|(_, _, has_fam)| !*has_fam)
                .map(|(h, _, _)| h)
                .collect();
            if un_familied.len() >= SYBIL_V6_SLASH32_INFO_MIN {
                un_familied.sort_unstable();
                for h in &un_familied {
                    *scores.entry(*h).or_insert(0) += 3;
                }
                alerts.push(SybilAlert {
                    kind: "subnet-v6-32-info".to_string(),
                    detail: format!(
                        "{:02x}{:02x}:{:02x}{:02x}::/32 hosts {} un-familied routers (informational)",
                        prefix[0],
                        prefix[1],
                        prefix[2],
                        prefix[3],
                        un_familied.len()
                    ),
                    peer_count: un_familied.len(),
                    sample_hashes: un_familied.iter().take(4).map(hex::encode).collect(),
                });
            }
        }

        // Fourth, DHT XOR keyspace clustering among floodfills. Raw RouterHash
        // clustering directly measures concentration in the DHT service
        // neighbourhood, since Kademlia compares floodfill RouterHashes against the
        // daily-rotated target key; grouping floodfills by their own daily routing
        // keys remains diagnostic only and carries no exclusion score.
        detect_keyspace_clusters(&floodfills, false, Some(&mut scores), &mut alerts);
        detect_keyspace_clusters(&floodfills, true, None, &mut alerts);

        let scanned_routers = seen_routers.len();
        let mut ranked: Vec<([u8; 32], u32)> = scores
            .into_iter()
            .filter(|(h, score)| h != own_hash && *score >= SYBIL_FLAG_SCORE_THRESHOLD)
            .collect();
        if scanned_routers >= SYBIL_SAFETY_CAP_MIN_NETDB {
            let max_flagged = (scanned_routers * SYBIL_SAFETY_CAP_PCT) / 100;
            if ranked.len() > max_flagged {
                ranked.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
                ranked.truncate(max_flagged);
            }
        }
        let flagged: HashSet<[u8; 32]> = ranked.into_iter().map(|(h, _)| h).collect();

        // Only the top 64 alerts are kept, largest clusters first with
        // deterministic tie-breaking, so that the API JSON stays compact and
        // reproducible.
        alerts.sort_by(|a, b| {
            b.peer_count
                .cmp(&a.peer_count)
                .then_with(|| a.kind.cmp(&b.kind))
                .then_with(|| a.detail.cmp(&b.detail))
        });
        alerts.truncate(64);

        let report = SybilReport {
            last_scan_secs: now_secs(),
            scanned_routers,
            scanned_floodfills: floodfills.len(),
            flagged_count: flagged.len(),
            alerts,
        };
        if let Ok(mut w) = self.state.write() {
            w.flagged = flagged;
            w.report = report.clone();
        }
        self.scan_runs.fetch_add(1, Ordering::Relaxed);
        report
    }

    /// Runs [`Self::analyze`] off the Tokio worker pool with single-flight
    /// coalescing, so that concurrent callers await the active scan instead of
    /// launching duplicate CPU-bound passes.
    pub async fn analyze_blocking(
        self: &Arc<Self>,
        snapshots: Vec<RouterSybilSnapshot>,
        own_hash: [u8; 32],
    ) -> SybilReport {
        if self
            .scan_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            self.wait_in_flight_scan().await;
            return self.report();
        }
        let _guard = SybilScanGuard(self);
        let det = Arc::clone(self);
        match tokio::task::spawn_blocking(move || det.analyze(&snapshots, &own_hash)).await {
            Ok(report) => report,
            Err(_) => self.report(),
        }
    }

    /// A single-flight NetDB scan: when a scan is already running it skips
    /// even taking `netdb.sybil_snapshots()`, and it runs the CPU analysis on
    /// `tokio::task::spawn_blocking`.
    pub async fn analyze_netdb(
        self: &Arc<Self>,
        netdb: &i2p_netdb::NetDb,
        own_hash: [u8; 32],
    ) -> SybilReport {
        self.analyze_netdb_with_families(netdb, None, own_hash).await
    }

    /// A single-flight NetDB scan with cryptographic family verification:
    /// when `families` is provided, the `has_family` subnet exemptions are
    /// granted only to routers whose `family.sig` verifies against a known
    /// family key, which stops unsigned or forged `family=...` claims from
    /// bypassing the `/24` and `/48` clustering rules.
    pub async fn analyze_netdb_with_families(
        self: &Arc<Self>,
        netdb: &i2p_netdb::NetDb,
        families: Option<&crate::families::FamiliesManager>,
        own_hash: [u8; 32],
    ) -> SybilReport {
        if self
            .scan_in_flight
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .is_err()
        {
            self.wait_in_flight_scan().await;
            return self.report();
        }
        let _guard = SybilScanGuard(self);
        let mut snapshots = netdb.sybil_snapshots().await;
        if let Some(fam) = families {
            let claimed: Vec<[u8; 32]> = snapshots
                .iter()
                .filter(|s| s.has_family)
                .map(|s| s.hash)
                .collect();
            if !claimed.is_empty() {
                let ris = netdb.get_many_uncached(&claimed).await;
                let mut verified: HashSet<[u8; 32]> = HashSet::new();
                for ri in ris {
                    if fam.is_verified_known_family(&ri).await {
                        verified.insert(*ri.identity.ident_hash());
                    }
                }
                for snap in &mut snapshots {
                    if snap.has_family && !verified.contains(&snap.hash) {
                        snap.has_family = false;
                    }
                }
            }
        }
        let det = Arc::clone(self);
        match tokio::task::spawn_blocking(move || det.analyze(&snapshots, &own_hash)).await {
            Ok(report) => report,
            Err(_) => self.report(),
        }
    }

    async fn wait_in_flight_scan(&self) {
        while self.scan_in_flight.load(Ordering::Acquire) {
            let notified = self.scan_done.notified();
            if !self.scan_in_flight.load(Ordering::Acquire) {
                break;
            }
            notified.await;
        }
    }

    /// The number of completed `analyze` runs, for tests.
    #[cfg(test)]
    pub fn completed_scan_runs(&self) -> u64 {
        self.scan_runs.load(Ordering::Relaxed)
    }

    /// True when `hash` is currently flagged as a Sybil or Eclipse suspect.
    pub fn is_flagged(&self, hash: &[u8; 32]) -> bool {
        self.state
            .read()
            .map(|r| r.flagged.contains(hash))
            .unwrap_or(false)
    }

    /// A snapshot of all currently flagged Sybil suspects.
    pub fn flagged_snapshot(&self) -> HashSet<[u8; 32]> {
        self.state
            .read()
            .map(|r| r.flagged.clone())
            .unwrap_or_default()
    }

    /// The latest analysis report for `/api/security`.
    pub fn report(&self) -> SybilReport {
        self.state
            .read()
            .map(|r| r.report.clone())
            .unwrap_or_default()
    }
}

/// Groups floodfills by their top [`SYBIL_KEYSPACE_PREFIX_BITS`] bits, taken
/// from either the raw RouterHash or the daily routing key, to catch Eclipse
/// attacks aimed at a particular DHT neighbourhood. When `scores` is `None`,
/// alerts are recorded for diagnosis only and contribute nothing to the
/// exclusion score.
fn detect_keyspace_clusters(
    floodfills: &[[u8; 32]],
    use_daily_routing_key: bool,
    mut scores: Option<&mut HashMap<[u8; 32], u32>>,
    alerts: &mut Vec<SybilAlert>,
) {
    if floodfills.len() < SYBIL_KEYSPACE_FF_CLUSTER_MIN {
        return;
    }
    let shift = 32 - SYBIL_KEYSPACE_PREFIX_BITS;
    let mut buckets: HashMap<u32, Vec<[u8; 32]>> = HashMap::new();
    for &h in floodfills {
        let key = if use_daily_routing_key {
            daily_routing_key(&h)
        } else {
            h
        };
        let top = u32::from_be_bytes([key[0], key[1], key[2], key[3]]) >> shift;
        buckets.entry(top).or_default().push(h);
    }
    let kind = if use_daily_routing_key {
        "keyspace-daily-ff-cluster"
    } else {
        "keyspace-raw-ff-cluster"
    };
    for (prefix, mut members) in buckets {
        if members.len() >= SYBIL_KEYSPACE_FF_CLUSTER_MIN {
            members.sort_unstable();
            if let Some(ref mut scores_map) = scores {
                for h in &members {
                    *scores_map.entry(*h).or_insert(0) += 12;
                }
            }
            let suffix = if scores.is_none() { " (diagnostic)" } else { "" };
            alerts.push(SybilAlert {
                kind: kind.to_string(),
                detail: format!(
                    "{} floodfills share {}-bit prefix 0x{:05x}{}",
                    members.len(),
                    SYBIL_KEYSPACE_PREFIX_BITS,
                    prefix,
                    suffix
                ),
                peer_count: members.len(),
                sample_hashes: members.iter().take(4).map(hex::encode).collect(),
            });
        }
    }
}

#[cfg(test)]
mod tests;
