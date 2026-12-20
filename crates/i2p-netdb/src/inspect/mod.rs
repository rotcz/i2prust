//! NetDB Explorer inspection.
//!
//! Resolves an operator-supplied key -- a 64-character hex RouterHash (or a
//! router's encryption public key), a `.b32.i2p` destination name, or a
//! `.b33.i2p` blinded name -- to the stored RouterInfo or LeaseSet, and renders a
//! structured, display-only view. Nothing here mutates the store: the signature
//! validation and eviction policy stay in [`crate::NetDbStore`], and only
//! already-stored entries are inspected.
//!
//! The b33 case is a *store-key* lookup: the encrypted lease set lives under
//! `SHA256(blinded sig type || blinded key)` for the current publication date,
//! exactly the key the resolver uses. When the outer set decrypts without a
//! client secret (no per-client authorization), the inner lease set is reported
//! too, including its tunnel list, and the destination it resolves to is checked
//! against the inner-LS2 cache.

use i2p_core::blinding::{base32_decode, current_date_string, BlindedPublicKey};
use i2p_core::els2::{EncryptedLeaseSet2, InnerLeaseSet};
use i2p_core::lease_set1::LeaseSet1;
use i2p_core::ls2::{LeaseSet2, MetaLeaseSet2};
use i2p_core::RouterInfo;

use crate::floodfill;
use crate::{LeaseSetEntry, NetDb};

/// The manner in which a NetDB Explorer query was interpreted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetDbQueryKind {
    /// Sixty-four hexadecimal characters, read as a RouterHash, a router public key,
    /// or a destination (lease-set) hash.
    HexKey,
    /// A `{52 chars}.b32.i2p` destination name, the plain spoken form of an address.
    Destination,
    /// A `{52+ chars}.b33.i2p` blinded name, carrying an encrypted lease set.
    Encrypted,
}

impl NetDbQueryKind {
    /// The stable JSON token (`"hex"`, `"b32"`, `"b33"`).
    pub fn as_str(self) -> &'static str {
        match self {
            NetDbQueryKind::HexKey => "hex",
            NetDbQueryKind::Destination => "b32",
            NetDbQueryKind::Encrypted => "b33",
        }
    }
}

/// A NetDB Explorer query, already parsed into its recognizable shape.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetDbQuery {
    /// 32 raw bytes given as hex: a RouterHash, a router public key, or a lease-set
    /// destination hash.
    Hex([u8; 32]),
    /// A plain b32 destination name, carrying the destination's IdentHash.
    Destination([u8; 32]),
    /// A b33 name together with today's NetDB store hash of its ELS2.
    Encrypted {
        /// The original destination key decoded from the b33 address.
        key: BlindedPublicKey,
        /// `key.store_hash(today)`: the NetDB key under which the ELS2 is stored.
        store_hash: [u8; 32],
    },
}

/// Parse a NetDB Explorer query without touching the database.
///
/// Returns `None` when the text is neither 64 hex characters nor a base32 name;
/// the console maps that to `400 Bad Request`, while a valid but missing key is a
/// `404` from [`NetDb::inspect_entry`].
pub fn parse_inspect_query(query: &str) -> Option<NetDbQuery> {
    let query = query.trim();
    if query.is_empty() {
        return None;
    }
    if query.len() == 64 && query.bytes().all(|b| b.is_ascii_hexdigit()) {
        let bytes = hex::decode(query).ok()?;
        return Some(NetDbQuery::Hex(bytes.try_into().ok()?));
    }
    let lower = query.to_ascii_lowercase();
    // Strip the name suffix in either order -- `.b32.i2p` or `.b33.i2p`, and the bare
    // `.b32` or `.b33` forms. `.i2p` alone is accepted too, a b32 name being nothing
    // more than its base32 label.
    let bare = lower.strip_suffix(".i2p").unwrap_or(lower.as_str());
    let bare = bare
        .strip_suffix(".b32")
        .or_else(|| bare.strip_suffix(".b33"))
        .unwrap_or(bare);
    let bytes = base32_decode(bare).ok()?;
    if bytes.len() == 32 {
        return Some(NetDbQuery::Destination(bytes.try_into().ok()?));
    }
    // Anything longer carries the b33 header (flags, signature types and key); b33
    // names are commonly published with the `.b32.i2p` suffix, which is why the size,
    // not the suffix, decides the interpretation.
    let key = BlindedPublicKey::from_b33(&lower).ok()?;
    let store_hash = key.store_hash(&current_date_string()).ok()?;
    Some(NetDbQuery::Encrypted { key, store_hash })
}

/// A published transport address of a RouterInfo, as the network sees it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterAddressInspection {
    /// `NTCP2` or `SSU2`.
    pub transport: String,
    /// The published `host` option, `None` for an unpublished address.
    pub host: Option<String>,
    /// The published `port` option.
    pub port: Option<u16>,
    /// The address cost, lower being preferred.
    pub cost: u8,
    /// The address publication time in ms since epoch.
    pub date_ms: u64,
    /// Every published option, arranged in order of key.
    pub options: Vec<(String, String)>,
}

/// A structured RouterInfo view.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RouterInspection {
    /// The RouterHash, the NetDB key itself.
    pub hash: [u8; 32],
    /// The 32-byte X25519 encryption public key.
    pub public_key: [u8; 32],
    /// The raw `router.version` property.
    pub version: Option<String>,
    /// The raw `caps` property.
    pub caps: String,
    /// The RouterInfo publication timestamp in ms since epoch.
    pub published_ms: u64,
    /// Whether the caps contain `f` and so mark an eligible floodfill.
    pub floodfill: bool,
    /// Whether the caps carry a high-bandwidth class (`O`, `P` or `X`).
    pub high_bandwidth: bool,
    /// The published transport addresses.
    pub addresses: Vec<RouterAddressInspection>,
    /// Every published property, likewise in key order.
    pub properties: Vec<(String, String)>,
}

/// One tunnel, or lease, of a lease set.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LeaseInspection {
    /// The gateway RouterHash.
    pub gateway: [u8; 32],
    /// The tunnel ID at the gateway.
    pub tunnel_id: u32,
    /// The lease end in seconds since epoch.
    pub expires_secs: u64,
}

/// One entry of a MetaLeaseSet2, a pointer to another destination.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MetaTargetInspection {
    /// The destination hash, or lease-set hash, the entry points at.
    pub hash: [u8; 32],
    /// The routing cost, lower being preferred.
    pub cost: u8,
    /// The entry expiration in seconds since epoch.
    pub expires_secs: u64,
    /// Whether the hash appears in the set's revocation list.
    pub revoked: bool,
}

/// A structured LeaseSet view covering store types 1, 3, 5 and 7.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LeaseSetInspection {
    /// The NetDB store type (1 LS1, 3 LS2, 5 ELS2, 7 MetaLS2).
    pub store_type: u8,
    /// The display name of the store type.
    pub kind: &'static str,
    /// The destination IdentHash (LS1, LS2 or MetaLS2), `None` for an ELS2, whose key
    /// is blinded.
    pub destination: Option<[u8; 32]>,
    /// The publication time in seconds since epoch, `None` for LS1, which has none.
    pub published_secs: Option<u64>,
    /// The expiration in seconds since epoch.
    pub expires_secs: u64,
    /// Whether the set uses offline (transient) signing keys.
    pub offline_keys: bool,
    /// The tunnel list, present for LS1 and LS2 only.
    pub leases: Vec<LeaseInspection>,
    /// The MetaLeaseSet2 entries.
    pub meta_targets: Vec<MetaTargetInspection>,
    /// For an ELS2 read through a b33 query, whether per-client authorization is
    /// advertised; `None` when the query carried no b33 key (a raw store-hash
    /// lookup).
    pub client_auth: Option<bool>,
    /// The decrypted inner set, shown for an ELS2 without client authorization.
    pub inner: Option<Box<LeaseSetInspection>>,
    /// The reason the inner set could not be shown.
    pub inner_error: Option<String>,
    /// A parse failure of the stored value.
    pub error: Option<String>,
}

/// One floodfill together with its Kademlia distance to the inspected key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FloodfillDistance {
    /// The floodfill RouterHash.
    pub hash: [u8; 32],
    /// The XOR distance over today's daily routing key.
    pub distance: [u8; 32],
    /// The leading zero bits of the distance, equal to the shared prefix length, in
    /// 0..=256.
    pub shared_prefix_bits: u16,
}

/// Everything the NetDB Explorer reports about one key, gathered for display.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetDbEntryInspection {
    /// How the query was interpreted before the lookup began.
    pub query_kind: NetDbQueryKind,
    /// The NetDB key the entry lives under: a RouterHash, a destination hash, or
    /// today's ELS2 store hash.
    pub key: [u8; 32],
    /// The RouterInfo details, present when the key holds a router.
    pub router: Option<RouterInspection>,
    /// The lease-set details, present when the key holds a lease set.
    pub leaseset: Option<LeaseSetInspection>,
    /// For a b33 query whose ELS2 decrypts to a standard inner set, the destination
    /// hash the name resolves to.
    pub resolved_destination: Option<[u8; 32]>,
    /// Whether that inner LS2 is already cached in the NetDB, so that the name is
    /// ready for the send path.
    pub inner_cached: Option<bool>,
    /// Eligible floodfills nearest to the key, nearest first.
    pub closest_floodfills: Vec<FloodfillDistance>,
}

impl NetDb {
    /// Inspect the entry a NetDB Explorer query points.
    ///
    /// Read-only and best-effort: `None` means the query is unparsable or nothing is
    /// stored under the resolved key.
    pub async fn inspect_entry(&self, query: &str) -> Option<NetDbEntryInspection> {
        let parsed = parse_inspect_query(query)?;
        let now_ms = now_ms();
        let (key, router, leaseset) = {
            let store = self.inner.read().await;
            match &parsed {
                NetDbQuery::Hex(hash) => {
                    let mut key = *hash;
                    let mut router = store.get_decoded(&key);
                    if router.is_none() {
                        // A 64-hex key may also be a router's encryption public key, which lives in the
                        // search index and is never an identifier.
                        if let Some(resolved_hash) = store.resolve_pubkey_for_search(hash) {
                            key = resolved_hash;
                            router = store.get_decoded(&resolved_hash);
                        }
                    }
                    let leaseset = store
                        .leasesets
                        .get(&key)
                        .filter(|e| e.expires_ms > now_ms)
                        .cloned();
                    (key, router, leaseset)
                }
                NetDbQuery::Destination(hash) => (
                    *hash,
                    None,
                    store
                        .leasesets
                        .get(hash)
                        .filter(|e| e.expires_ms > now_ms)
                        .cloned(),
                ),
                NetDbQuery::Encrypted { store_hash, .. } => (
                    *store_hash,
                    None,
                    store
                        .leasesets
                        .get(store_hash)
                        .filter(|e| e.expires_ms > now_ms)
                        .cloned(),
                ),
            }
        };
        if router.is_none() && leaseset.is_none() {
            return None;
        }
        let b33 = match &parsed {
            NetDbQuery::Encrypted { key, .. } => Some(key),
            _ => None,
        };
        let router = router.map(|ri| inspect_router(&ri));
        let leaseset = leaseset.map(|entry| inspect_leaseset(&entry, b33));
        let resolved_destination = leaseset
            .as_ref()
            .filter(|ls| ls.store_type == 5)
            .and_then(|ls| ls.inner.as_ref())
            .and_then(|inner| inner.destination);
        let inner_cached = match resolved_destination {
            Some(destination) => Some(
                self.inner
                    .read()
                    .await
                    .leasesets
                    .contains_key(&destination),
            ),
            None => None,
        };
        let closest_floodfills = self.closest_floodfills_to(&key, 4).await;
        Some(NetDbEntryInspection {
            query_kind: match parsed {
                NetDbQuery::Hex(_) => NetDbQueryKind::HexKey,
                NetDbQuery::Destination(_) => NetDbQueryKind::Destination,
                NetDbQuery::Encrypted { .. } => NetDbQueryKind::Encrypted,
            },
            key,
            router,
            leaseset,
            resolved_destination,
            inner_cached,
            closest_floodfills,
        })
    }

    /// `count` eligible floodfills together with their XOR distance to `target`'s
    /// daily routing key, the same metric floodfill selection uses.
    async fn closest_floodfills_to(&self, target: &[u8; 32], count: usize) -> Vec<FloodfillDistance> {
        let routing_key = floodfill::daily_routing_key(target);
        let hashes = self.floodfill_hashes().await;
        floodfill::find_closest(&routing_key, &hashes, count)
            .into_iter()
            .map(|hash| {
                let distance = floodfill::xor_distance(&routing_key, &hash);
                FloodfillDistance {
                    hash,
                    distance,
                    shared_prefix_bits: leading_zero_bits(&distance),
                }
            })
            .collect()
    }
}

/// The number of leading zero bits of a 32-byte big-endian value, equal to the
/// Kademlia shared-prefix length with the routing key.
fn leading_zero_bits(bytes: &[u8; 32]) -> u16 {
    let mut bits = 0u16;
    for b in bytes {
        if *b == 0 {
            bits += 8;
        } else {
            return bits + b.leading_zeros() as u16;
        }
    }
    bits
}

fn now_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn inspect_router(ri: &RouterInfo) -> RouterInspection {
    let mut properties: Vec<(String, String)> = ri
        .properties
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    properties.sort();
    RouterInspection {
        hash: *ri.identity.ident_hash(),
        public_key: *ri.identity.public_key(),
        version: ri.properties.get("router.version").cloned(),
        caps: ri.capabilities(),
        published_ms: ri.timestamp,
        floodfill: ri.is_floodfill(),
        high_bandwidth: ri.is_high_bandwidth(),
        addresses: ri
            .addresses
            .iter()
            .map(|a| {
                let mut options: Vec<(String, String)> = a
                    .options
                    .iter()
                    .map(|(k, v)| (k.clone(), v.clone()))
                    .collect();
                options.sort();
                RouterAddressInspection {
                    transport: a.transport.to_string(),
                    host: a.host().map(str::to_string),
                    port: a.port(),
                    cost: a.cost,
                    date_ms: a.date,
                    options,
                }
            })
            .collect(),
        properties,
    }
}

fn leaseset_kind(store_type: u8) -> &'static str {
    match store_type {
        1 => "LS1",
        3 => "LS2",
        5 => "ELS2",
        7 => "MetaLS2",
        _ => "unknown",
    }
}

fn blank_leaseset(store_type: u8, expires_secs: u64) -> LeaseSetInspection {
    LeaseSetInspection {
        store_type,
        kind: leaseset_kind(store_type),
        destination: None,
        published_secs: None,
        expires_secs,
        offline_keys: false,
        leases: Vec::new(),
        meta_targets: Vec::new(),
        client_auth: None,
        inner: None,
        inner_error: None,
        error: None,
    }
}

fn inspect_leaseset(entry: &LeaseSetEntry, b33: Option<&BlindedPublicKey>) -> LeaseSetInspection {
    let mut out = blank_leaseset(entry.store_type, entry.expires_ms / 1000);
    match entry.store_type {
        1 => match LeaseSet1::parse_and_verify(&entry.value) {
            Ok(ls) => {
                out.destination = Some(*ls.destination.ident_hash());
                out.expires_secs = ls.expiration_ms() / 1000;
                out.leases = ls
                    .leases
                    .iter()
                    .map(|l| LeaseInspection {
                        gateway: l.gateway,
                        tunnel_id: l.tunnel_id,
                        expires_secs: l.end_date_ms / 1000,
                    })
                    .collect();
            }
            Err(e) => out.error = Some(e.to_string()),
        },
        3 => match LeaseSet2::parse(&entry.value) {
            Ok(ls) => fill_ls2(&mut out, &ls),
            Err(e) => out.error = Some(e.to_string()),
        },
        5 => match EncryptedLeaseSet2::parse(&entry.value) {
            Ok(els2) => {
                out.published_secs = Some(els2.published_secs as u64);
                out.expires_secs = els2.expiration_secs();
                out.offline_keys = els2.has_offline_keys();
                match b33 {
                    Some(key) => {
                        out.client_auth = Some(key.client_auth);
                        match els2.decrypt(key, None) {
                            Ok(InnerLeaseSet::Standard(ls2)) => {
                                let mut inner = blank_leaseset(3, ls2.expiration_secs());
                                fill_ls2(&mut inner, &ls2);
                                out.inner = Some(Box::new(inner));
                            }
                            Ok(InnerLeaseSet::Meta(meta)) => {
                                let mut inner = blank_leaseset(7, meta.expiration_secs());
                                fill_meta(&mut inner, &meta);
                                out.inner = Some(Box::new(inner));
                            }
                            Err(e) => out.inner_error = Some(e.to_string()),
                        }
                    }
                    // A raw store-hash lookup has no b33 key, and the blinder cannot be derived from
                    // the ELS2 alone.
                    None => {
                        out.inner_error =
                            Some("encrypted lease set needs a b33 query to decrypt".to_string());
                    }
                }
            }
            Err(e) => out.error = Some(e.to_string()),
        },
        7 => match MetaLeaseSet2::parse(&entry.value) {
            Ok(meta) => fill_meta(&mut out, &meta),
            Err(e) => out.error = Some(e.to_string()),
        },
        other => out.error = Some(format!("unsupported NetDB store type {other}")),
    }
    out
}

fn fill_ls2(out: &mut LeaseSetInspection, ls: &LeaseSet2) {
    out.destination = Some(*ls.destination.ident_hash());
    out.published_secs = Some(ls.published_secs as u64);
    out.expires_secs = ls.expiration_secs();
    out.offline_keys = ls.has_offline_keys();
    out.leases = ls
        .leases
        .iter()
        .map(|l| LeaseInspection {
            gateway: l.gateway,
            tunnel_id: l.tunnel_id,
            expires_secs: l.end_secs as u64,
        })
        .collect();
}

fn fill_meta(out: &mut LeaseSetInspection, meta: &MetaLeaseSet2) {
    out.destination = Some(*meta.destination.ident_hash());
    out.published_secs = Some(meta.published_secs as u64);
    out.expires_secs = meta.expiration_secs();
    out.offline_keys = meta.has_offline_keys();
    out.meta_targets = meta
        .entries
        .iter()
        .map(|e| MetaTargetInspection {
            hash: e.hash,
            cost: e.cost,
            expires_secs: e.expires_secs as u64,
            revoked: meta.revocations.contains(&e.hash),
        })
        .collect();
}

#[cfg(test)]
mod tests;
