//! Client-side resolution of b33 names, the addresses that carry an encrypted
//! lease set.
//!
//! A `.b32.i2p` host name carrying a b33 blob is resolved according to the
//! published protocol rule, in a manner at once patient and exact:
//!
//! 1. the name is decoded to a [`BlindedPublicKey`], the daily key,
//! 2. the directory store hash, `SHA256(sigtype || blinded key)`, is
//!    computed for **today's** date and asked of the floodfills,
//! 3. the EncryptedLeaseSet2 is verified and decrypted with the b33
//!    blinder,
//! 4. the inner standard LS2 is injected into the NetDB under the **inner
//!    destination hash**, where every existing send path then finds it as
//!    usual.
//!
//! The SAM, I2CP, BOB and HTTP bridges reach this module through their
//! synchronous lookup callbacks ([`B33Resolver::resolve_cached`]): a name
//! already resolved returns its inner hash while that inner lease set is
//! still in the NetDB, while a stale alias is dropped and the ELS2 fetched
//! anew; a miss starts the background resolution (NetDB check, lookup and
//! decryption) and answers `None`, leaving callers to wait for the
//! resolver's wake-up notification
//! ([`i2p_client::host_resolve_notify`]) or to retry a few seconds later.
//!
//! Client authorization, whether DH or PSK, is read from
//! `<data_dir>/b33_auth.json`, in the form `{ "<b33 name>": "<key b64>" }` or
//! `{ "<b33 name>": { "type": "dh"|"psk", "key": "<key b64>" } }`; the key
//! is the 32-byte X25519 client private key for DH or the pre-shared key
//! for PSK, written in I2P base64 or standard base64.
//!
//! A decrypted **meta** inner lease set carries no leases of its own: the
//! resolver chooses the valid, non-revoked, lowest-cost entry, fetches that
//! sub-destination's lease set and records the alias once that set is
//! stored, so that the send paths treat the name as pointing at the
//! sub-destination.

use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex as StdMutex};
use std::time::Duration;

use anyhow::{anyhow, Result};
use i2p_core::blinding::{date_string, BlindedPublicKey};
use i2p_core::els2::{EncryptedLeaseSet2, InnerLeaseSet};
use i2p_i2np::msg::{STORE_TYPE_ENCRYPTED_LEASESET2, STORE_TYPE_STANDARD_LEASESET2};
use i2p_netdb::NetDb;
use tokio::sync::Notify;
use tracing::{debug, info, warn};

use crate::context::RouterContext;
use crate::tunnel::TunnelManager;

/// The pause between NetDB re-checks while a b33 lookup remains outstanding.
const POLL_INTERVAL: Duration = Duration::from_secs(5);
/// The number of NetDB re-checks granted before the resolution is abandoned, some 60 s in all.
const POLL_ATTEMPTS: usize = 12;
/// The maximum number of lookup rounds when the immediate send count is zero,
/// with no session and no tunnel yet: the dial-on-demand queue holds the
/// message, but a later round still covers a peer that never answers the dial.
/// It is how many times one resolution may advance the walk to the next
/// floodfill.
///
/// The value was once 3, and the loop also stopped at the first round that
/// sent anything, so an ELS2 resolution cost a single burst of three lookups,
/// as measured on 2026-11-27; six rounds now use the 60 s poll window in the
/// way the plain path does, while the hop pacing inside `request_lease_set`
/// still bounds the rate.
const MAX_LOOKUP_ROUNDS: u32 = 6;
/// The name of the client authorization keys file within the data directory.
pub const B33_AUTH_FILE: &str = "b33_auth.json";

/// What the decryption of an encrypted lease set has yielded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DecryptedEls2 {
    /// An inner standard lease set, held as
    /// `(inner destination hash, serialized LS2 including its signature)`; the
    /// send paths use the hash directly.
    Standard([u8; 32], Vec<u8>),
    /// An inner meta lease set, reduced to the hash of the chosen
    /// sub-destination; that destination's own lease set must be fetched
    /// separately, after which the name resolves to it.
    MetaSub([u8; 32]),
}

/// Decrypts an encrypted lease set, a store type 5 value without its store
/// type byte, with the b33 address blinder and `secret`, which is the DH
/// client private key or the PSK when the lease set demands authorization.
///
/// For a meta inner, the valid, non-revoked, lowest-cost entry is chosen
/// deterministically, ties falling to the lowest hash; publishing-side load
/// balancing is expected to be encoded in the entries and their costs.
pub fn decrypt_els2_value(
    key: &BlindedPublicKey,
    value: &[u8],
    now_secs: u64,
    secret: Option<&[u8]>,
) -> Result<DecryptedEls2> {
    let els2 = EncryptedLeaseSet2::parse_and_verify_at(value, now_secs)?;
    match els2.decrypt(key, secret)? {
        InnerLeaseSet::Standard(ls2) => {
            let hash = *ls2.destination.ident_hash();
            Ok(DecryptedEls2::Standard(hash, ls2.serialize()?))
        }
        InnerLeaseSet::Meta(meta) => {
            let chosen = meta
                .pick_target(now_secs)
                .ok_or_else(|| anyhow!("meta inner lease set has no valid entries"))?;
            Ok(DecryptedEls2::MetaSub(chosen))
        }
    }
}

/// Client authorization credentials for encrypted lease sets, keyed by the
/// normalized b33 name, its suffix stripped and its letters lowered.
#[derive(Default)]
struct AuthStore {
    map: HashMap<String, Vec<u8>>,
}

impl AuthStore {
    fn normalize(name: &str) -> String {
        // The name is lowered first, since the suffix may arrive written as ".I2P".
        let lower = name.trim().to_ascii_lowercase();
        match lower.strip_suffix(".i2p") {
            Some(stripped) => stripped.to_string(),
            None => lower,
        }
    }

    fn get(&self, name: &str) -> Option<Vec<u8>> {
        self.map.get(&Self::normalize(name)).cloned()
    }

    fn insert(&mut self, name: &str, key: Vec<u8>) {
        self.map.insert(Self::normalize(name), key);
    }

    /// Loads `b33_auth.json`; a missing file, which is the common case, yields
    /// an empty store, and malformed entries are skipped with a warning.
    fn load(path: &std::path::Path) -> Self {
        let mut store = Self::default();
        let Ok(text) = std::fs::read_to_string(path) else {
            return store;
        };
        let Ok(json) = serde_json::from_str::<serde_json::Value>(&text) else {
            warn!(path = %path.display(), "b33: invalid b33_auth.json");
            return store;
        };
        let Some(obj) = json.as_object() else {
            warn!(path = %path.display(), "b33: b33_auth.json is not an object");
            return store;
        };
        for (name, value) in obj {
            let key_b64 = match value {
                serde_json::Value::String(s) => Some(s.as_str()),
                serde_json::Value::Object(o) => o.get("key").and_then(|v| v.as_str()),
                _ => None,
            };
            let Some(key_b64) = key_b64 else {
                warn!(name, "b33: entry without a key in b33_auth.json");
                continue;
            };
            match decode_client_key(key_b64) {
                Some(key) => store.insert(name, key),
                None => warn!(name, "b33: bad client key in b33_auth.json"),
            }
        }
        store
    }
}

/// Decodes a 32-byte client key from I2P base64, falling back to standard
/// base64, since tooling in the wild emits both forms.
fn decode_client_key(text: &str) -> Option<Vec<u8>> {
    let key = i2p_core::i2p_base64::decode(text).ok().or_else(|| {
        use base64::Engine;
        base64::engine::general_purpose::STANDARD
            .decode(text.trim())
            .ok()
    })?;
    (key.len() == 32).then_some(key)
}

/// The daily blinded key and client-auth secret of a resolved ELS2 target,
/// which is exactly what a refresh needs to fetch and decrypt the encrypted
/// lease set once more.
#[derive(Clone)]
struct BlindedTarget {
    key: BlindedPublicKey,
    secret: Option<Vec<u8>>,
}

/// Resolves `.b32.i2p` (b33) addresses to their target destination hash and
/// makes the decrypted inner lease set available to the send paths by
/// storing it in the NetDB under that hash for a standard inner, or by
/// fetching the chosen sub-destination's lease set for a meta inner.
pub struct B33Resolver {
    netdb: NetDb,
    ctx: RouterContext,
    tunnels: TunnelManager,
    /// Maps each daily store hash to the destination hash it resolves to, so
    /// that a new publication date resolves afresh.
    aliases: StdMutex<HashMap<[u8; 32], [u8; 32]>>,
    /// Maps each inner destination hash to its daily blinded key and client auth
    /// secret. The inner LS2 of an ELS2 site lives some 10 minutes while the name
    /// alias lives all day, so a refresh has to re-fetch and re-decrypt the set at
    /// the **daily store hash**; asking for the inner hash in the open can never
    /// succeed and would reveal the hidden destination.
    inner_to_b33: StdMutex<HashMap<[u8; 32], BlindedTarget>>,
    /// Store hashes whose background resolution is in flight, kept for
    /// deduplication.
    inflight: StdMutex<HashSet<[u8; 32]>>,
    /// Client authorization keys from `b33_auth.json`, indexed by normalized
    /// name.
    auth: StdMutex<AuthStore>,
    /// Broadcast once a name resolves to a destination hash, and shared with the
    /// bridges' host-resolution waiters (`i2p_client::host_resolve_notify`), which
    /// once polled at a fixed step.
    resolved_notify: Arc<Notify>,
    runtime: tokio::runtime::Handle,
}

impl B33Resolver {
    /// Creates a resolver, loading the client authorization keys from
    /// `<data_dir>/b33_auth.json`; it must be called from within a Tokio runtime,
    /// since the background lookups are spawned on that runtime.
    pub fn new(netdb: NetDb, ctx: RouterContext, tunnels: TunnelManager) -> Arc<Self> {
        let auth_path = ctx.config().data_dir.join(B33_AUTH_FILE);
        let auth = AuthStore::load(&auth_path);
        if !auth.map.is_empty() {
            info!(count = auth.map.len(), path = %auth_path.display(), "b33: client authorization keys loaded");
        }
        Arc::new(Self {
            netdb,
            ctx,
            tunnels,
            aliases: StdMutex::new(HashMap::new()),
            inner_to_b33: StdMutex::new(HashMap::new()),
            inflight: StdMutex::new(HashSet::new()),
            auth: StdMutex::new(auth),
            resolved_notify: i2p_client::host_resolve_notify(),
            runtime: tokio::runtime::Handle::current(),
        })
    }

    /// Replaces the client authorization keys, for tests or console reloads:
    /// 32-byte DH private keys or PSKs, one per b33 name.
    #[allow(dead_code)] // Kept.
    pub fn set_auth_entries(&self, entries: impl IntoIterator<Item = (String, Vec<u8>)>) {
        let mut store = self.auth.lock().unwrap_or_else(|e| e.into_inner());
        *store = AuthStore::default();
        for (name, key) in entries {
            store.insert(&name, key);
        }
    }

    /// The client authorization key configured for `name`, when one exists.
    fn secret_for(&self, name: &str) -> Option<Vec<u8>> {
        self.auth
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(name)
    }

    /// The fast path for synchronous bridge lookups: it resolves `name`, with or
    /// without the `.b32.i2p` suffix, to the target destination hash when that
    /// hash is already known or its lease set already stored in the NetDB;
    /// otherwise a background lookup is started and `None` is returned.
    pub fn resolve_cached(self: &Arc<Self>, name: &str) -> Option<[u8; 32]> {
        let key = BlindedPublicKey::from_b33(name).ok()?;
        let now = crate::dest::now_secs();
        let date = date_string(now);
        let store_hash = key.store_hash(&date).ok()?;
        let secret = self.secret_for(name);

        // The lookup is bound to a variable first, because the temporary mutex
        // guard of an `if let` scrutinee lives for the whole body and that body
        // locks the same map again to drop the stale alias, which would deadlock
        // against itself.
        let aliased = self
            .aliases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&store_hash)
            .copied();
        if let Some(inner) = aliased {
            // The alias is keyed by the daily store hash and lived all day, while
            // the inner LS2 it points at expires after roughly 10 minutes; serving
            // a dead alias made every later send ask the floodfills for the inner
            // hash in the open.
            if self.netdb.try_get_leaseset(&inner).is_some() {
                return Some(inner);
            }
            self.aliases
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&store_hash);
            debug!(
                name,
                inner = %hex::encode(inner),
                "b33: cached alias outlived its lease set; resolving again"
            );
            // The ELS2 is fetched and decrypted anew at the blinded store hash
            // while the caller waits for the fresh inner lease set; the refresh is
            // forced, because the copy in the NetDB is the one that just proved
            // dead, so the floodfills must be asked.
            self.kick(key, store_hash, secret, true);
            return None;
        }

        // A best-effort synchronous read of the NetDB, since the store may already
        // be present, whether from a previous attempt's lookup reply or from a
        // floodfill pushing it.
        match self.netdb.try_get_leaseset(&store_hash) {
            Some((STORE_TYPE_ENCRYPTED_LEASESET2, value)) => {
                match decrypt_els2_value(&key, &value, now, secret.as_deref()) {
                    Ok(DecryptedEls2::Standard(inner_hash, ls2_bytes)) => {
                        self.install(&key, store_hash, inner_hash, secret, ls2_bytes);
                        Some(inner_hash)
                    }
                    Ok(DecryptedEls2::MetaSub(sub_hash)) => {
                        // The sub lease set is what the send paths need, so if it is already stored
                        // the name resolves right away and otherwise a background fetch begins.
                        if self.netdb.try_get_leaseset(&sub_hash).is_some() {
                            self.alias(
                                &key,
                                store_hash,
                                sub_hash,
                                secret.as_deref(),
                                "meta sub-destination",
                            );
                            Some(sub_hash)
                        } else {
                            self.kick_sub_ls2(key, store_hash, sub_hash, secret);
                            None
                        }
                    }
                    Err(e) => {
                        debug!(name, error = %e, "b33: stored lease set does not decrypt");
                        None
                    }
                }
            }
            Some((store_type, _)) => {
                debug!(
                    name,
                    store_type, "b33: unexpected store type at the b33 key"
                );
                None
            }
            None => {
                self.kick(key, store_hash, secret, false);
                None
            }
        }
    }

    /// Records the alias and makes sure the inner LS2 is in the NetDB, taking the
    /// synchronous fast path first and leaving a contended lock to finish the
    /// store in the background.
    fn install(
        self: &Arc<Self>,
        key: &BlindedPublicKey,
        store_hash: [u8; 32],
        inner_hash: [u8; 32],
        secret: Option<Vec<u8>>,
        ls2_bytes: Vec<u8>,
    ) {
        let netdb = self.netdb.clone();
        // The inner set of an encrypted service is decrypted here under its own key
        // and was therefore never published as such, so serving it from a floodfill
        // answer would strip away the ELS2 protection.
        if netdb
            .try_store_private_leaseset(inner_hash, STORE_TYPE_STANDARD_LEASESET2, ls2_bytes.clone())
            .is_some_and(|outcome| outcome.is_valid())
        {
            self.alias(
                key,
                store_hash,
                inner_hash,
                secret.as_deref(),
                "inner destination",
            );
            self.ctx.notify_leaseset_stored(&inner_hash, &ls2_bytes);
            return;
        }
        // Either the lock was contended or the decrypted set was already too old to
        // store; the alias is recorded only once the store has gone through,
        // because an alias without a live lease set is exactly the dead entry that
        // `resolve_cached` exists to drop.
        let me = Arc::clone(self);
        let key = key.clone();
        self.runtime.spawn(async move {
            if netdb
                .store_private_leaseset(
                    inner_hash,
                    STORE_TYPE_STANDARD_LEASESET2,
                    ls2_bytes.clone(),
                )
                .await
                .is_valid()
            {
                me.alias(
                    &key,
                    store_hash,
                    inner_hash,
                    secret.as_deref(),
                    "inner destination",
                );
                me.ctx.notify_leaseset_stored(&inner_hash, &ls2_bytes);
            } else {
                warn!(
                    store = %hex::encode(store_hash),
                    inner = %hex::encode(inner_hash),
                    "b33: decrypted inner lease set is not storable (expired?); not aliasing it"
                );
            }
        });
    }

    /// Records the name to destination alias, indexes the reverse direction and
    /// logs the resolution.
    fn alias(
        &self,
        key: &BlindedPublicKey,
        store_hash: [u8; 32],
        target_hash: [u8; 32],
        secret: Option<&[u8]>,
        what: &str,
    ) {
        self.aliases
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(store_hash, target_hash);
        self.inner_to_b33
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(
                target_hash,
                BlindedTarget {
                    key: key.clone(),
                    secret: secret.map(<[u8]>::to_vec),
                },
            );
        info!(
            store = %hex::encode(store_hash),
            target = %hex::encode(target_hash),
            what,
            "b33: resolved .b32.i2p name"
        );
        // The alias is set only after the inner lease set has been stored, so a
        // streaming SYN parked behind this destination's lookup can go out now.
        self.ctx.notify_leaseset_arrived(&target_hash);
        // The bridges waiting for this name are woken, where once they polled the
        // lookup callback at a fixed step.
        self.resolved_notify.notify_waiters();
    }

    /// Refreshes the encrypted lease set behind `target` when `target` is a b33
    /// inner destination, whether a standard inner or a meta sub-destination.
    ///
    /// Returns `true` when a refresh was kicked, that is, when a plain lease-set
    /// lookup for `target` can only miss and would leak the inner hash to the
    /// floodfills.
    pub fn refresh_if_blinded(self: &Arc<Self>, target: &[u8; 32]) -> bool {
        let entry = self
            .inner_to_b33
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(target)
            .cloned();
        let Some(entry) = entry else {
            return false;
        };
        // The daily store hash is used, not the hash under which the name was
        // resolved, because after midnight the ELS2 lives at a new blinded key.
        let Ok(store_hash) = entry.key.store_hash(&date_string(crate::dest::now_secs())) else {
            return false;
        };
        // The refresh is forced, since the whole point of this proactive pass is
        // that the copy already in the NetDB is old, so the resolution must ask the
        // floodfills rather than decrypt that copy again.
        self.kick(entry.key, store_hash, entry.secret, true);
        true
    }

    /// Starts the background ELS2 resolution once per store hash.
    ///
    /// `force` skips the stored copy on the first pass, because a proactive refresh
    /// or a dead alias must produce a network lookup rather than another decrypt of
    /// the same stale ELS2.
    fn kick(
        self: &Arc<Self>,
        key: BlindedPublicKey,
        store_hash: [u8; 32],
        secret: Option<Vec<u8>>,
        force: bool,
    ) {
        if !self
            .inflight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(store_hash)
        {
            return;
        }
        let me = Arc::clone(self);
        self.runtime.spawn(async move {
            me.resolve_background(key, store_hash, secret, force).await;
            me.inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&store_hash);
        });
    }

    /// Ensures that the chosen meta sub-destination's lease set arrives and then
    /// aliases the name to it, in the background and deduplicated per store
    /// hash.
    fn kick_sub_ls2(
        self: &Arc<Self>,
        key: BlindedPublicKey,
        store_hash: [u8; 32],
        sub_hash: [u8; 32],
        secret: Option<Vec<u8>>,
    ) {
        if !self
            .inflight
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(store_hash)
        {
            return;
        }
        let me = Arc::clone(self);
        self.runtime.spawn(async move {
            if me.await_sub_ls2(sub_hash).await {
                me.alias(
                    &key,
                    store_hash,
                    sub_hash,
                    secret.as_deref(),
                    "meta sub-destination",
                );
            }
            me.inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&store_hash);
        });
    }

    /// Polls for the sub lease set, asking the floodfills while it is missing,
    /// and returns whether it arrived.
    async fn await_sub_ls2(&self, sub_hash: [u8; 32]) -> bool {
        let mut lookup_rounds = 0u32;
        for _ in 0..POLL_ATTEMPTS {
            // The waiter registers for the next store *before* checking the table, so a
            // reply that lands between the check and the wait still wakes it, since
            // `notify_waiters` wakes only those already registered.
            let notified = self.netdb.leaseset_notify().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.netdb.get_leaseset(&sub_hash).await.is_some() {
                return true;
            }
            if lookup_rounds < MAX_LOOKUP_ROUNDS {
                let mut sent = crate::dest::request_lease_set(
                    &self.ctx,
                    &self.tunnels,
                    &self.netdb,
                    &sub_hash,
                    None,
                )
                .await;
                if sent == 0 {
                    // This shares the blind spot of `resolve_background`: a round that reaches
                    // no floodfill must not consume the budget.
                    sent = crate::dest::request_lease_set_now(
                        &self.ctx,
                        &self.tunnels,
                        &self.netdb,
                        &sub_hash,
                        None,
                    )
                    .await;
                }
                debug!(sent, sub = %hex::encode(sub_hash), "b33: meta sub lease set lookup sent");
                lookup_rounds += 1;
            }
            // The wait wakes on the store instead of always sleeping out the tick,
            // which added up to 5 s of extra TTFB per round.
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep(POLL_INTERVAL) => {}
            }
        }
        warn!(
            sub = %hex::encode(sub_hash),
            "b33: meta sub lease set did not arrive; retry the name to look up again"
        );
        false
    }

    /// Checks the NetDB, performs a lookup and polls until the encrypted lease
    /// set arrives.
    ///
    /// `force` skips the stored copy on the first pass, because a proactive refresh
    /// or an alias whose inner lease set has died must send a lookup rather than
    /// re-decrypt the same stale ELS2.
    async fn resolve_background(
        &self,
        key: BlindedPublicKey,
        store_hash: [u8; 32],
        secret: Option<Vec<u8>>,
        force: bool,
    ) {
        let mut lookup_rounds = 0u32;
        // The copy a forced refresh starts against is the one it considers stale,
        // and `leaseset_notify` wakes on any store in the NetDB, so the same
        // publication resurfacing, whether from a foreign store or from the
        // floodfill re-sending the identical set, must not end the resolution; only
        // a different value counts as the answer.
        let stale_outer: Option<Vec<u8>> = if force {
            self.netdb
                .get_leaseset(&store_hash)
                .await
                .map(|(_, value)| value)
        } else {
            None
        };
        let mut trust_cached = !force;
        for _ in 0..POLL_ATTEMPTS {
            // The waiter registers for the next store *before* checking the table,
            // because the reply often lands while a lookup round is in flight and a
            // notification missed here costs the whole poll interval.
            let notified = self.netdb.leaseset_notify().notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if trust_cached {
                match self.netdb.get_leaseset(&store_hash).await {
                    Some((STORE_TYPE_ENCRYPTED_LEASESET2, value))
                        if stale_outer.as_deref() != Some(value.as_slice()) =>
                    {
                        match decrypt_els2_value(
                            &key,
                            &value,
                            crate::dest::now_secs(),
                            secret.as_deref(),
                        ) {
                            Ok(DecryptedEls2::Standard(inner_hash, ls2_bytes)) => {
                                if self
                                    .netdb
                                    .store_private_leaseset(
                                        inner_hash,
                                        STORE_TYPE_STANDARD_LEASESET2,
                                        ls2_bytes,
                                    )
                                    .await
                                    .is_valid()
                                {
                                    self.alias(
                                        &key,
                                        store_hash,
                                        inner_hash,
                                        secret.as_deref(),
                                        "inner destination",
                                    );
                                    return;
                                }
                                warn!(
                                    store = %hex::encode(store_hash),
                                    inner = %hex::encode(inner_hash),
                                    "b33: decrypted inner lease set is not storable (expired?); dropping the dead outer copy"
                                );
                                // The outer ELS2 header often outlives the last
                                // inner lease by a minute, and keeping it makes
                                // this and every later resolution decrypt the same
                                // expired inner rather than ask the floodfills.
                                self.netdb.remove_leaseset(&store_hash).await;
                            }
                            Ok(DecryptedEls2::MetaSub(sub_hash)) => {
                                // The pointed-at lease set is fetched first, since the send paths need it
                                // rather than the lease-less meta set.
                                if self.await_sub_ls2(sub_hash).await {
                                    self.alias(
                                        &key,
                                        store_hash,
                                        sub_hash,
                                        secret.as_deref(),
                                        "meta sub-destination",
                                    );
                                }
                                return;
                            }
                            Err(e) => {
                                // Deterministic failures such as a wrong key or a failed authorization do
                                // not improve with retrying.
                                debug!(store = %hex::encode(store_hash), error = %e, "b33: decryption failed");
                                return;
                            }
                        }
                    }
                    // This is the exact publication the forced refresh started against, still
                    // stale, so the floodfills keep being asked.
                    Some((STORE_TYPE_ENCRYPTED_LEASESET2, _)) => {}
                    Some((store_type, _)) => {
                        debug!(store = %hex::encode(store_hash), store_type, "b33: unexpected store type");
                        return;
                    }
                    None => {}
                }
            }
            trust_cached = true;
            if lookup_rounds < MAX_LOOKUP_ROUNDS {
                let mut sent = crate::dest::request_lease_set(
                    &self.ctx,
                    &self.tunnels,
                    &self.netdb,
                    &store_hash,
                    None,
                )
                .await;
                if sent == 0 {
                    // Measured on live152 over 15 h, 701 of 1406 rounds reached
                    // **nobody**, the walk finding no path to a floodfill, and each
                    // of those burned one of the three rounds; that is how
                    // `stats.i2p` and `zzz.i2p` ended at 1.7 % and 8.7 % while the
                    // same code resolved `i2p-projekt.i2p` 45 % of the time. The
                    // request is therefore asked again the urgent way, since it may
                    // fall back to a direct reply, the only path that works while
                    // the tunnel-reply leg is dead.
                    sent = crate::dest::request_lease_set_now(
                        &self.ctx,
                        &self.tunnels,
                        &self.netdb,
                        &store_hash,
                        None,
                    )
                    .await;
                }
                info!(sent, store = %hex::encode(store_hash), "b33: encrypted lease set lookup sent");
                lookup_rounds += 1;
                // The walk keeps advancing while the store is missing. It once stopped at
                // the first round that managed to send anything (`lookup_confirmed = sent > 0`),
                // so one resolution attempt cost exactly **one burst of three lookups** and
                // then waited out the remaining ~55 s; as measured on 2026-11-27, even with
                // the direct-send leg in place the encrypted set still never arrived because
                // nothing else was asked. The plain lease-set path hops 4-8 times within the
                // same window, which is why plain destinations resolve and ELS2 ones do not.
            }
            // Again the wait wakes on the store rather than sleeping out the whole
            // tick, which could add up to 5 s of extra TTFB to each round.
            tokio::select! {
                _ = &mut notified => {}
                _ = tokio::time::sleep(POLL_INTERVAL) => {}
            }
        }
        warn!(
            store = %hex::encode(store_hash),
            "b33: no encrypted lease set arrived; giving up (retry the name to look up again)"
        );
    }
}

#[cfg(test)]
mod tests;
