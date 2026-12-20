//! Proposal 166: a host-aware, identity-isolated proxy multiplexer.
//!
//! The module resolves the "Shared Identity Problem" of I2P HTTP and SOCKS
//! proxies by giving each distinct visited I2P destination its own ephemeral
//! local destination (`publish_leaseset = false`), streaming stack, stream
//! gate, keep-alive pool, and lightweight `1 in / 1 out` tunnel pool with 3
//! hops by default, as Proposal 166 recommends. Clearnet traffic routed
//! through an outproxy receives a separate dedicated outproxy-only contextual
//! identity, so clearnet activity never shares a cryptographic `FROM`
//! destination with I2P hidden services. A reserve of pre-warmed spare
//! destinations is maintained ahead of demand, as Proposal 166 recommends, so
//! the first visit to a new site finds live tunnels waiting instead of paying
//! for a cold tunnel build. A bounded LRU cap (`max_identities`) together
//! with a periodic idle reaper evicts inactive identities that hold no open
//! streams and retires their tunnel pools, keeping memory use and tunnel
//! counts bounded.

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use i2p_client::destination::DestinationContext;
use i2p_client::http_proxy::{
    IdleStreamPool, ProxyIdentity, ProxyIdentityProvider, ProxyIsolationKey, StreamGate,
};
use i2p_core::destination::LocalDestination;
use tokio::sync::Mutex;
use tracing::{debug, info};

use crate::dest::{DestinationRegistry, HostedDestination};
use crate::tunnel::TunnelManager;
use crate::tunnel_pool::{TunnelPoolConfig, TunnelPoolManager};

/// The default ceiling on the number of concurrent host-isolated proxy
/// identities.
pub const DEFAULT_MAX_ISOLATED_IDENTITIES: usize = 24;

/// The default idle period, 15 minutes, after which an isolated identity with
/// no open streams is evicted and its tunnel pool retired.
pub const DEFAULT_ISOLATED_IDLE_TTL: Duration = Duration::from_secs(15 * 60);

/// A point-in-time view of Proposal 166 proxy isolation state for
/// `/api/bridges`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyIsolationSnapshot {
    pub enabled: bool,
    pub active_identities: usize,
    pub max_identities: usize,
    pub has_warm_spare: bool,
    pub total_created: u64,
    pub total_evicted: u64,
}

struct IsolatedSlot {
    dest_hash: [u8; 32],
    identity: ProxyIdentity,
    last_used: Instant,
}

/// The number of pre-warmed spare identities kept ahead of demand.
const WARM_SPARE_TARGET: usize = 2;

struct MultiplexerState {
    slots: HashMap<ProxyIsolationKey, IsolatedSlot>,
    spares: Vec<IsolatedSlot>,
}

/// The Proposal 166 multiplexer that owns the per-host ephemeral proxy
/// identities.
#[derive(Clone)]
pub struct ProxyIdentityMultiplexer {
    label_prefix: String,
    registry: DestinationRegistry,
    pools: TunnelPoolManager,
    tunnels: TunnelManager,
    pool_cfg: TunnelPoolConfig,
    max_identities: usize,
    idle_ttl: Duration,
    state: Arc<Mutex<MultiplexerState>>,
    total_created: Arc<AtomicU64>,
    total_evicted: Arc<AtomicU64>,
}

impl ProxyIdentityMultiplexer {
    /// Creates a new multiplexer configured as Proposal 166 describes: `2`
    /// active inbound and `2` active outbound tunnels, which enable failover
    /// and Proposal 171 `SWITCH_OUTBOUND_TUNNEL`, automatically reduced to `1 in / 1 out`
    /// when idle (`reduce_on_idle = true`), while keeping the router's client
    /// hop counts, 3 hops by default.
    pub fn new(
        label_prefix: impl Into<String>,
        registry: DestinationRegistry,
        pools: TunnelPoolManager,
        tunnels: TunnelManager,
        mut client_pool_cfg: TunnelPoolConfig,
        max_identities: usize,
    ) -> Self {
        client_pool_cfg.tunnel_count = 2;
        client_pool_cfg.inbound_count = Some(2);
        client_pool_cfg.outbound_count = Some(2);
        client_pool_cfg.inbound_backup_quantity = 0;
        client_pool_cfg.outbound_backup_quantity = 0;
        client_pool_cfg.reduce_on_idle = Some(true);
        client_pool_cfg.reduce_quantity = Some(1);

        Self {
            label_prefix: label_prefix.into(),
            registry,
            pools,
            tunnels,
            pool_cfg: client_pool_cfg,
            max_identities: max_identities.max(2),
            idle_ttl: DEFAULT_ISOLATED_IDLE_TTL,
            state: Arc::new(Mutex::new(MultiplexerState {
                slots: HashMap::new(),
                spares: Vec::new(),
            })),
            total_created: Arc::new(AtomicU64::new(0)),
            total_evicted: Arc::new(AtomicU64::new(0)),
        }
    }

    /// Pre-allocates warm spare identities ahead of demand, a Proposal 166
    /// optimization that lets the first visits to new sites find their
    /// tunnels already built.
    pub async fn warm_spare(&self) {
        loop {
            let need = {
                let st = self.state.lock().await;
                st.spares.len() < WARM_SPARE_TARGET
            };
            if !need {
                return;
            }
            let slot = self.allocate_slot("spare").await;
            let mut st = self.state.lock().await;
            if st.spares.len() < WARM_SPARE_TARGET {
                st.spares.push(slot);
            } else {
                drop(st);
                self.teardown_slot(slot).await;
                return;
            }
        }
    }

    /// Produces a [`ProxyIdentityProvider`] callback for installation through
    /// `HttpProxy::set_identity_provider` or
    /// `SocksProxy::set_identity_provider`.
    pub fn provider(&self) -> ProxyIdentityProvider {
        let mux = self.clone();
        Arc::new(move |key| {
            let mux = mux.clone();
            Box::pin(async move { mux.resolve(key).await })
        })
    }

    /// Resolves a key to its dedicated [`ProxyIdentity`], promoting a warm
    /// spare or allocating one on demand, and evicting the oldest idle slot
    /// when the multiplexer is at capacity.
    pub async fn resolve(&self, key: ProxyIsolationKey) -> ProxyIdentity {
        let mut evicted_slot: Option<IsolatedSlot> = None;

        {
            let mut st = self.state.lock().await;
            if let Some(existing) = st.slots.get_mut(&key) {
                existing.last_used = Instant::now();
                let id = existing.identity.clone();
                let dest_hash = existing.dest_hash;
                drop(st);
                self.pools.touch_activity(&dest_hash).await;
                return id;
            }

            // The bounded cap is enforced by evicting the least-recently-used
            // idle slot, never a slot that still has open streams.
            if st.slots.len() >= self.max_identities {
                let mut candidates: Vec<(ProxyIsolationKey, Instant)> = st
                    .slots
                    .iter()
                    .map(|(k, s)| (*k, s.last_used))
                    .collect();
                candidates.sort_by_key(|(_, ts)| *ts);
                for (cand_key, _) in candidates {
                    if let Some(slot) = st.slots.get(&cand_key) {
                        if slot_is_idle(slot).await {
                            evicted_slot = st.slots.remove(&cand_key);
                            break;
                        }
                    }
                }
            }

            if let Some(mut spare) = st.spares.pop() {
                spare.last_used = Instant::now();
                let id = spare.identity.clone();
                let dest_hash = spare.dest_hash;
                st.slots.insert(key, spare);
                debug!(
                    proxy = %self.label_prefix,
                    ?key,
                    local = %i2p_client::b32_address(&dest_hash),
                    active = st.slots.len(),
                    "Proposal 166: assigned warm spare identity"
                );
                drop(st);
                self.pools.touch_activity(&dest_hash).await;
                if let Some(old) = evicted_slot {
                    self.teardown_slot(old).await;
                }
                let bg = self.clone();
                tokio::spawn(async move {
                    bg.warm_spare().await;
                });
                return id;
            }
        }

        // With no warm spare available, the identity is allocated directly
        // outside the lock.
        let tag = match key {
            ProxyIsolationKey::I2pDestination(_) => "host",
            ProxyIsolationKey::Outproxy(_) => "outproxy",
        };
        let slot = self.allocate_slot(tag).await;
        let result = {
            let mut st = self.state.lock().await;
            if let Some(existing) = st.slots.get_mut(&key) {
                existing.last_used = Instant::now();
                let id = existing.identity.clone();
                drop(st);
                self.teardown_slot(slot).await;
                if let Some(old) = evicted_slot {
                    self.teardown_slot(old).await;
                }
                return id;
            }
            let id = slot.identity.clone();
            let dest_hash = slot.dest_hash;
            st.slots.insert(key, slot);
            debug!(
                proxy = %self.label_prefix,
                ?key,
                local = %i2p_client::b32_address(&dest_hash),
                active = st.slots.len(),
                "Proposal 166: allocated on-demand host identity"
            );
            id
        };

        if let Some(old) = evicted_slot {
            self.teardown_slot(old).await;
        }
        let bg = self.clone();
        tokio::spawn(async move {
            bg.warm_spare().await;
        });
        result
    }

    /// Removes isolated identities that have been idle longer than `idle_ttl`
    /// while carrying no active streams.
    pub async fn reap_idle(&self) -> usize {
        let now = Instant::now();
        let to_evict: Vec<IsolatedSlot> = {
            let mut st = self.state.lock().await;
            let mut keys = Vec::new();
            for (k, slot) in &st.slots {
                if now.saturating_duration_since(slot.last_used) >= self.idle_ttl
                    && slot_is_idle(slot).await
                {
                    keys.push(*k);
                }
            }
            let mut removed = Vec::with_capacity(keys.len());
            for k in keys {
                if let Some(slot) = st.slots.remove(&k) {
                    removed.push(slot);
                }
            }
            removed
        };
        let count = to_evict.len();
        for slot in to_evict {
            self.teardown_slot(slot).await;
        }
        if count > 0 {
            debug!(
                proxy = %self.label_prefix,
                evicted = count,
                "Proposal 166: reaped idle host-isolated proxy identities"
            );
        }
        count
    }

    /// Starts a background task that warms the initial spare and then reaps
    /// expired idle identities at intervals.
    pub fn spawn_maintenance(&self) {
        let mux = self.clone();
        tokio::spawn(async move {
            mux.warm_spare().await;
            let mut ticker = tokio::time::interval(Duration::from_secs(60));
            ticker.tick().await;
            loop {
                ticker.tick().await;
                mux.reap_idle().await;
            }
        });
    }

    /// Returns a snapshot for `/api/bridges`.
    pub async fn snapshot(&self) -> ProxyIsolationSnapshot {
        let st = self.state.lock().await;
        ProxyIsolationSnapshot {
            enabled: true,
            active_identities: st.slots.len(),
            max_identities: self.max_identities,
            has_warm_spare: !st.spares.is_empty(),
            total_created: self.total_created.load(Ordering::Relaxed),
            total_evicted: self.total_evicted.load(Ordering::Relaxed),
        }
    }

    async fn allocate_slot(&self, tag: &str) -> IsolatedSlot {
        let local = LocalDestination::generate();
        let identity = local.identity.clone();
        let dest_hash = *identity.ident_hash();
        let signing_key = local.signing_key.to_bytes().to_vec();
        let remote_ids: i2p_streaming::stream::RemoteIdentityMap = Default::default();
        let dest_ctx = Arc::new(Mutex::new(
            DestinationContext::new_with_remote_identity_source(local, remote_ids.clone()),
        ));
        let streaming = crate::streaming::new_shared_with_identity(
            identity.to_bytes(),
            signing_key,
            remote_ids,
            self.registry.outbox_notify(),
            self.registry.router_outbox_budget(),
        );
        let label = format!("{}-iso-{}", self.label_prefix, tag);
        self.registry.add(
            dest_hash,
            HostedDestination {
                name: Some(label),
                ctx: dest_ctx.clone(),
                streaming: Some(streaming.clone()),
                app: None,
                datagram: None,
                i2cp_out: None,
                publish_leaseset: false,
            },
        );
        let pool = self
            .pools
            .ensure_destination_pool(dest_hash, self.pool_cfg.clone())
            .await;
        pool.set_standby_capable(true);

        let gate = StreamGate::new();
        gate.spawn_pruner();
        let idle_pool = IdleStreamPool::new();
        idle_pool.spawn_sweeper();

        self.total_created.fetch_add(1, Ordering::Relaxed);
        info!(
            proxy = %self.label_prefix,
            tag,
            b32 = %i2p_client::b32_address(&dest_hash),
            "Proposal 166: registered isolated ephemeral proxy destination (1 in / 1 out)"
        );
        IsolatedSlot {
            dest_hash,
            identity: ProxyIdentity {
                streaming,
                dest_ctx: Some(dest_ctx),
                gate,
                pool: idle_pool,
            },
            last_used: Instant::now(),
        }
    }

    async fn teardown_slot(&self, slot: IsolatedSlot) {
        self.registry.remove(&slot.dest_hash);
        self.pools.remove_destination_pool(&slot.dest_hash).await;
        self.tunnels.retire_pool(slot.dest_hash).await;
        self.total_evicted.fetch_add(1, Ordering::Relaxed);
    }
}

async fn slot_is_idle(slot: &IsolatedSlot) -> bool {
    let st = slot.identity.streaming.lock().await;
    st.streams.is_empty() && !st.has_pending_outbound()
}

#[cfg(test)]
mod tests;
