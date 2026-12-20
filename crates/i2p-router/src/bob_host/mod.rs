//! The router-side BOB backend, which allocates tunnel destinations either as
//! transient identities or from key material supplied by a client, registers
//! them with the dynamic destination registry for inbound routing, LS2
//! publication and stream flush, and hands the private key bytes back when
//! `getkeys` asks for them.
//!
//! It follows the same pattern as `sam_host` and `i2cp_host`, with the one
//! addition that BOB round-trips destination keys because its protocol
//! exposes them to clients.

use std::collections::HashMap;
use std::sync::Arc;

use i2p_client::activity::{ListenerActivity, ListenerSnapshot};
use i2p_client::bob::{
    BobBackend, BobCreateError, BobCreatedTunnel, BobTunnelSnapshot, BobTunnelTable,
};
use i2p_core::destination::LocalDestination;
use i2p_netdb::NetDb;

use crate::context::RouterContext;
use crate::dest::{DestinationRegistry, HostedDestination};
use crate::i2cp_host::SessionOptions;
use crate::tunnel::TunnelManager;
use crate::tunnel_pool::{TunnelPoolConfig, TunnelPoolManager};

/// A handle to the BOB backend.
#[derive(Clone)]
pub struct BobHost {
    registry: DestinationRegistry,
    ctx: RouterContext,
    netdb: NetDb,
    tunnels: TunnelManager,
    /// Destination tunnel pools configured from BOB `option` commands
    /// (`inbound.length`, `outbound.length`, `inbound.quantity` and
    /// `outbound.quantity`), as described.
    pools: TunnelPoolManager,
    /// Live BOB tunnels: the bridge owns the protocol, yet this backend keeps the
    /// same handle so that the console can list tunnels through the object that
    /// outlives the bridge's accept loop, in the manner.
    tunnel_table: BobTunnelTable,
    /// The BOB client connections that are open at this moment.
    listener: ListenerActivity,
}

impl BobHost {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        registry: DestinationRegistry,
        ctx: RouterContext,
        netdb: NetDb,
        tunnels: TunnelManager,
        pools: TunnelPoolManager,
        tunnel_table: BobTunnelTable,
        listener: ListenerActivity,
    ) -> Self {
        Self {
            registry,
            ctx,
            netdb,
            tunnels,
            pools,
            tunnel_table,
            listener,
        }
    }

    /// Tunnels currently attached to the BOB bridge, arranged in order of nickname.
    pub async fn client_tunnels(&self) -> Vec<BobTunnelSnapshot> {
        self.tunnel_table.snapshot().await
    }

    /// BOB client connections: those active now, together with the counts accepted since start and dropped at the limit.
    pub fn connections(&self) -> ListenerSnapshot {
        self.listener.snapshot()
    }
}

impl BobBackend for BobHost {
    fn create_tunnel(
        &self,
        nick: &str,
        private_key: Option<&[u8]>,
    ) -> std::result::Result<BobCreatedTunnel, BobCreateError> {
        self.create_tunnel_with_options(nick, private_key, &HashMap::new())
    }

    fn create_tunnel_with_options(
        &self,
        nick: &str,
        private_key: Option<&[u8]>,
        options: &HashMap<String, String>,
    ) -> std::result::Result<BobCreatedTunnel, BobCreateError> {
        // `private_key` is the full private-keys blob the client received from `getkeys`, holding the destination, the legacy private key and the signing key, and it is parsed exactly as SAM parses `DESTINATION=<b64>`.
        let local = match private_key {
            Some(bytes) => LocalDestination::from_private_keys_blob(bytes)
                .map_err(|_| BobCreateError::InvalidKeys)?,
            None => LocalDestination::generate(),
        };
        let identity = local.identity.clone();
        let hash = *identity.ident_hash();
        let private_keys_blob = local.private_keys_blob();
        let remote_ids: i2p_streaming::stream::RemoteIdentityMap = Default::default();
        let signing_key = local.signing_key.to_bytes().to_vec();
        let mut dest_ctx =
            i2p_client::destination::DestinationContext::new_with_remote_identity_source(
                local,
                remote_ids.clone(),
            );
        let ls_options = i2p_core::service_record::extract_i2cp_leaseset_options(options);
        if !ls_options.is_empty() {
            dest_ctx.set_leaseset_options(ls_options);
        }
        let dcx = Arc::new(tokio::sync::Mutex::new(dest_ctx));
        let streaming = crate::streaming::new_shared_with_identity(
            identity.to_bytes(),
            signing_key,
            remote_ids,
            self.registry.outbox_notify(),
            self.registry.router_outbox_budget(),
        );
        let session_opts = SessionOptions::from_mapping(options);
        let publish_leaseset = session_opts.publish_leaseset;
        // Seeds the new context only with the plain lease sets of other *public* hosted destinations, never with non-publishing Proposal 166 identities, `dontPublish` identities or ELS2 services.
        let others: Vec<crate::dest::SharedDestination> = if self.ctx.config().els2_enabled {
            Vec::new()
        } else {
            self.registry.public_contexts()
        };
        if self
            .registry
            .try_insert_new(
                hash,
                HostedDestination {
                    name: Some(nick.to_string()),
                    ctx: dcx.clone(),
                    streaming: Some(streaming.clone()),
                    app: None,
                    datagram: None,
                    i2cp_out: None,
                    publish_leaseset,
                },
            )
            .is_err()
        {
            // The keys already belong to a live destination of another tunnel or
            // session, and replacing that entry and then destroying it once took
            // the first session's destination down with it.
            tracing::warn!(
                nick,
                address = %i2p_core::i2p_base64::encode(hash),
                "BOB: destination is already hosted; refusing"
            );
            return Err(BobCreateError::DuplicateDest);
        }
        // Applies the BOB tunnel geometry options to the destination's pool.
        self.apply_tunnel_options(&hash, options);
        {
            let seed_dcx = dcx.clone();
            tokio::spawn(async move {
                let now = crate::dest::now_secs();
                for other in others {
                    let ls = { other.lock().await.published_lease_set().map(|v| v.to_vec()) };
                    if let Some(bytes) = ls {
                        let mut d = seed_dcx.lock().await;
                        let _ = d.update_remote_leaseset(&bytes, now);
                    }
                }
            });
        }
        // Publishes immediately for the first time, because the periodic maintenance tick may be as far as 60 s away and inbound streams need our LS2 attached without that delay.
        {
            let ctx = self.ctx.clone();
            let netdb = self.netdb.clone();
            let tunnels = self.tunnels.clone();
            let registry = self.registry.clone();
            let pub_dcx = dcx.clone();
            let pool = hash;
            tokio::spawn(async move {
                match crate::dest::update_and_publish_leases(
                    &ctx,
                    &netdb,
                    &tunnels,
                    &pub_dcx,
                    &pool,
                    None,
                    publish_leaseset,
                )
                .await
                {
                    Ok(true) if publish_leaseset && !ctx.config().els2_enabled => {
                        registry.notify_public_leaseset_updated();
                    }
                    Ok(_) => {}
                    Err(e) => {
                        tracing::warn!(error = %e, "BOB: initial lease publication failed");
                    }
                }
            });
        }
        tracing::info!(
            nick,
            address = %i2p_core::i2p_base64::encode(hash),
            "BOB: tunnel destination registered with the router"
        );
        Ok(BobCreatedTunnel {
            destination: identity,
            private_keys_blob,
            streaming,
        })
    }

    fn apply_tunnel_options(&self, hash: &[u8; 32], options: &HashMap<String, String>) {
        let session_opts = SessionOptions::from_mapping(options);
        let pool_cfg =
            session_opts.pool_config(TunnelPoolConfig::client_from(self.ctx.config().as_ref()));
        let publish_leaseset = session_opts.publish_leaseset;
        let pools = self.pools.clone();
        let hash = *hash;
        tokio::spawn(async move {
            let pool = pools.ensure_destination_pool(hash, pool_cfg.clone()).await;
            pool.set_config(pool_cfg).await;
            pool.set_standby_capable(!publish_leaseset);
        });
    }

    fn destroy_tunnel(&self, hash: &[u8; 32]) {
        if self.registry.remove(hash).is_some() {
            let pools = self.pools.clone();
            let id = format!("dest-{}", hex::encode(&hash[..6]));
            tokio::spawn(async move {
                pools.remove_pool(&id).await;
            });
            tracing::info!(
                address = %i2p_core::i2p_base64::encode(hash),
                "BOB: tunnel destination removed"
            );
        }
    }

    fn resolve_destination(
        &self,
        target: &[u8; 32],
        requester: Option<&[u8; 32]>,
        network_lookup: bool,
    ) -> i2p_client::DestinationResolve {
        if let Some(entry) = self.registry.get(target) {
            if let Ok(dcx) = entry.ctx.try_lock() {
                return i2p_client::DestinationResolve::Found(dcx.local.identity.clone());
            }
        }
        if let Some((store_type, bytes)) = self.netdb.try_get_leaseset(target) {
            if store_type == i2p_core::ls2::NETDB_STORE_TYPE_STANDARD_LEASESET2 {
                if let Ok(ls) = i2p_core::ls2::LeaseSet2::parse_and_verify(&bytes) {
                    return i2p_client::DestinationResolve::Found(ls.destination);
                }
            } else if store_type == i2p_i2np::msg::STORE_TYPE_LEASESET {
                if let Ok(ls1) = i2p_core::lease_set1::LeaseSet1::parse_and_verify(&bytes) {
                    return i2p_client::DestinationResolve::Found(ls1.destination);
                }
            }
        }
        if network_lookup {
            if let Ok(handle) = tokio::runtime::Handle::try_current() {
                let pool = requester.copied();
                let ctx = self.ctx.clone();
                let netdb = self.netdb.clone();
                let tunnels = self.tunnels.clone();
                let target = *target;
                handle.spawn(async move {
                    let _ = crate::dest::advance_lease_set_lookup(
                        &ctx,
                        &tunnels,
                        &netdb,
                        &target,
                        true,
                        pool.as_ref(),
                    )
                    .await;
                });
                return i2p_client::DestinationResolve::Pending;
            }
        }
        i2p_client::DestinationResolve::NotFound
    }
}

#[cfg(test)]
mod tests;
