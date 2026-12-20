//! Router-side SAM backend: it allocates session destinations and registers
//! them with the dynamic destination registry.
//!
//! Registration is all that is required, for the inbound garlic dispatch, the
//! lease-set publisher, the session tick and the streaming flush loop all
//! iterate the same registry; a SAM session's destination therefore receives
//! inbound ratchet routing, LS2 publication to floodfills, handshake timers
//! and outbox flushing the moment it is seated there. DATAGRAM and RAW
//! sessions additionally receive a datagram service whose port-0 receiver
//! feeds the session socket, since the TCP path binds the SAM socket as the
//! default receiver.

use std::collections::HashMap;
use std::sync::Arc;

use anyhow::Result;

use i2p_client::activity::{ListenerActivity, ListenerSnapshot};
use i2p_client::datagram::{DatagramReceiver, DatagramVersion};
use i2p_client::sam::{
    SamBackend, SamCreateError, SamCreatedSession, SamDatagram, SamSessionSnapshot, SamSessionTable,
    SamSessionType,
};
use i2p_core::destination::LocalDestination;
use i2p_netdb::NetDb;

use crate::context::RouterContext;
use crate::dest::{DestinationRegistry, HostedDestination};
use crate::i2cp_host::SessionOptions;
use crate::tunnel::TunnelManager;
use crate::tunnel_pool::{TunnelPoolConfig, TunnelPoolManager};

/// SAM backend handle: the destination registry together with the router
/// handles needed to send datagrams, namely the tunnel pipeline and NetDB
/// lease resolution.
#[derive(Clone)]
pub struct SamHost {
    registry: DestinationRegistry,
    ctx: RouterContext,
    netdb: NetDb,
    tunnels: TunnelManager,
    /// Destination tunnel pools configured from the SAM session options
    /// (`inbound.length`, `outbound.length`, `inbound.quantity` and
    /// `outbound.quantity`).
    pools: TunnelPoolManager,
    /// Live SAM sessions. The bridge owns the protocol, while this backend keeps
    /// the same handle so that the console can list sessions through the object
    /// that outlives the bridge's accept loop.
    sessions: SamSessionTable,
    /// Open SAM client connections, counted as they come and go.
    listener: ListenerActivity,
}

impl SamHost {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        registry: DestinationRegistry,
        ctx: RouterContext,
        netdb: NetDb,
        tunnels: TunnelManager,
        pools: TunnelPoolManager,
        sessions: SamSessionTable,
        listener: ListenerActivity,
    ) -> Self {
        Self {
            registry,
            ctx,
            netdb,
            tunnels,
            pools,
            sessions,
            listener,
        }
    }

    /// The sessions currently attached to the SAM bridge, sorted by id.
    pub async fn client_sessions(&self) -> Vec<SamSessionSnapshot> {
        self.sessions.snapshot().await
    }

    /// SAM client connections: those active now, together with the totals
    /// accepted and dropped at the limit since the start.
    pub fn connections(&self) -> ListenerSnapshot {
        self.listener.snapshot()
    }
}

impl SamBackend for SamHost {
    fn create_session(
        &self,
        name: &str,
        requested: Option<&[u8]>,
        kind: SamSessionType,
        datagram_inbound: Option<tokio::sync::mpsc::Sender<SamDatagram>>,
        publish_leaseset: bool,
    ) -> std::result::Result<SamCreatedSession, SamCreateError> {
        self.create_session_with_options(
            name,
            requested,
            kind,
            datagram_inbound,
            publish_leaseset,
            &HashMap::new(),
        )
    }

    fn create_session_with_options(
        &self,
        name: &str,
        requested: Option<&[u8]>,
        kind: SamSessionType,
        datagram_inbound: Option<tokio::sync::mpsc::Sender<SamDatagram>>,
        publish_leaseset: bool,
        options: &HashMap<String, String>,
    ) -> std::result::Result<SamCreatedSession, SamCreateError> {
        // `DESTINATION=<b64>` carries the full PrivateKeys blob; when it is
        // present the exact destination is reused (persistent sessions), and
        // otherwise a fresh one is allocated.
        let local = match requested {
            Some(blob) => i2p_core::destination::LocalDestination::from_private_keys_blob(blob)
                .map_err(|_| SamCreateError::Refused)?,
            None => LocalDestination::generate(),
        };
        let identity = local.identity.clone();
        let hash = *identity.ident_hash();
        let private_keys = local.private_keys_blob();
        let remote_ids: i2p_streaming::stream::RemoteIdentityMap = Default::default();
        let signing_key = local.signing_key.to_bytes().to_vec();
        let mut dest_ctx =
            i2p_client::destination::DestinationContext::new_with_remote_identity_source(
                local,
                remote_ids.clone(),
            );
        // Proposal 167: any `i2cp.leaseSetOption.nnn` service records and
        // options are attached to the LS2 as it is built.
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
        // For DATAGRAM and RAW sessions the session's inbound queue is
        // registered as the destination's default (port 0) datagram
        // receiver, the same binding the TCP path makes with port 0; a
        // non-zero `PORT=` is reserved for UDP forwarding.
        let datagram = match (kind, datagram_inbound) {
            (SamSessionType::Datagram, Some(tx)) | (SamSessionType::Raw, Some(tx)) => {
                let is_raw = kind == SamSessionType::Raw;
                let receiver: DatagramReceiver = Arc::new(move |ev| {
                    let from_hash = ev.from_hash;
                    let datagram = SamDatagram {
                        from_identity: ev.from_identity,
                        from_hash: ev.from_hash,
                        from_port: ev.from_port,
                        to_port: ev.to_port,
                        payload: ev.payload,
                        raw: ev.version.is_none(),
                    };
                    // A bounded queue: once the client stops reading its SAM socket
                    // the datagram is dropped, for SAM datagrams are UDP-like and
                    // must never block delivery.
                    match tx.try_send(datagram) {
                        Ok(()) => {}
                        Err(tokio::sync::mpsc::error::TrySendError::Full(dg)) => {
                            tracing::debug!(
                                from = %i2p_core::i2p_base64::encode(from_hash),
                                len = dg.payload.len(),
                                "SAM: inbound datagram queue full; datagram dropped"
                            );
                        }
                        Err(tokio::sync::mpsc::error::TrySendError::Closed(dg)) => {
                            tracing::debug!(
                                from = %i2p_core::i2p_base64::encode(from_hash),
                                len = dg.payload.len(),
                                "SAM: session socket closed; datagram dropped"
                            );
                        }
                    }
                });
                let mut service = i2p_client::datagram::DatagramService::new();
                if is_raw {
                    service.set_default_raw_receiver(receiver);
                } else {
                    service.set_default_receiver(receiver);
                }
                Some(Arc::new(tokio::sync::Mutex::new(service)))
            }
            _ => None,
        };
        if self
            .registry
            .try_insert_new(
                hash,
                HostedDestination {
                    name: Some(name.to_string()),
                    ctx: dcx,
                    streaming: Some(streaming.clone()),
                    app: None,
                    datagram,
                    i2cp_out: None,
                    publish_leaseset,
                },
            )
            .is_err()
        {
            // A live session already hosts these keys, and leaving its entry alone
            // is the whole point; replacing it and then destroying it used to kill
            // the first session's destination.
            tracing::warn!(
                name,
                address = %i2p_core::i2p_base64::encode(hash),
                "SAM: destination is already hosted by another session; refusing"
            );
            return Err(SamCreateError::DuplicateDest);
        }
        // The SAM session tunnel geometry, namely `inbound.length`,
        // `outbound.length` and their quantities clamped to at least 1, is applied
        // to the session's destination pool.
        let session_opts = SessionOptions::from_mapping(options);
        let pool_cfg =
            session_opts.pool_config(TunnelPoolConfig::client_from(self.ctx.config().as_ref()));
        {
            let pools = self.pools.clone();
            tokio::spawn(async move {
                let pool = pools.ensure_destination_pool(hash, pool_cfg.clone()).await;
                pool.set_config(pool_cfg).await;
                pool.set_standby_capable(!publish_leaseset);
            });
        }
        tracing::info!(
            name,
            kind = kind.as_str(),
            publish_leaseset,
            address = %i2p_core::i2p_base64::encode(hash),
            "SAM: session destination registered with the router"
        );
        Ok(SamCreatedSession {
            destination: identity,
            streaming,
            private_keys,
        })
    }

    fn destroy_session(&self, hash: &[u8; 32]) {
        if self.registry.remove(hash).is_some() {
            let pools = self.pools.clone();
            let id = format!("dest-{}", hex::encode(&hash[..6]));
            tokio::spawn(async move {
                pools.remove_pool(&id).await;
            });
            tracing::info!(
                address = %i2p_core::i2p_base64::encode(hash),
                "SAM: session destination removed"
            );
        }
    }

    fn send_datagram(
        &self,
        from_hash: &[u8; 32],
        to_hash: &[u8; 32],
        version: DatagramVersion,
        from_port: u16,
        to_port: u16,
        payload: &[u8],
        raw: bool,
    ) -> Result<()> {
        crate::datagram::spawn_send(
            &self.ctx,
            &self.tunnels,
            &self.netdb,
            &self.registry,
            from_hash,
            *to_hash,
            from_port,
            to_port,
            payload.to_vec(),
            version,
            raw,
            None,
        )
    }

    fn resolve_leaseset_options(
        &self,
        target: &[u8; 32],
        requester: Option<&[u8; 32]>,
    ) -> Option<(i2p_core::identity::IdentityEx, Vec<(String, String)>)> {
        let hosted = self.registry.get(target).and_then(|entry| {
            let dcx = entry.ctx.try_lock().ok()?;
            dcx.published_lease_set().map(|b| b.to_vec())
        });
        if let Some(bytes) = hosted.as_deref() {
            if let Ok(ls) = i2p_core::ls2::LeaseSet2::parse_and_verify(bytes) {
                let opts = ls.parsed_properties().unwrap_or_default();
                return Some((ls.destination, opts));
            }
        }
        if let Some((store_type, bytes)) = self.netdb.try_get_leaseset(target) {
            if store_type == i2p_core::ls2::NETDB_STORE_TYPE_STANDARD_LEASESET2 {
                if let Ok(ls) = i2p_core::ls2::LeaseSet2::parse_and_verify(&bytes) {
                    let opts = ls.parsed_properties().unwrap_or_default();
                    return Some((ls.destination, opts));
                }
            } else if store_type == i2p_i2np::msg::STORE_TYPE_LEASESET {
                if let Ok(ls1) = i2p_core::lease_set1::LeaseSet1::parse_and_verify(&bytes) {
                    return Some((ls1.destination, Vec::new()));
                }
            }
        }
        let pool = requester.copied();
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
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
        }
        None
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

