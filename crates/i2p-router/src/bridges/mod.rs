//! Observability for the client bridges, in the spirit.
//!
//! The SAM v3, I2CP and BOB bridges, together with the HTTP and SOCKS
//! proxies, each run their accept loop inside a spawned task, so the bridge
//! objects themselves can no longer be asked whom they are serving; each
//! one therefore hands out a handle when it is constructed, and this module
//! keeps those handles and gathers them into a single snapshot for
//! `GET /api/bridges` and the Services tab.

use std::sync::Arc;

use i2p_client::activity::{ListenerActivity, ListenerSnapshot, RequestActivitySnapshot};
use i2p_client::bob::BobTunnelSnapshot;
use i2p_client::http_proxy::HttpProxyActivity;
use i2p_client::i2cp::I2cpSessionSnapshot;
use i2p_client::sam::SamSessionSnapshot;

use crate::bob_host::BobHost;
use crate::i2cp_host::I2cpHost;
use crate::proxy_isolation::{ProxyIdentityMultiplexer, ProxyIsolationSnapshot};
use crate::sam_host::SamHost;

/// A listening endpoint paired with the handle that keeps account of its state.
#[derive(Clone)]
struct Endpoint<T> {
    addr: String,
    source: T,
}

/// Handles to every client bridge the router has started, gathered in one place.
#[derive(Clone, Default)]
pub struct BridgeMonitor {
    sam: Option<Endpoint<Arc<SamHost>>>,
    i2cp: Option<Endpoint<Arc<I2cpHost>>>,
    bob: Option<Endpoint<Arc<BobHost>>>,
    http_proxy: Option<Endpoint<HttpProxyActivity>>,
    http_proxy_outproxy: Option<String>,
    http_proxy_isolation: Option<ProxyIdentityMultiplexer>,
    socks: Option<Endpoint<ListenerActivity>>,
    socks_outproxy: Option<String>,
    socks_isolation: Option<ProxyIdentityMultiplexer>,
}

/// One live session in the shape the console draws; SAM sessions, I2CP sessions and BOB tunnels all reduce to this common form.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BridgeSession {
    /// The identifier the session is known by: a SAM session id, an I2CP session number or a BOB nickname.
    pub id: String,
    /// The kind of service in use, one of `STREAM`, `DATAGRAM`, `RAW`, `I2CP`, `SOCKS` or `HTTP_PROXY`.
    pub style: String,
    /// The public `.b32.i2p` address that belongs to the session destination.
    pub address: Option<String>,
    /// `None` where the protocol draws no distinction between a transient and a stored destination, since BOB always carries an explicit key pair.
    pub transient: Option<bool>,
    /// The number of seconds that have passed since the session was created.
    pub age_secs: u64,
    /// The number of seconds since the last protocol activity, or `None` when the bridge does not keep track of it, as BOB does not.
    pub idle_secs: Option<u64>,
}

/// The live state of one session bridge, whether it speaks SAM v3, I2CP or BOB.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SessionBridge {
    /// Where clients connect, written as `host:port`.
    pub endpoint: String,
    pub connections: ListenerSnapshot,
    pub sessions: Vec<BridgeSession>,
}

/// The live state of one proxy, whether HTTP or SOCKS5.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ProxyBridge {
    /// The `host:port` address at which clients reach this proxy.
    pub endpoint: String,
    pub connections: ListenerSnapshot,
    /// Keep-alive streams parked for reuse, a figure the HTTP proxy alone reports.
    pub idle_streams: Option<usize>,
    /// The count of fresh outgoing streams opened so far, reported by the HTTP proxy alone.
    pub streams_opened: Option<u64>,
    /// The live request stages together with destination queue rejections, reported by the HTTP proxy alone.
    pub requests: Option<RequestActivitySnapshot>,
    /// The configured clearnet outproxy specification, when one has been set.
    pub outproxy: Option<String>,
    /// The state of the Proposal 166 host-isolated identity multiplexer, present only when that facility is enabled.
    pub isolation: Option<ProxyIsolationSnapshot>,
}

/// Everything that `GET /api/bridges` reports, with `None` marking a subsystem the router did not start.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BridgesSnapshot {
    pub sam: Option<SessionBridge>,
    pub i2cp: Option<SessionBridge>,
    pub bob: Option<SessionBridge>,
    pub http_proxy: Option<ProxyBridge>,
    pub socks: Option<ProxyBridge>,
}

impl BridgeMonitor {
    pub fn set_sam(&mut self, addr: impl Into<String>, host: Arc<SamHost>) {
        self.sam = Some(Endpoint {
            addr: addr.into(),
            source: host,
        });
    }

    pub fn set_i2cp(&mut self, addr: impl Into<String>, host: Arc<I2cpHost>) {
        self.i2cp = Some(Endpoint {
            addr: addr.into(),
            source: host,
        });
    }

    pub fn set_bob(&mut self, addr: impl Into<String>, host: Arc<BobHost>) {
        self.bob = Some(Endpoint {
            addr: addr.into(),
            source: host,
        });
    }

    pub fn set_http_proxy(&mut self, addr: impl Into<String>, activity: HttpProxyActivity) {
        self.http_proxy = Some(Endpoint {
            addr: addr.into(),
            source: activity,
        });
    }

    pub fn set_http_proxy_meta(
        &mut self,
        outproxy: Option<String>,
        isolation: Option<ProxyIdentityMultiplexer>,
    ) {
        self.http_proxy_outproxy = outproxy.filter(|s| !s.trim().is_empty());
        self.http_proxy_isolation = isolation;
    }

    pub fn set_socks(&mut self, addr: impl Into<String>, activity: ListenerActivity) {
        self.socks = Some(Endpoint {
            addr: addr.into(),
            source: activity,
        });
    }

    pub fn set_socks_meta(
        &mut self,
        outproxy: Option<String>,
        isolation: Option<ProxyIdentityMultiplexer>,
    ) {
        self.socks_outproxy = outproxy.filter(|s| !s.trim().is_empty());
        self.socks_isolation = isolation;
    }

    /// Polls every registered bridge once; because each session table is read under its bridge's own lock, no bridge stops accepting clients while the snapshot is being gathered.
    pub async fn snapshot(&self) -> BridgesSnapshot {
        let http_iso = match &self.http_proxy_isolation {
            Some(mux) => Some(mux.snapshot().await),
            None => None,
        };
        let socks_iso = match &self.socks_isolation {
            Some(mux) => Some(mux.snapshot().await),
            None => None,
        };
        BridgesSnapshot {
            sam: match &self.sam {
                Some(endpoint) => Some(SessionBridge {
                    endpoint: endpoint.addr.clone(),
                    connections: endpoint.source.connections(),
                    sessions: endpoint
                        .source
                        .client_sessions()
                        .await
                        .into_iter()
                        .map(sam_row)
                        .collect(),
                }),
                None => None,
            },
            i2cp: match &self.i2cp {
                Some(endpoint) => Some(SessionBridge {
                    endpoint: endpoint.addr.clone(),
                    connections: endpoint.source.connections(),
                    sessions: endpoint
                        .source
                        .client_sessions()
                        .await
                        .into_iter()
                        .map(i2cp_row)
                        .collect(),
                }),
                None => None,
            },
            bob: match &self.bob {
                Some(endpoint) => Some(SessionBridge {
                    endpoint: endpoint.addr.clone(),
                    connections: endpoint.source.connections(),
                    sessions: endpoint
                        .source
                        .client_tunnels()
                        .await
                        .into_iter()
                        .map(bob_row)
                        .collect(),
                }),
                None => None,
            },
            http_proxy: self.http_proxy.as_ref().map(|endpoint| {
                let snapshot = endpoint.source.snapshot();
                ProxyBridge {
                    endpoint: endpoint.addr.clone(),
                    connections: snapshot.connections,
                    idle_streams: Some(snapshot.idle_streams),
                    streams_opened: Some(snapshot.streams_opened),
                    requests: Some(RequestActivitySnapshot {
                        resolve_active: snapshot.resolve_active,
                        resolve_oldest_ms: snapshot.resolve_oldest_ms,
                        gate_waiters: snapshot.gate_waiters,
                        gate_oldest_ms: snapshot.gate_oldest_ms,
                        dial_active: snapshot.dial_active,
                        dial_oldest_ms: snapshot.dial_oldest_ms,
                        transfer_active: snapshot.transfer_active,
                        transfer_oldest_ms: snapshot.transfer_oldest_ms,
                        gate_rejected: snapshot.gate_rejected,
                    }),
                    outproxy: self.http_proxy_outproxy.clone(),
                    isolation: http_iso,
                }
            }),
            socks: self.socks.as_ref().map(|endpoint| ProxyBridge {
                endpoint: endpoint.addr.clone(),
                connections: endpoint.source.snapshot(),
                idle_streams: None,
                streams_opened: None,
                requests: None,
                outproxy: self.socks_outproxy.clone(),
                isolation: socks_iso,
            }),
        }
    }
}

fn sam_row(session: SamSessionSnapshot) -> BridgeSession {
    BridgeSession {
        id: session.id,
        style: session.style.to_string(),
        address: session.address,
        transient: Some(session.transient),
        age_secs: session.age_secs,
        idle_secs: Some(session.idle_secs),
    }
}

fn i2cp_row(session: I2cpSessionSnapshot) -> BridgeSession {
    BridgeSession {
        id: session.id.to_string(),
        style: "I2CP".to_string(),
        address: session.address,
        transient: Some(session.transient),
        age_secs: session.age_secs,
        idle_secs: Some(session.idle_secs),
    }
}

fn bob_row(tunnel: BobTunnelSnapshot) -> BridgeSession {
    BridgeSession {
        id: tunnel.nick,
        style: tunnel.style.to_string(),
        address: tunnel.address,
        transient: None,
        age_secs: tunnel.age_secs,
        idle_secs: None,
    }
}

#[cfg(test)]
mod tests;
