mod ack;
mod batch_io;
pub mod data_phase;
pub mod handshake_spec;
pub mod interop; // A parser for the 16-byte specification header.
pub mod peer_test;
pub mod registry;
pub mod relay;
mod secret;
pub mod session_spec;
pub mod transport;
mod uplink_mtu;
pub mod wire;
use crate::transport::SpecUdp;
use anyhow::Result;
use i2p_config::Config;
use i2p_core::i2p_base64;
use i2p_core::identity::IdentityEx;
use i2p_core::router_info::RouterInfo;
use i2p_crypto::keys::RouterKeys;
use i2p_crypto::sign::sign_bytes;
use i2p_i2np::msg::I2npMessage;
use rand::TryRng;
use std::{net::SocketAddr, sync::Arc, time::Duration};
use tokio::net::UdpSocket;
use tokio::sync::mpsc;
use tokio::sync::Mutex;
use tracing::{info, warn};

pub enum Outbound {
    Auto(I2npMessage),
    Forced {
        msg: I2npMessage,
        msg_id: u32,
        exp: u64,
    },
}

/// The terminal failure reason of a PeerTest, kept so that the
/// `TransportHooks` surface remains stable even though the specification's
/// PeerTest blocks are not yet wired.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PeerTestFailureReason {
    Timeout,
    Cancelled,
    Internal,
    Disabled,
    NoIntroducerKey,
}

pub trait TransportHooks: Send + Sync + 'static {
    fn on_new_session(&self, _peer_key: [u8; 32], _tx: mpsc::Sender<Outbound>) {}
    fn on_inbound(&self, _peer_key: [u8; 32], _msg: I2npMessage, _msg_id: u32, _exp: u64) {}
    // Invoked when a PeerTest completes successfully and the stage-2 result
    // arrives; it reports the external IPv4 socket address that the remote
    // target observed, along with an optional RTT in milliseconds measured
    // from the last send to the success when such a delta is available.
    fn on_peer_test_success(&self, _external_v4: std::net::SocketAddr, _rtt_ms: Option<u64>) {}
    // Invoked exactly once when a PeerTest enters a terminal failure state.
    fn on_peer_test_failure(&self, _nonce: u64, _reason: PeerTestFailureReason) {}
    // Invoked when the transport adopts or switches its "active" external
    // address, which happens once a quorum has been reached and the dwell
    // period has elapsed.
    fn on_external_addr_update(&self, _external_v4: std::net::SocketAddr) {}
}

/// The transport-wide state, joining the specification SSU2 engine with its socket
/// and hooks (core).
struct Shared {
    /// The specification SSU2 transport engine, built around the 16-byte header and connID routing.
    spec: SpecUdp,
}

/// The SSU2 transport, a thin wrapper around the shared specification engine.
#[derive(Clone)]
pub struct Ssu2Transport {
    inner: Arc<Mutex<Shared>>,
}

/// Dispatches an incoming UDP datagram to the specification SSU2 engine, since the
/// legacy decoders were retired.
async fn handle_packet(shared: Arc<Mutex<Shared>>, addr: SocketAddr, data: &[u8]) -> Result<()> {
    let spec = { shared.lock().await.spec.clone() };
    // A dual-stack socket reports IPv4 peers as v4-mapped IPv6 addresses, so
    // the address is normalized to the plain IPv4 form, allowing address
    // comparisons in published-host checks and connection maps to agree with
    // the RouterInfos held in the NetDB.
    spec.handle_datagram(crate::transport::canonical_addr(addr), data)
        .await;
    Ok(())
}

mod socket;
pub use socket::{
    bind_udp, bind_udp_for_bandwidth, bind_udp_pair_for_bandwidth, enable_dont_fragment,
    socket_buffer_for_bandwidth, SocketDfStatus, SSU2_SOCKET_MAX_BUFFER_SIZE,
    SSU2_SOCKET_MIN_BUFFER_SIZE,
};
#[cfg(test)]
#[allow(unused_imports)]
use socket::{
    apply_buffer_size, bind_udp_socket, dual_stack_udp, is_ipv6_family_unavailable,
    is_wildcard_v6_host, should_fallback_to_v4,
};

impl Ssu2Transport {
    /// Binds the specification SSU2 transport and runs it until the socket fails.
    pub async fn run(cfg: &Config) -> Result<()> {
        Self::run_with_hooks_internal(cfg, None).await
    }

    /// Binds and runs the transport with the supplied hooks, which carry inbound I2NP delivery and the like.
    pub async fn run_with_hooks<H: TransportHooks>(cfg: &Config, hooks: H) -> Result<()> {
        Self::run_with_hooks_internal(cfg, Some(Arc::new(hooks))).await
    }

    async fn run_with_hooks_internal(
        cfg: &Config,
        hooks: Option<Arc<dyn TransportHooks>>,
    ) -> Result<()> {
        let bind = format!("{}:{}", cfg.ssu2_bind_host, cfg.ssu2_bind_port);
        let sock = Arc::new(
            bind_udp_for_bandwidth(
                &cfg.ssu2_bind_host,
                cfg.ssu2_bind_port,
                cfg.bandwidth_in_kbps.max(cfg.bandwidth_out_kbps),
            )
            .await?,
        );
        info!(?bind, "SSU2 UDP bound");
        // The persistent router keys are read back from disk.
        let keys_path = cfg.data_dir.join("router_keys.json");
        let rkeys = RouterKeys::load_or_generate(&keys_path)?;
        let privk = rkeys.x25519_secret.to_bytes();
        let pubk = rkeys.x25519_public.to_bytes();
        // This material forms our own specification SSU2 identity: the intro key
        // and the signed RouterInfo that travels in SessionConfirmed. The intro key
        // is our per-session obfuscation key, so it is drawn from the operating
        // system CSPRNG rather than the thread-local PRNG.
        let mut own_intro = [0u8; 32];
        rand::rngs::SysRng
            .try_fill_bytes(&mut own_intro)
            .expect("OS CSPRNG");
        let own_ident = IdentityEx::from_router_keys(&rkeys);
        let own_ident_hash = *own_ident.ident_hash();
        let mut own_ri = RouterInfo::with_ssu2(
            own_ident,
            cfg.ssu2_bind_host.clone(),
            cfg.ssu2_bind_port,
            i2p_base64::encode(pubk),
            i2p_base64::encode(own_intro),
            String::new(),
        );
        own_ri.signature = sign_bytes(
            &rkeys.ed25519_signing,
            &own_ri.canonical_bytes_without_sig(),
        );
        let own_ri_bytes = own_ri.serialize();
        let (spec, mut spec_rx) = SpecUdp::new(
            sock.clone(),
            x25519_dalek::StaticSecret::from(privk),
            own_intro,
            own_ident_hash,
            own_ri_bytes,
        );
        // Inbound specification I2NP messages are forwarded to the transport hooks.
        {
            let spec_fwd = spec.clone();
            let hooks_fwd = hooks.clone();
            tokio::spawn(async move {
                while let Some(m) = spec_rx.recv().await {
                    let peer_key = spec_fwd
                        .peer_ident_hash(m.conn_id)
                        .await
                        .unwrap_or([0u8; 32]);
                    if let Some(h) = &hooks_fwd {
                        h.on_inbound(peer_key, m.msg, m.msg_id, m.exp as u64);
                    }
                }
            });
        }
        let shared = Arc::new(Mutex::new(Shared { spec }));
        // The receive task reads datagrams from the socket and passes each to dispatch.
        {
            let recv_shared = shared.clone();
            let recv_sock = sock.clone();
            tokio::spawn(async move {
                let mut buf = vec![0u8; 1500];
                loop {
                    match recv_sock.recv_from(&mut buf).await {
                        Ok((n, addr)) => {
                            i2p_metrics::METRICS.ssu2_wire_in.add(n as u64);
                            if let Err(e) =
                                handle_packet(recv_shared.clone(), addr, &buf[..n]).await
                            {
                                warn!(?addr, ?e, "handle_packet");
                            }
                        }
                        Err(e) => {
                            warn!(?e, "udp recv error");
                            break;
                        }
                    }
                }
            });
        }
        // The maintenance timer, ticking at its steady interval, drives handshake retransmission, keepalive checks, and idle timeouts.
        {
            let t_shared = shared.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(Duration::from_millis(250));
                loop {
                    interval.tick().await;
                    let spec = { t_shared.lock().await.spec.clone() };
                    spec.tick().await;
                }
            });
        }
        Ok(())
    }

    /// A constructor for tests only, taking explicit keys and an empty own RouterInfo.
    pub fn new_for_tests(
        static_priv: [u8; 32],
        static_pub: [u8; 32],
        sock: Arc<UdpSocket>,
    ) -> Self {
        let own_intro = [0x42u8; 32];
        let (spec, _spec_rx) = SpecUdp::new(
            sock.clone(),
            x25519_dalek::StaticSecret::from(static_priv),
            own_intro,
            static_pub,
            Vec::new(),
        );
        Self {
            inner: Arc::new(Mutex::new(Shared { spec })),
        }
    }

    #[cfg(test)]
    pub fn new_for_tests_with_idle(
        static_priv: [u8; 32],
        static_pub: [u8; 32],
        sock: Arc<UdpSocket>,
        _idle: Duration,
    ) -> Self {
        Self::new_for_tests(static_priv, static_pub, sock)
    }

    /// Starts a specification SSU2 session to `addr`, using the 16-byte header
    /// and connID routing together with the peer's RouterInfo keys, and returns
    /// the connID of our side.
    pub async fn initiate_spec_session(
        &self,
        addr: SocketAddr,
        peer_static: [u8; 32],
        peer_intro: [u8; 32],
        peer_ident_hash: [u8; 32],
        peer_mtu: Option<u16>,
    ) -> Result<u64> {
        let spec = { self.inner.lock().await.spec.clone() };
        spec.connect_with_mtu(
            addr,
            x25519_dalek::PublicKey::from(peer_static),
            peer_intro,
            peer_ident_hash,
            peer_mtu,
        )
        .await
    }

    /// Sends an I2NP message over an established specification SSU2 session.
    pub async fn send_spec_data(&self, conn_id: u64, msg: I2npMessage) -> Result<()> {
        let spec = { self.inner.lock().await.spec.clone() };
        spec.send(conn_id, msg).await
    }

    /// Terminates a specification SSU2 session with the given reason byte.
    pub async fn close_spec_session(&self, conn_id: u64, reason: u8) -> Result<()> {
        let spec = { self.inner.lock().await.spec.clone() };
        spec.close(conn_id, reason).await
    }

    /// The current state of a specification SSU2 session, if it is still known.
    pub async fn spec_conn_state(&self, conn_id: u64) -> Option<crate::session_spec::SpecState> {
        let spec = { self.inner.lock().await.spec.clone() };
        spec.state(conn_id).await
    }

    /// The specification SSU2 connID of the session with a given peer address, when one is known.
    pub async fn spec_peer_conn_id(&self, addr: SocketAddr) -> Option<u64> {
        let spec = { self.inner.lock().await.spec.clone() };
        spec.peer_conn_id(addr).await
    }
}

/// An integration module proving that the UDP dispatch (`handle_packet`)
/// routes specification SSU2 traffic, carried in the 16-byte header with
/// connID routing, through `SpecUdp` from end to end.
#[cfg(test)]
#[path = "tests.rs"]
mod tests_spec_dispatch;
 // This closes the specification dispatch test module.
