//! NTCP2 transport implementation for I2P.
//!
//! The transport is wire-compatible with the NTCP2 specification: a Noise_XK
//! handshake whose ephemeral keys are veiled with AES-CBC obfuscation, frame
//! lengths in the data phase obfuscated by SipHash, and frame payloads built
//! from a quiet sequence of typed blocks.

use anyhow::{anyhow, Result};
use i2p_config::Config;
use i2p_core::router_info::{Transport, VerifiedRouterInfo};
use i2p_core::RouterInfo;
use i2p_crypto::keys::RouterKeys;
use i2p_i2np::msg::I2npMessage;
use std::time::Duration;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use x25519_dalek as x25519;

pub mod blocks;
pub mod frame;
pub(crate) mod gate;
pub(crate) mod log_throttle;
pub mod session;

pub use frame::SipLenMask;
pub use log_throttle::{info_throttled, warn_throttled};
pub use session::{alice_handshake, handle_incoming, session_task, SessionBacklog};
pub use session::{
    error_counts, hybrid_marker_fallback_counts, NTCP2_CLASSIC_AFTER_MARKER,
    NTCP2_FRAMING_ERRORS, NTCP2_HANDSHAKE_ERRORS, NTCP2_HYBRID_NO_HYPOTHESIS,
    NTCP2_INBOUND_DROPPED, NTCP2_BACKLOG_WRITE_MS,
};
pub(crate) use session::handle_incoming_tracked;

pub(crate) use gate::{InboundGate, InboundSlot, Reject as GateReject};

/// A marker type that names the NTCP2 transport.
pub struct Ntcp2Transport;

/// The NTCP2 transport version, akin to the published `ntcp2.version` setting
/// and the `v` and `pq` options: `2` is classic X25519
/// (`Noise_XKaesobfse+hs2+hs3_25519_ChaChaPoly_SHA256`), while 3, 4 and 5 are
/// the PQ hybrid XKhfs variants with ML-KEM-512, ML-KEM-768 and ML-KEM-1024
/// respectively.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PqVariant {
    Classic,
    K512,
    K768,
    K1024,
}

impl PqVariant {
    /// Maps a transport version number to its variant; `2` and any value outside
    /// the recognized range fall back to the classic variant.
    pub fn from_transport_version(v: u8) -> Self {
        match v {
            3 => Self::K512,
            4 => Self::K768,
            5 => Self::K1024,
            _ => Self::Classic,
        }
    }

    /// The transport version number belonging to this variant: 2 for classic, then 3, 4 or 5 for the hybrid sizes.
    pub fn transport_version(self) -> u8 {
        match self {
            Self::Classic => 2,
            Self::K512 => 3,
            Self::K768 => 4,
            Self::K1024 => 5,
        }
    }

    /// Whether this variant is a PQ hybrid, using the XKhfs pattern, the X
    /// most-significant-bit marker and the `e1` and `ekem1` ML-KEM tokens.
    pub fn is_pq(self) -> bool {
        !matches!(self, Self::Classic)
    }

    /// The Noise protocol name for this variant: XKhfs for a PQ hybrid and XK for the classic handshake.
    pub fn protocol_name(self) -> &'static [u8] {
        match self {
            Self::Classic => i2p_crypto::noise::NTCP2_PROTOCOL_NAME,
            Self::K512 => i2p_crypto::noise::NTCP2_HFS512_PROTOCOL_NAME,
            Self::K768 => i2p_crypto::noise::NTCP2_HFS768_PROTOCOL_NAME,
            Self::K1024 => i2p_crypto::noise::NTCP2_HFS1024_PROTOCOL_NAME,
        }
    }

    /// The size of the ML-KEM encapsulation key carried, encrypted under AEAD, in the `e1` token; zero for the classic variant.
    pub fn ek_size(self) -> usize {
        match self {
            Self::Classic => 0,
            Self::K512 => i2p_crypto::pqc::MLKEM512_EK_SIZE,
            Self::K768 => i2p_crypto::pqc::MLKEM768_EK_SIZE,
            Self::K1024 => i2p_crypto::pqc::MLKEM1024_EK_SIZE,
        }
    }

    /// The size of the ML-KEM ciphertext carried in the `ekem1` token; zero for the classic variant.
    pub fn ct_size(self) -> usize {
        match self {
            Self::Classic => 0,
            Self::K512 => i2p_crypto::pqc::MLKEM512_CT_SIZE,
            Self::K768 => i2p_crypto::pqc::MLKEM768_CT_SIZE,
            Self::K1024 => i2p_crypto::pqc::MLKEM1024_CT_SIZE,
        }
    }
}

/// Formats `host:port` for logs, bracketing an IPv6 literal, since `:::2048`
/// is unreadable and wears the look of a malformed endpoint.
fn endpoint_label(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

mod socket;
use socket::bind_listener_with_families;
#[cfg(test)]
#[allow(unused_imports)]
use socket::{
    bind_listener, dual_stack_listener, is_ipv6_family_unavailable, is_wildcard_v6_host,
    should_fallback_to_v4,
};

/// An outbound I2NP message to be sent over an NTCP2 session.
#[derive(Debug, Clone)]
pub enum I2npOutbound {
    Auto(I2npMessage),
    Forced {
        msg: I2npMessage,
        msg_id: u32,
        exp: u64,
    },
}

/// An I2NP message received over an NTCP2 session, together with the header
/// metadata that arrived with it.
///
/// The receiver once handed only [`I2npMessage`] to the router, which then
/// substituted a random message id and a fresh expiration: transit traffic
/// forwarded on `exp == 0` was dropped by the next hop's NTCP2 decoder as expired,
/// and replies could no longer be matched by id.
#[derive(Debug, Clone)]
pub struct InboundI2np {
    pub msg: I2npMessage,
    /// The message id carried in the 9-byte NTCP2 I2NP header.
    pub msg_id: u32,
    /// Expiration from the wire header, counted in milliseconds since the epoch;
    /// 0 means the peer sent no expiration.
    pub exp_ms: u64,
}

impl I2npOutbound {
    /// The approximate wire size of the message, the I2NP short header and payload
    /// together, for bandwidth accounting.
    pub fn approx_size(&self) -> usize {
        let msg = match self {
            I2npOutbound::Auto(msg) => msg,
            I2npOutbound::Forced { msg, .. } => msg,
        };
        msg.payload.len() + 16
    }
}

/// Callback hooks for NTCP2 session events.
///
/// `peer_key` is always the peer's RouterHash (`identity.ident_hash()`), the same
/// key that addresses transport sessions, peer profiles and NetDB entries; it is
/// not the X25519 encryption key.
pub trait TransportHooks: Send + Sync + 'static {
    fn on_new_session(&self, _peer_key: [u8; 32], _tx: mpsc::Sender<I2npOutbound>) {}
    /// [`Self::on_new_session`] with the session's writer backlog probe added (B),
    /// letting the router pass over a first hop whose TCP write is blocked and not
    /// merely one whose channel is full. Hooks that do not track NTCP2 stalls
    /// inherit the default, which simply calls `on_new_session`.
    fn on_new_session_with_backlog(
        &self,
        peer_key: [u8; 32],
        tx: mpsc::Sender<I2npOutbound>,
        _backlog: std::sync::Arc<SessionBacklog>,
    ) {
        self.on_new_session(peer_key, tx);
    }
    /// Returns `true` when the hook takes exclusive ownership of the outbound
    /// channel sender (`tx`) in `on_new_session*`, so dropping the last sender
    /// closes the NTCP2 data-phase loop and TCP socket immediately instead of
    /// keeping the session alive until the 120 s idle timeout.
    fn owns_session_sender(&self) -> bool {
        false
    }
    /// Called once the inbound NTCP2 session's data-phase loop has exited, with
    /// a `WeakSender` identifying the exact session channel that closed so the
    /// router can remove its route without touching a newer replacement.
    fn on_session_closed(&self, _peer_key: [u8; 32], _tx_weak: mpsc::WeakSender<I2npOutbound>) {}
    fn on_inbound(&self, _peer_key: [u8; 32], _msg: I2npMessage, _msg_id: u32, _exp: u64) {}
    /// The peer's RouterInfo was validated in the incoming handshake and the
    /// session is being registered; `addr` is the peer's socket endpoint. The
    /// host-mismatch termination itself takes place in the session, while this hook
    /// keeps the router-side `RouterProfile::Duplicated` marking for stale
    /// RouterInfos.
    fn on_peer_verified(&self, _peer_key: [u8; 32], _ri: &RouterInfo, _addr: std::net::SocketAddr) {}
    /// A RouterInfo for the peer arrived in a data-phase RouterInfo block.
    /// `peer_key` is the peer's RouterHash, the transport session key, and `flood`
    /// is bit 0 of the block's flag byte, a flood request that a floodfill must
    /// feed back into its `DatabaseStore` pipeline. The router side stores fresh
    /// copies in the NetDB and refreshes the peer's parameters.
    ///
    /// The value is already sealed: the block decoder checked the signature against
    /// exactly these bytes, so the router must not repeat that check.
    fn on_peer_router_info(&self, _peer_key: [u8; 32], _ri: &VerifiedRouterInfo, _flood: bool) {}
    /// Admits the RouterInfo received in SessionConfirmed before the session is
    /// established, much as the reference handshake adds it to the NetDB and
    /// refuses the connection when the database keeps no copy.
    ///
    /// `false` means the router refused the RouterInfo, whether because the
    /// `netId` is foreign or missing, no usable address or version was found, a
    /// timestamp fell outside its bounds, or the NetDB retained no copy, and the
    /// session must be dropped. The future is boxed so the trait remains
    /// object-safe.
    fn admit_peer_router_info<'a>(
        &'a self,
        _ri: &'a VerifiedRouterInfo,
    ) -> std::pin::Pin<Box<dyn std::future::Future<Output = bool> + Send + 'a>> {
        Box::pin(async { true })
    }
    /// Our own serialized RouterInfo for the NTCP2 RouterInfo frame: the responder
    /// sends it immediately after establishment, and both sides resend it every
    /// `NTCP2_ROUTERINFO_RESEND_INTERVAL` (25 min) with a jitter of plus or minus
    /// 25 min. Returning `None` disables the frame.
    fn local_router_info(&self) -> Option<Vec<u8>> {
        None
    }
    /// Marks the peer unreachable immediately. When SessionCreated crypto
    /// processing fails, the reference behaviour assumes a wrong `s` key and
    /// records the peer as unreachable, while the endpoint is rescheduled without
    /// delay. `open_session_with_incoming` invokes this hook so that the backoff
    /// begins at once instead of after two consecutive dial failures. The default
    /// is a no-op.
    fn on_unreachable(&self, _peer_key: [u8; 32]) {}
    /// Bans a peer IP for roughly 30 minutes, as the incoming NTCP2 session does
    /// when a static key mismatch is found in SessionConfirmed. The default is a
    /// no-op.
    fn ban_ip(&self, _ip: std::net::IpAddr) {}
    /// Whether the IP is currently banned; the accept loop checks this before a
    /// connection is accepted.
    fn is_ip_banned(&self, _ip: std::net::IpAddr) -> bool {
        false
    }
}

type BoundFamiliesCallback = Box<dyn FnOnce((bool, bool)) + Send>;

impl Ntcp2Transport {
    pub async fn run(cfg: &Config) -> Result<()> {
        Self::listen(cfg, None, None, None).await
    }

    pub async fn run_with_keys(cfg: &Config, keys: RouterKeys) -> Result<()> {
        Self::listen(cfg, Some(keys), None, None).await
    }

    pub async fn run_with_keys_and_hooks<H: TransportHooks>(
        cfg: &Config,
        keys: RouterKeys,
        hooks: H,
    ) -> Result<()> {
        Self::listen(cfg, Some(keys), Some(std::sync::Arc::new(hooks)), None).await
    }

    /// A form of [`Self::run_with_keys_and_hooks`] that reports the address
    /// families the listener actually serves as `(v4, v6)` immediately after
    /// binding. When a wildcard `[::]` listener falls back to `0.0.0.0`, the report
    /// is `(true, false)` and the router ceases to publish IPv6.
    pub async fn run_with_keys_and_hooks_and_bound_families<H, F>(
        cfg: &Config,
        keys: RouterKeys,
        hooks: H,
        on_bound: F,
    ) -> Result<()>
    where
        H: TransportHooks,
        F: FnOnce((bool, bool)) + Send + 'static,
    {
        Self::listen(
            cfg,
            Some(keys),
            Some(std::sync::Arc::new(hooks)),
            Some(Box::new(on_bound)),
        )
        .await
    }

    /// The shared accept loop; the three public `run*` entry points differ only in
    /// the optional keys and hooks they supply.
    ///
    /// The behaviour follows the reference accept loop: connections from reserved
    /// ranges are refused, with loopback exempted so that local two-router test
    /// setups keep working, a documented divergence, and at most one handshake per
    /// source IP may be pending at a time. The slot is released at establishment,
    /// not when the session ends.
    ///
    /// On top of that, [`InboundGate`] bounds the handshake phase: at most
    /// [`gate::MAX_CONCURRENT_HANDSHAKES`] handshakes in flight and
    /// [`gate::IP_MAX_ATTEMPTS`] attempts per IP per [`gate::IP_ATTEMPT_WINDOW`]
    /// (live86 and live87 saw about 660 inbound `SessionRequest`s per minute after
    /// a restart). Refusals are logged once per IP per `log_throttle::LOG_WINDOW`.
    async fn listen(
        cfg: &Config,
        keys: Option<RouterKeys>,
        hooks: Option<std::sync::Arc<dyn TransportHooks>>,
        on_bound: Option<BoundFamiliesCallback>,
    ) -> Result<()> {
        let addr = endpoint_label(&cfg.ntcp2_bind_host, cfg.ntcp2_bind_port);
        let (listener, bound_families) =
            bind_listener_with_families(&cfg.ntcp2_bind_host, cfg.ntcp2_bind_port).await?;
        if let Some(on_bound) = on_bound {
            on_bound(bound_families);
        }
        info!(
            %addr,
            v4 = bound_families.0,
            v6 = bound_families.1,
            max_handshakes = gate::MAX_CONCURRENT_HANDSHAKES,
            ip_attempts = gate::IP_MAX_ATTEMPTS,
            "NTCP2 transport listening"
        );
        let gate = std::sync::Arc::new(InboundGate::new());
        // The configured hybrid variant; the responder side of the handshake uses it
        // when reading the `e1` encapsulation key and encapsulating the `ekem1` reply,
        // while a classic request still downgrades cleanly for that connection alone.
        let variant = PqVariant::from_transport_version(cfg.ntcp2_pq_version());
        loop {
            let (socket, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(err) => {
                    // A transient accept error, notably `EMFILE` or `ENFILE` when open descriptors
                    // meet `RLIMIT_NOFILE`, deserves a brief pause: without one, the unaccepted
                    // connection stays readable in epoll or kqueue and spins a Tokio worker at
                    // 100 percent CPU.
                    warn!(?err, "accept failed");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                    continue;
                }
            };
            // A dual-stack listener bound to `[::]` reports IPv4 peers in v4-mapped IPv6
            // form (`::ffff:a.b.c.d`); normalizing once here lets the loopback, reserved
            // and ban checks below, together with every log line, see the plain IPv4
            // address.
            let peer = i2p_core::net::canonical_sockaddr(peer);
            // NTCP2 frames are small and sensitive to latency, and Nagle would hold
            // one until its predecessor was acknowledged.
            let _ = socket.set_nodelay(true);
            if !peer.ip().is_loopback() && i2p_core::net::is_reserved_range(&peer) {
                // A peer-side misconfiguration repeated on every re-dial is throttled rather than shouted into the log each time.
                log_throttle::warn_throttled(
                    "reserved",
                    peer.ip(),
                    &peer.to_string(),
                    "incoming NTCP2 connection from a reserved address, closed",
                );
                continue;
            }
            if let Some(h) = &hooks {
                if h.is_ip_banned(peer.ip()) {
                    debug!(%peer, "incoming NTCP2 connection from banned IP, closed");
                    continue;
                }
            }
            let ip = peer.ip();
            let peer_label = format!("{}", peer);
            let slot = match gate.try_enter(ip) {
                Ok(slot) => slot,
                Err(GateReject::Duplicate) => {
                    log_throttle::warn_throttled(
                        "pending-ip",
                        ip,
                        &peer_label,
                        "incoming NTCP2 handshake already pending for this IP",
                    );
                    continue;
                }
                Err(GateReject::Busy) => {
                    log_throttle::warn_throttled(
                        "gate-busy",
                        ip,
                        &peer_label,
                        &format!(
                            "incoming NTCP2 handshake dropped: {} handshakes in flight (limit {})",
                            gate.active(),
                            gate::MAX_CONCURRENT_HANDSHAKES
                        ),
                    );
                    continue;
                }
                Err(GateReject::IpThrottled) => {
                    log_throttle::warn_throttled(
                        "gate-ip",
                        ip,
                        &peer_label,
                        "incoming NTCP2 handshake dropped: attempt budget for this IP exhausted",
                    );
                    continue;
                }
            };
            let k = keys.clone();
            let hooks = hooks.clone();
            let peer_id = peer_label.clone();
            // A public port scan can produce 613k lines in a 17 h run, so this stays at
            // debug, the quieter register for an expected knock.
            debug!(%peer_id, "incoming NTCP2 connection");
            tokio::spawn(async move {
                let peer_label = peer_id.clone();
                if let Err(err) =
                    handle_incoming_tracked(socket, k, hooks, peer_id, variant, slot).await
                {
                    // `SessionConfirmed rejected` cases are already logged at their own level
                    // inside the handshake, INFO for the version gate and WARN otherwise, so they
                    // are not double-logged here. Expected, peer-driven failures are throttled per
                    // IP, while anything else keeps a plain WARN.
                    let msg = err.to_string();
                    if let Some(class) = log_throttle::classify_handshake_error(&msg) {
                        log_throttle::warn_throttled(
                            class,
                            ip,
                            &peer_label,
                            &format!("incoming conn error: {msg}"),
                        );
                    } else if msg.starts_with("SessionConfirmed rejected") {
                        debug!(peer = %peer_label, "incoming conn ended: {msg}");
                    } else {
                        warn!(peer = %peer_label, ?err, "incoming conn error");
                    }
                }
                // The slot releases itself: `handle_incoming_tracked` released it at
                // establishment, and dropping it covers every error path, as the reference
                // session bookkeeping expects.
            });
        }
    }
}

/// Opens an NTCP2 session to a remote peer for outbound traffic only.
///
/// `local_ri` is our serialized RouterInfo, sent to the peer in
/// SessionConfirmed.
pub async fn open_session(
    addr: &str,
    initiator_keys: &RouterKeys,
    responder_pub: &x25519::PublicKey,
    responder_ident_hash: &[u8; 32],
    responder_iv: &[u8; 16],
    local_ri: &[u8],
    variant: PqVariant,
) -> Result<mpsc::Sender<I2npOutbound>> {
    let (tx, mut rx) = mpsc::channel::<I2npOutbound>(64);
    let addr = addr.to_string();
    let ik = initiator_keys.clone();
    let rp = *responder_pub;
    let ident = *responder_ident_hash;
    let iv = *responder_iv;
    let lri = local_ri.to_vec();
    tokio::spawn(async move {
        if let Err(e) = session_task(&addr, &ik, &rp, &ident, &iv, &lri, variant, &mut rx, None).await {
            warn!(?e, "session task ended");
        }
    });
    Ok(tx)
}

/// Opens an NTCP2 session to a remote peer with inbound message support.
///
/// The TCP connection and the Noise_XK handshake are performed synchronously,
/// with timeouts, so the caller can be certain the session is established
/// before registering it; if the handshake fails, an error is returned.
///
/// When given, `hooks` receives the peer's RouterInfo from data-phase
/// RouterInfo blocks through `on_peer_router_info`.
///
/// The returned channel carries each inbound message together with the `msg_id`
/// and expiration from its wire header ([`InboundI2np`]), so the caller can
/// route it without inventing a new header.
#[allow(clippy::too_many_arguments)] // The argument list follows the reference protocol call one for one, which is plumbing rather than luxury.
pub async fn open_session_with_incoming(
    addr: &str,
    initiator_keys: &RouterKeys,
    responder_pub: &x25519::PublicKey,
    responder_ident_hash: &[u8; 32],
    responder_iv: &[u8; 16],
    local_ri: &[u8],
    variant: PqVariant,
    hooks: Option<std::sync::Arc<dyn TransportHooks>>,
) -> Result<(mpsc::Sender<I2npOutbound>, mpsc::Receiver<InboundI2np>)> {
    let (tx, rx, _backlog) = open_session_with_incoming_probed(
        addr,
        initiator_keys,
        responder_pub,
        responder_ident_hash,
        responder_iv,
        local_ri,
        variant,
        hooks,
    )
    .await?;
    Ok((tx, rx))
}

/// A form of [`open_session_with_incoming`] that also returns the session's writer
/// backlog probe (B), allowing the router to register it with the session channel
/// for `is_backlogged`.
#[allow(clippy::too_many_arguments)] // The protocol call fixes this argument list, so it is kept one for one as plain plumbing.
pub async fn open_session_with_incoming_probed(
    addr: &str,
    initiator_keys: &RouterKeys,
    responder_pub: &x25519::PublicKey,
    responder_ident_hash: &[u8; 32],
    responder_iv: &[u8; 16],
    local_ri: &[u8],
    variant: PqVariant,
    hooks: Option<std::sync::Arc<dyn TransportHooks>>,
) -> Result<(
    mpsc::Sender<I2npOutbound>,
    mpsc::Receiver<InboundI2np>,
    std::sync::Arc<SessionBacklog>,
)> {
    use tokio::time::timeout;

    let (tx_out, mut rx_out) = mpsc::channel::<I2npOutbound>(64);
    // Bounded to 16 slots so a stalled inbound consumer cannot buffer ~4 MiB
    // of max-size 64 KiB I2NP frames per outbound NTCP2 session.
    let (tx_in, rx_in) = mpsc::channel::<InboundI2np>(16);
    let backlog = std::sync::Arc::new(SessionBacklog::new());

    let canonical_addr = addr
        .parse::<std::net::SocketAddr>()
        .ok()
        .map(|sa| i2p_core::net::canonical_sockaddr(sa).to_string());
    let addr = canonical_addr.as_deref().unwrap_or(addr);
    debug!(%addr, "NTCP2: TCP connecting");
    let mut stream = timeout(Duration::from_secs(10), tokio::net::TcpStream::connect(addr))
        .await
        .map_err(|_| anyhow!("TCP connect timed out after 10s"))?
        .map_err(|e| anyhow!("TCP connect failed: {}", e))?;
    debug!(%addr, "NTCP2: TCP connected");
    // NTCP2 frames are small and latency-sensitive: Nagle holds a frame until the
    // previous one is acknowledged, which on small writes appears as extra round
    // trips. The incoming path and `session_task` already disable it, and the
    // outbound path was the one place that had forgotten.
    let _ = stream.set_nodelay(true);

    let hs = match timeout(
        Duration::from_secs(15),
        session::alice_handshake(
            &mut stream,
            initiator_keys,
            responder_pub,
            responder_ident_hash,
            responder_iv,
            local_ri,
            variant,
        ),
    )
    .await
    {
        Ok(Ok(hs)) => hs,
        Ok(Err(e)) => {
            // The reference behaviour records the router as unreachable as soon as
            // SessionCreated crypto processing fails, assuming a wrong `s` key, and
            // reschedules the endpoint at once. Routing the signal to the profile lets the
            // 8-minute backoff begin now instead of after two consecutive dial failures.
            if e.downcast_ref::<session::SessionCreatedCryptoFailure>()
                .is_some()
            {
                if let Some(h) = &hooks {
                    h.on_unreachable(*responder_ident_hash);
                }
            }
            return Err(e);
        }
        Err(_) => return Err(anyhow!("NTCP2 handshake timed out")),
    };

    debug!(%addr, "NTCP2: handshake complete, entering data phase");

    let mut send_mask = hs.send_mask;
    let recv_mask = hs.recv_mask;
    let our_ri = local_ri.to_vec();
    // Data-phase RouterInfo blocks flow onward to the hooks, as the reference
    // session forwards them to the NetDB; the session loop seals each block,
    // checking its signature against the block bytes, before it reaches this
    // channel.
    let (ri_tx, mut ri_rx) = mpsc::channel::<(VerifiedRouterInfo, bool)>(8);
    let peer_ri_wire = if let Some(h) = &hooks {
        let h = h.clone();
        let peer_key = *responder_ident_hash;
        tokio::spawn(async move {
            while let Some((ri, flood)) = ri_rx.recv().await {
                // The peer's RouterHash is the session's identity: a data-phase
                // RouterInfo may describe only the peer that signed it, and other
                // records are rejected in silence.
                if ri.get().identity.ident_hash() != &peer_key {
                    debug!(
                        actual = ?ri.get().identity.ident_hash(),
                        expected = ?peer_key,
                        "NTCP2: data-phase RouterInfo is for another router, dropped"
                    );
                    continue;
                }
                h.on_peer_router_info(peer_key, &ri, flood);
            }
        });
        Some(ri_tx)
    } else {
        None
    };
    let backlog_for_io = std::sync::Arc::clone(&backlog);
    tokio::spawn(async move {
        if let Err(e) = session::run_session_io(
            stream,
            &hs.k_ab,
            &hs.k_ba,
            &mut send_mask,
            recv_mask,
            &mut rx_out,
            Some(session::InboundSender::Raw(tx_in)),
            peer_ri_wire,
            Some(our_ri),
            true,
            &backlog_for_io,
        )
        .await
        {
            warn!(?e, "session I/O task ended");
        }
    });

    Ok((tx_out, rx_in, backlog))
}

/// Connects to a remote peer using its `RouterInfo`.
///
/// The NTCP2 address (`host` and `port`), static key (`s`) and IV (`i`) are
/// extracted from the RouterInfo, with every base64 value read in the I2P
/// alphabet, and a specification-compliant handshake follows.
pub async fn connect_via_router_info(
    initiator_keys: &RouterKeys,
    ri: &RouterInfo,
    local_ri: &[u8],
) -> Result<()> {
    let addr = ri
        .addresses
        .iter()
        .find(|a| matches!(a.transport, Transport::NTCP2))
        .ok_or_else(|| anyhow!("no NTCP2 address"))?;

    let s = addr
        .get_option("s")
        .ok_or_else(|| anyhow!("missing NTCP2 's' param"))?;
    let pk = i2p_core::i2p_base64::decode(s).map_err(|e| anyhow!("base64(s): {e}"))?;
    if pk.len() != 32 {
        return Err(anyhow!("bad pubkey length"));
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&pk);
    let responder_pub = x25519::PublicKey::from(arr);

    let host = addr.host().ok_or_else(|| anyhow!("missing host"))?;
    let port = addr.port().ok_or_else(|| anyhow!("missing port"))?;
    let addr_str = format!("{}:{}", host, port);

    // Option `i` is the 16-byte AES-CBC IV used to obfuscate ephemeral keys, encoded in the I2P base64 alphabet.
    let iv_bytes = addr
        .get_option("i")
        .and_then(|v| i2p_core::i2p_base64::decode(v).ok())
        .unwrap_or_else(|| vec![0u8; 16]);
    let mut responder_iv = [0u8; 16];
    responder_iv.copy_from_slice(&iv_bytes[..16.min(iv_bytes.len())]);

    // The AES-CBC obfuscation key is the peer's `IdentHash`, the SHA-256 digest of its identity.
    let responder_ident_hash = *ri.identity.ident_hash();

    // The `pq` option selects the hybrid variant (`3`, `4` or `5` for ML-KEM-512,
    // ML-KEM-768 or ML-KEM-1024). One convention publishes a single value, where
    // only 3..=5 is accepted and `v=2` still means classic, while another may
    // publish a comma-separated list, so the strongest valid entry is chosen.
    let peer_variant = addr
        .get_option("pq")
        .and_then(|v| {
            v.split(',')
                .filter_map(|p| p.trim().parse::<u8>().ok())
                .filter(|v| (3..=5).contains(v))
                .max()
        })
        .map(PqVariant::from_transport_version)
        .unwrap_or(PqVariant::Classic);
    // With a PQ variant available, one dial in four uses the classic handshake,
    // selected by `!(rng() & 0x03)`, as a small guard against PQ concentration;
    // the peer always accepts the classic form.
    let variant = if peer_variant.is_pq() && rand::random::<u8>().is_multiple_of(4) {
        PqVariant::Classic
    } else {
        peer_variant
    };

    let (_tx, _rx) = open_session_with_incoming(
        &addr_str,
        initiator_keys,
        &responder_pub,
        &responder_ident_hash,
        &responder_iv,
        local_ri,
        variant,
        None,
    )
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests;
