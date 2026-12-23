//! SSU2 transport wiring between the `SpecUdp` engine and `RouterContext` and
//! `Hooks`.
//!
//! - dual-transport startup (UDP listener, `run()` loop and RouterInfo
//!   refresher),
//! - inbound message dispatch into the same I2NP hooks as NTCP2,
//! - session registration and deregistration with the router context (one
//!   session per peer),
//! - outbound dialing for peers with a published SSU2 address.
//!
//! NAT traversal is fully wired: relay tags and introducers, the firewalled
//! (Charlie) and introducer (Bob) relay roles, Alice-side introductions,
//! and peer tests (msgs 1-7).

use crate::context::RouterContext;
use crate::hooks::Hooks;
use anyhow::{anyhow, Context as _};
use i2p_i2np::msg::{DatabaseStore, I2npMessage, I2npMessageType, STORE_TYPE_ROUTER_INFO};
use i2p_netdb::NetDb;
use i2p_transport_ntcp2::{I2npOutbound, TransportHooks};
use i2p_transport_ssu2::data_phase::{
    PeerTestEvent, RelayEvent, RelayIntroEvent, RelayRequestEvent, RelayResponseEvent,
};
use i2p_transport_ssu2::peer_test::{
    alice_decide_msg4, charlie_decide_msg2, peer_test_prefix, peer_test_validate_data1,
    peer_test_validate_data34,
};
use i2p_transport_ssu2::relay::{
    alice_relay_outcome, bob_intro_block, bob_response_block, charlie_intro_outcome,
    relay_conn_ids, AliceRelayOutcome, CharlieIntroOutcome,
};
use i2p_transport_ssu2::session_spec::SpecState;
use i2p_transport_ssu2::transport::{
    PeerTestInbound, SendAttempt, SpecUdp, TERMINATION_REASON_REPLACED_BY_NEW_SESSION,
};
use i2p_transport_ssu2::wire::{address_data, relay_request_block, relay_request_signed_data};
use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, RwLock};
use std::time::Duration;
use tokio::sync::Mutex;
use tracing::{debug, info, trace, warn};

/// How long to wait for an outbound SSU2 handshake to reach `Established`,
/// following the SessionRequest, Retry, SessionCreated and SessionConfirmed
/// sequence.
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(15);

/// RouterInfo refresh cadence for the SessionConfirmed payload. Peers reject
/// RouterInfos older than roughly 90 min, and 10 min matches the usual
/// republish cadence.
const RI_REFRESH_INTERVAL: Duration = Duration::from_secs(60);

/// The 1 hour for which an introducer session is published after creation.
const INTRODUCER_DURATION_SECS: u64 = 3600;
/// The published `iexp` value, 80 minutes after session creation.
const INTRODUCER_EXPIRATION_SECS: u64 = 4800;
/// The maximum of 3 introducers that may be published.
const MAX_INTRODUCERS: usize = 3;
/// New-session registration workers: `consume` routes the first frames of an
/// unregistered connID here so their Ed25519 `RouterInfo` check and the `register`
/// chain cannot stall the cells of already-registered sessions.
const REGISTRATION_WORKERS: usize = 4;
/// Queue depth of one registration worker. The cold path is rare, so 64
/// in-flight frames per shard backpressure the engine long before any frame is
/// dropped.
const REGISTRATION_QUEUE_DEPTH: usize = 64;

/// Registered session pumps, mapping conn_id to the peer public key, whether
/// we dialed the session, and its creation time in seconds.
///
/// A synchronous `std::sync::RwLock`: the consume hot path reads this table on
/// every inbound frame, and a std lock never parks the Tokio task. Guards are held
/// only for short critical sections and never across an `.await`.
type SessionTable = Arc<RwLock<HashMap<u64, ([u8; 32], bool, u64)>>>;
/// The read guard type over the session table.
type SessionReadGuard<'a> = std::sync::RwLockReadGuard<'a, HashMap<u64, ([u8; 32], bool, u64)>>;
/// The write guard type over the session table.
type SessionWriteGuard<'a> = std::sync::RwLockWriteGuard<'a, HashMap<u64, ([u8; 32], bool, u64)>>;
/// Rejected `(target hash, relay tag)` pairs together with the time each was
/// rejected.
type BadTagTable = Arc<Mutex<HashMap<([u8; 32], u32), u64>>>;
/// Fallback dial candidate tuple: endpoint, static key, intro key, identity
/// hash, target hash and an optional port.
type DialCandidate = (
    SocketAddr,
    [u8; 32],
    [u8; 32],
    [u8; 32],
    [u8; 32],
    Option<u16>,
);

/// How often the Alice driver starts a new peer test, following the periodic
/// peer-test rule.
const PEER_TEST_INTERVAL_SECS: u64 = 180;
/// A peer test that has not progressed for this long is dropped.
const PEER_TEST_TIMEOUT_SECS: u64 = 45;
/// Distinct outgoing SSU2 peers that must agree on an external IP before it is
/// adopted as `Source::Peer` (prevents a single malicious peer from spoofing our RI).
const PEER_IP_QUORUM: usize = 2;
/// Distinct outgoing SSU2 peers that must agree on a new external IP (and outvote
/// the previous one in the recent window) to rotate a `Source::Peer` address.
const PEER_IP_ROTATION_QUORUM: usize = 3;
/// Bounded recent peer-vote window per address family.
const PEER_IP_WINDOW: usize = 16;

/// Bounded per-family tracker of external IP votes reported by outgoing SSU2 peers.
struct FamilyVoteWindow<T: Copy + Eq + std::hash::Hash> {
    entries: std::collections::VecDeque<([u8; 32], T)>,
}

impl<T: Copy + Eq + std::hash::Hash> Default for FamilyVoteWindow<T> {
    fn default() -> Self {
        Self {
            entries: std::collections::VecDeque::new(),
        }
    }
}

impl<T: Copy + Eq + std::hash::Hash> FamilyVoteWindow<T> {
    fn count(&self, ip: T) -> usize {
        self.entries.iter().filter(|(_, v)| *v == ip).count()
    }

    fn record_and_decide(
        &mut self,
        peer_pk: [u8; 32],
        candidate: T,
        current: Option<T>,
        source: crate::external_ip::Source,
    ) -> Option<T> {
        self.entries.retain(|(pk, _)| *pk != peer_pk);
        if self.entries.len() >= PEER_IP_WINDOW {
            self.entries.pop_front();
        }
        self.entries.push_back((peer_pk, candidate));

        match (current, source) {
            (None, _) => (self.count(candidate) >= PEER_IP_QUORUM).then_some(candidate),
            (Some(old), crate::external_ip::Source::Peer) if old != candidate => {
                let new_votes = self.count(candidate);
                let old_votes = self.count(old);
                (new_votes >= PEER_IP_ROTATION_QUORUM && new_votes > old_votes)
                    .then_some(candidate)
            }
            _ => None,
        }
    }
}

/// Per-family external IP vote tracker for SSU2 peer observations.
#[derive(Default)]
struct PeerIpVotes {
    v4: FamilyVoteWindow<std::net::Ipv4Addr>,
    v6: FamilyVoteWindow<std::net::Ipv6Addr>,
}

/// These govern Alice-side introductions: how often one is attempted, how long
/// the RelayResponse is awaited, and how long each target router is backed off.
const INTRO_INTERVAL_SECS: u64 = 90;
const INTRO_TIMEOUT_SECS: u64 = 30;
const INTRO_RETRY_SECS: u64 = 120;
/// A rejected `(target, tag)` pair is skipped for this long because the
/// target's published session with that introducer is stale (code 5).
const INTRO_BAD_TAG_SECS: u64 = 300;
/// In the introducer (Bob) role, forwarded RelayRequests whose response never
/// arrived are dropped after this long, keyed by the nonce-to-Alice mapping kept
/// for the return path.
const RELAY_FWD_TIMEOUT_SECS: u64 = 120;

/// Peer test role, following the message flow in which Alice asks Bob and Bob
/// forwards to Charlie.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum PtRole {
    Alice,
    Bob,
    Charlie,
}

/// One pending peer test, keyed by nonce and kept in the peer-test registry.
#[derive(Clone, Debug)]
struct PtState {
    role: PtRole,
    /// The out-of-session link connID for the Alice and Charlie roles.
    link: Option<u64>,
    /// In the Alice role, Bob's hash; in the Charlie role, Bob's hash as well.
    peer_hash: [u8; 32],
    /// In the Bob role, Alice's session and hash.
    alice_conn: Option<u64>,
    /// In the Alice role, the endpoint claimed in msg 1, published once msg 5
    /// proves it.
    claimed: Option<SocketAddr>,
    /// In the Alice role, Charlie's endpoint and intro key, learned from msg 4.
    charlie_ep: Option<SocketAddr>,
    /// Charlie-signed data forwarded in msgs 6 and 7.
    charlie_data: Vec<u8>,
    msg5_received: bool,
    msg6_sent: bool,
    msg5_resends: u8,
    last_send: u64,
    created: u64,
}

/// Returns the canonical `SocketAddr` only when it is a publicly routable
/// non-zero endpoint (rejecting loopback, private RFC1918, link-local, CGNAT,
/// multicast, unspecified, and reserved ranges, including IPv4-mapped IPv6).
fn public_ssu2_endpoint(ep: SocketAddr) -> Option<SocketAddr> {
    let ep = i2p_core::net::canonical_sockaddr(ep);
    if ep.port() == 0
        || ep.ip().is_unspecified()
        || i2p_transport_ssu2::transport::is_reserved_range(&ep)
        || !i2p_core::router_info::is_globally_routable_host(&ep.ip().to_string())
    {
        return None;
    }
    Some(ep)
}

/// Handle to the running SSU2 transport. Cloning it is cheap, and it is shared
/// with the session establisher for outbound dialing.
#[derive(Clone)]
pub struct Ssu2Handle {
    spec: SpecUdp,
    ctx: RouterContext,
    netdb: NetDb,
    /// Registered session pumps, mapping conn_id to the peer public key, whether
    /// we dialed the session, and its creation time in seconds since the epoch. They
    /// are used to issue introducer relay-tag requests and to publish introducers,
    /// for outgoing sessions only.
    registered: SessionTable,
    /// Conn IDs whose registration a newer session displaced, recorded with the
    /// time the pump tore down after the sender swap. Inbound frames on a superseded
    /// connID must never re-elect it over the live session, and the reference rule
    /// terminates the displaced session with reason 22. Values are seconds since the
    /// epoch and are pruned after an hour.
    superseded: Arc<Mutex<HashMap<u64, u64>>>,
    /// The pending peer tests, each keyed by its nonce.
    peer_tests: Arc<Mutex<HashMap<u32, PtState>>>,
    /// Pending Alice-side introductions keyed by nonce, for a firewalled target
    /// reachable through an introducer with which we hold a session.
    intro_pending: Arc<Mutex<HashMap<u32, IntroPending>>>,
    /// The last introduction attempt per target router hash, used for rate
    /// limiting.
    intro_attempts: Arc<Mutex<HashMap<[u8; 32], u64>>>,
    /// Rejected `(target hash, relay tag)` pairs, skipped for `INTRO_BAD_TAG_SECS`
    /// because the introducer no longer holds a session for that tag, which is
    /// code 5 `BobRelayTagNotFound`.
    intro_bad_tags: BadTagTable,
    /// In the introducer (Bob) role, the RelayRequests forwarded to Charlie, keyed
    /// by relay nonce and holding Alice's session connection and its creation time in
    /// seconds; Charlie's RelayResponse is relayed back to Alice verbatim.
    relay_fwd: Arc<Mutex<HashMap<u32, (u64, u64)>>>,
    /// RelayResponse events from session pumps. A dedicated task processes them
    /// because the handler awaits `register`, which spawns the pump; routing these
    /// events through a channel keeps the future graph acyclic and `Send`.
    relay_resp_tx: tokio::sync::mpsc::UnboundedSender<(u64, RelayResponseEvent)>,
    /// Ready I2NP events the consumer could not attribute to a peer, either because
    /// the engine already forgot the session or the sender is absent from the
    /// NetDB. They are dropped and counted instead of vanishing at a `continue`.
    inbound_unrouted: Arc<AtomicUsize>,
    /// Recent per-family external IP votes reported by outgoing SSU2 peers.
    peer_ip_votes: Arc<Mutex<PeerIpVotes>>,
}

/// One pending introduction on the Alice side: the firewalled target and the
/// introducer session over which the RelayRequest was sent.
#[derive(Clone, Debug)]
struct IntroPending {
    charlie_pk: [u8; 32],
    charlie_hash: [u8; 32],
    relay_tag: u32,
    bob_hash: [u8; 32],
    created: u64,
}

/// Starts the SSU2 transport: binds UDP, then spawns the engine, the inbound
/// consumer and the RouterInfo refresher.
pub async fn spawn(
    tasks: &mut tokio::task::JoinSet<anyhow::Result<()>>,
    ctx: &RouterContext,
    netdb: &NetDb,
    hooks: Hooks,
) -> anyhow::Result<Ssu2Handle> {
    let cfg = ctx.config().clone();
    let bind = format!("{}:{}", cfg.ssu2_bind_host, cfg.ssu2_bind_port);
    let (sock, sock_v4) = i2p_transport_ssu2::bind_udp_pair_for_bandwidth(
        &cfg.ssu2_bind_host,
        cfg.ssu2_bind_port,
        cfg.bandwidth_in_kbps.max(cfg.bandwidth_out_kbps),
    )
    .await
    .with_context(|| format!("SSU2 UDP bind {bind} failed"))?;
    let sock = Arc::new(sock);
    let sock_v4 = sock_v4.map(Arc::new);
    let local = sock.local_addr()?;

    let keys = ctx.keys();
    let (spec, rx) = SpecUdp::new_with_sockets(
        sock,
        sock_v4,
        keys.ssu2_static_secret(),
        keys.ssu2_intro_key(),
        *ctx.identity().ident_hash(),
        Vec::new(),
    );
    // Publish the families the bound UDP socket actually serves: a wildcard
    // fallback to 0.0.0.0 reports IPv4 only, and the first own RouterInfo handed to
    // the engine must already reflect it.
    ctx.set_ssu2_bound_families((spec.supports_family(false), spec.supports_family(true)));
    spec.set_own_ri(ctx.local_routerinfo_bytes().await).await;
    // Engine tuning comes from the configuration; unset fields take the shared
    // defaults, 165 s idle, 52 min token age and 64 half-open sessions, as well as
    // the engine's lower bounds.
    let tuning = cfg.effective_ssu2_tuning();
    spec.set_tuning(
        tuning.idle_timeout_secs,
        tuning.token_max_age_secs,
        tuning.half_open_limit,
    );
    // The banned-endpoint check runs before answering a new inbound SSU2 session,
    // and the list is fed by handshake violations from the
    // `SessionEvent::BanEndpoint` drain below.
    {
        let bans = hooks.banned_ips.clone();
        let blocklist = ctx.blocklist().clone();
        spec.set_ingress_ban_check(std::sync::Arc::new(move |ip| {
            bans.is_banned(ip) || blocklist.is_ip_blocked(ip)
        }));
    }
    // Path MTU: an explicit `ssu2_mtu4` or `ssu2_mtu6` wins; otherwise the
    // interface MTU of the bind address is used, and failing that 1500. It sizes
    // every session's per-datagram payload budget, while SessionConfirmed receives
    // its own per-family ceiling in the same unit, a full IP packet, so an IPv6
    // tunnel cap must not fragment IPv4 confirmations needlessly and neither
    // ceiling may exceed its path.
    let (mtu4, mtu6) = crate::mtu::effective_pair(&cfg);
    spec.set_mtu(mtu4, mtu6);
    spec.set_confirm_mtu_pair(mtu4, mtu6);
    // PQ hybrid SSU2 (the ssu2-hybrid specification): accept version-4
    // SessionRequests and allow hybrid dials towards `pq=4` peers, gated by MTU
    // downstream.
    spec.set_pq_enabled(cfg.ssu2_pq);
    tracing::info!(enabled = cfg.ssu2_pq, "SSU2 PQ hybrid (ML-KEM-768)");
    tracing::info!(
        mtu4 = spec.mtu_for(false),
        mtu6 = spec.mtu_for(true),
        payload4 = spec.max_payload_for(false),
        payload6 = spec.max_payload_for(true),
        "SSU2 path MTU (ssu2_mtu4/6, else the interface MTU)"
    );

    let (relay_resp_tx, mut relay_resp_rx) =
        tokio::sync::mpsc::unbounded_channel::<(u64, RelayResponseEvent)>();
    let handle = Ssu2Handle {
        spec: spec.clone(),
        ctx: ctx.clone(),
        netdb: netdb.clone(),
        registered: Arc::new(RwLock::new(HashMap::new())),
        superseded: Arc::new(Mutex::new(HashMap::new())),
        peer_tests: Arc::new(Mutex::new(HashMap::new())),
        intro_pending: Arc::new(Mutex::new(HashMap::new())),
        intro_attempts: Arc::new(Mutex::new(HashMap::new())),
        intro_bad_tags: Arc::new(Mutex::new(HashMap::new())),
        relay_fwd: Arc::new(Mutex::new(HashMap::new())),
        relay_resp_tx,
        inbound_unrouted: Arc::new(AtomicUsize::new(0)),
        peer_ip_votes: Arc::new(Mutex::new(PeerIpVotes::default())),
    };

    // The SSU2 engine stays aligned with RouterInfo whenever the cached MTU
    // resolution refreshes, whether by TTL expiry, external IP change or
    // configuration hot-apply.
    {
        let h = handle.clone();
        ctx.set_mtu_listener(Arc::new(move |mtu4, mtu6| {
            h.apply_mtu(mtu4, mtu6);
        }));
    }

    // In-band uplink consensus feeds the published RouterInfo. The engine calls
    // this from its datagram and tick paths, so the hook takes only short
    // `StdMutex` locks, never awaits and never re-enters the engine.
    {
        let ctx = ctx.clone();
        spec.set_uplink_probe_callback(Arc::new(move |v4, v6| {
            ctx.note_ssu2_probed_uplink(v4, v6);
        }));
    }

    // On a firewalled router (`eRouterStatusFirewalled`), every outgoing session
    // asks for a relay tag when the target `IsIntroducer`. The engine consumes the
    // flag per connect.
    spec.set_relay_tag_request(true);

    // In the introducer (Bob) role, once this router advertises a dialable
    // address it can relay for firewalled peers: it issues a per-session random
    // relay tag to inbound sessions that ask, and routes incoming RelayRequests to
    // the tagged session through `SpecUdp::find_relay_session`.
    spec.set_relay_enabled(cfg.advertise_direct);

    // The receive loop is supervised so that a transient engine failure does not
    // take the whole router down; a panic used to abort main through `join_next`.
    {
        let spec = spec.clone();
        tasks.spawn(async move {
            loop {
                let s = spec.clone();
                match tokio::spawn(async move { s.run().await }).await {
                    Ok(()) => warn!("SSU2 receive loop exited, restarting"),
                    Err(e) => warn!(?e, "SSU2 receive loop panicked, restarting"),
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
    }

    // The inbound message consumer handles peer resolution and hook dispatch.
    {
        let h = handle.clone();
        let hooks = hooks.clone();
        tasks.spawn(async move {
            h.consume(rx, hooks).await;
            Ok(())
        });
    }

    // Engine events feed router state: endpoints whose published `s` mismatched
    // the handshake key are banned, and host-mismatching peers are marked duplicated
    // when their RouterInfo is stale against the NetDB copy.
    {
        let spec = spec.clone();
        let hooks = hooks.clone();
        let ctx = ctx.clone();
        tasks.spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_millis(250));
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                iv.tick().await;
                for ev in spec.drain_session_events().await {
                    match ev {
                        i2p_transport_ssu2::session_spec::SessionEvent::BanEndpoint(ep) => {
                            hooks.banned_ips.ban(ep.ip());
                            warn!(endpoint = %ep, "SSU2: banned endpoint (published s mismatch)");
                        }
                        i2p_transport_ssu2::session_spec::SessionEvent::HostMismatch {
                            peer,
                            ri_timestamp,
                        } => {
                            // Duplication is recorded only when the received RouterInfo is older than the
                            // stored NetDB copy by more than `NETDB_EXPIRATION_TIMEOUT_THRESHOLD` (2 min);
                            // otherwise it is merely logged.
                            let stored = hooks
                                .netdb
                                .find_by_identity_hash(&peer)
                                .await
                                .map(|ri| ri.timestamp);
                            if crate::hooks::host_mismatch_is_stale(ri_timestamp, stored) {
                                ctx.profiles().mark_duplicated(&peer).await;
                                warn!(peer = ?peer, "SSU2: peer marked duplicated (stale RI host mismatch)");
                            } else {
                                debug!(peer = ?peer, "SSU2: host mismatch with fresh RI (logged only)");
                            }
                        }
                    }
                }
            }
        });
    }

    // Periodic RouterInfo refresh keeps the SessionConfirmed payload fresh,
    // because Bob's NetDB learns our introducers only from the RouterInfo with which
    // we handshake.
    {
        let spec = spec.clone();
        let ctx = ctx.clone();
        tasks.spawn(async move {
            let mut iv = tokio::time::interval(RI_REFRESH_INTERVAL);
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            iv.tick().await; // The first tick fires immediately.
            let notify = ctx.ri_publish_notify();
            loop {
                tokio::select! {
                    _ = iv.tick() => {}
                    _ = notify.notified() => {}
                }
                spec.set_own_ri(ctx.local_routerinfo_bytes().await).await;
                debug!("SSU2 RouterInfo refreshed for SessionConfirmed");
            }
        });
    }

    info!(%local, "SSU2 transport listening");
    {
        let h = handle.clone();
        tasks.spawn(async move {
            while let Some((conn, resp)) = relay_resp_rx.recv().await {
                h.handle_relay_response(conn, resp).await;
            }
            Ok(())
        });
    }
    handle.spawn_introducer_maintenance(tasks);
    handle.spawn_peer_testing(tasks);
    handle.spawn_introduction(tasks);
    Ok(handle)
}

/// Categorized outcome of [`Ssu2Handle::dial_with_timeout`] so callers can
/// distinguish a local half-open cap or a local timeout from a remote failure
/// without parsing error strings.
#[derive(Debug)]
pub enum Ssu2DialError {
    HalfOpenLimitReached(usize),
    HandshakeTimeout,
    Failed(anyhow::Error),
}

impl std::fmt::Display for Ssu2DialError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::HalfOpenLimitReached(limit) => {
                write!(f, "SSU2 half-open session limit reached ({limit})")
            }
            Self::HandshakeTimeout => write!(f, "SSU2 handshake timeout"),
            Self::Failed(e) => write!(f, "{e}"),
        }
    }
}

impl std::error::Error for Ssu2DialError {}

impl Ssu2Handle {
    /// Returns `(outbound_half_open, effective_half_open_limit)` from the live SSU2 engine.
    pub fn outbound_half_open_stats(&self) -> (usize, usize) {
        self.spec.outbound_half_open_stats()
    }

    /// Re-applies live engine tuning from a possibly changed configuration
    /// (`ssu2_idle_timeout_secs`, `ssu2_token_max_age_secs`,
    /// `ssu2_half_open_limit`). The web console settings form uses this path.
    pub fn apply_tuning(&self, cfg: &i2p_config::Config) {
        let tuning = cfg.effective_ssu2_tuning();
        self.spec.set_tuning(
            tuning.idle_timeout_secs,
            tuning.token_max_age_secs,
            tuning.half_open_limit,
        );
    }

    /// The configured path MTU for an address family, from `ssu2.mtu4` or
    /// `ssu2.mtu6`, where 0 means unset.
    pub fn mtu_for(&self, ipv6: bool) -> usize {
        self.spec.mtu_for(ipv6)
    }

    /// The `SessionConfirmed` fragmentation ceiling for an address family, in full
    /// IP bytes (see [`SpecUdp::set_confirm_mtu_pair`]).
    pub fn confirm_mtu_for(&self, ipv6: bool) -> usize {
        self.spec.confirm_mtu_for(ipv6)
    }

    /// Whether the engine's UDP socket can carry a given address family: dial
    /// selection must not offer an IPv6-only peer to a socket bound to one family.
    pub fn supports_family(&self, ipv6: bool) -> bool {
        self.spec.supports_family(ipv6)
    }

    /// Hot-applies the resolved path MTU for both families: new sessions pick it
    /// up, the `SessionConfirmed` ceiling follows, and no restart is needed.
    /// Existing sessions keep their own ramped budget, exactly as when `ssu2_mtu4`
    /// changes at startup.
    pub fn apply_mtu(&self, mtu4: usize, mtu6: usize) {
        let before = (self.spec.mtu_for(false), self.spec.mtu_for(true));
        self.spec.set_mtu(mtu4, mtu6);
        self.spec
            .set_confirm_mtu_pair(self.spec.mtu_for(false), self.spec.mtu_for(true));
        let after = (self.spec.mtu_for(false), self.spec.mtu_for(true));
        if before != after {
            tracing::info!(
                old_v4 = before.0,
                old_v6 = before.1,
                mtu4 = after.0,
                mtu6 = after.1,
                "SSU2 path MTU hot-applied"
            );
        }
    }

    /// Forgets the in-band uplink consensus: a changed bind host or changed
    /// `ssu2_mtu*` describes a different path, so samples collected for the old
    /// path must not keep capping the new one.
    pub fn reset_uplink_consensus(&self) {
        self.spec.reset_uplink_consensus();
    }

    /// A test-only handle over a bare engine, letting router-level tests exercise
    /// hot-apply paths without starting the transport.
    #[cfg(test)]
    pub(crate) fn test_handle(
        spec: i2p_transport_ssu2::transport::SpecUdp,
        ctx: RouterContext,
    ) -> Ssu2Handle {
        let (relay_resp_tx, _rx) = tokio::sync::mpsc::unbounded_channel();
        Ssu2Handle {
            spec,
            ctx,
            netdb: NetDb::new(),
            registered: Arc::new(RwLock::new(HashMap::new())),
            superseded: Arc::new(Mutex::new(HashMap::new())),
            peer_tests: Arc::new(Mutex::new(HashMap::new())),
            intro_pending: Arc::new(Mutex::new(HashMap::new())),
            intro_attempts: Arc::new(Mutex::new(HashMap::new())),
            intro_bad_tags: Arc::new(Mutex::new(HashMap::new())),
            relay_fwd: Arc::new(Mutex::new(HashMap::new())),
            relay_resp_tx,
            inbound_unrouted: Arc::new(AtomicUsize::new(0)),
            peer_ip_votes: Arc::new(Mutex::new(PeerIpVotes::default())),
        }
    }

    /// Number of live SSU2 session pumps, counted by connID.
    ///
    /// The router's session registry is keyed by peer and holds **one** entry per
    /// peer regardless of transport, so `session_count` alone cannot be compared with
    /// the number of NTCP2 sockets. This counter makes the split observable:
    /// `session_count - ssu2_sessions` is the upper bound for NTCP2 entries, since a
    /// peer may hold both transports and then counts once in the registry.
    pub async fn registered_session_count(&self) -> usize {
        self.registered_read().len()
    }

    /// Events the SSU2 engine dropped because the router's inbound channel was
    /// full.
    pub fn inbound_dropped(&self) -> usize {
        self.spec.inbound_dropped()
    }

    /// Ready I2NP events the consumer dropped because it could not attribute them
    /// to a peer, either an unknown session or a sender absent from the NetDB. They
    /// are counted apart from the transport's channel overflow and from the
    /// router's dispatch-lane drops.
    pub fn inbound_unrouted(&self) -> usize {
        self.inbound_unrouted.load(Ordering::Relaxed)
    }

    /// I2NP messages the transport gave up on because the session was gone, the
    /// queue reached its bound, or a partial send failed.
    pub fn send_queue_dropped(&self) -> usize {
        self.spec.send_queue_dropped()
    }

    /// The count of datagrams dropped because a receive worker queue was full.
    pub fn recv_dropped(&self) -> usize {
        self.spec.recv_dropped()
    }

    /// Errors observed while receiving UDP datagrams.
    pub fn recv_errors(&self) -> usize {
        self.spec.recv_errors()
    }

    /// Aggregate per-session send-queue backlog, measured in messages, bytes and
    /// age.
    pub async fn send_queue_stats(&self) -> i2p_transport_ssu2::transport::SendQueueStats {
        self.spec.send_queue_stats().await
    }

    /// The engine's current MTU snapshot, prepared for `/api/status`.
    pub async fn mtu_snapshot(&self) -> i2p_transport_ssu2::transport::Ssu2MtuSnapshot {
        self.spec.mtu_snapshot().await
    }

    /// A single-pass capture of both the send-queue backlog and the MTU snapshot.
    pub async fn status_snapshots(
        &self,
    ) -> (
        i2p_transport_ssu2::transport::SendQueueStats,
        i2p_transport_ssu2::transport::Ssu2MtuSnapshot,
    ) {
        self.spec.status_snapshots().await
    }

    /// Per-peer MTU for one `/api/peers` page.
    ///
    /// Peers are keyed by their session identity public key, the same key the profile
    /// registry and `registered` use, and resolved to the current connID before the
    /// engine is queried, so only sessions on the page are touched.
    pub async fn peer_mtus(
        &self,
        peer_keys: &[[u8; 32]],
    ) -> std::collections::HashMap<[u8; 32], i2p_transport_ssu2::transport::PeerMtuInfo> {
        let mut out = std::collections::HashMap::new();
        if peer_keys.is_empty() {
            return out;
        }
        let wanted: std::collections::HashSet<[u8; 32]> = peer_keys.iter().copied().collect();
        let conns: Vec<(u64, [u8; 32])> = {
            let reg = self.registered_read();
            reg.iter()
                .filter(|(_, (pk, _, _))| wanted.contains(pk))
                .map(|(conn, (pk, _, _))| (*conn, *pk))
                .collect()
        };
        if conns.is_empty() {
            return out;
        }
        let conn_ids: Vec<u64> = conns.iter().map(|(conn, _)| *conn).collect();
        let by_conn = self.spec.session_mtu_by_conn(&conn_ids).await;
        for (conn, pk) in conns {
            if let Some(info) = by_conn.get(&conn) {
                out.insert(pk, *info);
            }
        }
        out
    }

    /// Test-only: publishes a registered peer-to-connID mapping without a live
    /// pump, so the console's per-peer MTU path can be exercised.
    #[cfg(test)]
    pub(crate) async fn test_register_peer(&self, conn_id: u64, peer: [u8; 32]) {
        self.registered_write().insert(conn_id, (peer, false, 0));
    }

    /// Terminates every registered SSU2 session with `peer_pk` and returns true
    /// when at least one connID received a termination. The idle-session reaper
    /// (`spawn_session_reaper`) uses this because the pool must not grow to the size
    /// of the whole NetDB, since every session costs a pump task and 15 s keepalives
    /// keep it alive forever. Dial-on-demand re-establishes the session whenever it
    /// is actually needed again.
    pub async fn close_peer_sessions(&self, peer_pk: &[u8; 32], reason: u8) -> bool {
        let conns: Vec<u64> = {
            let reg = self.registered_read();
            reg.iter()
                .filter(|(_, (pk, _, _))| pk == peer_pk)
                .map(|(c, _)| *c)
                .collect()
        };
        let mut closed = false;
        for conn in conns {
            match self.spec.close(conn, reason).await {
                Ok(()) => closed = true,
                Err(e) => debug!(conn, ?e, "close_peer_sessions: session already closing"),
            }
        }
        if closed {
            // The transport owns the peer entry, so closing the connection must also drop
            // our route to the peer. Without this the registry entry and its send pump
            // survive the connection: measured on the 12 h soak of 2026-11-30, the reaper
            // closed 24 sessions every 30 s while `session_count` never fell (4 451 to 4 478
            // to 4 465), and the quietest candidate age grew by exactly one tick each pass,
            // so the same dead peers were re-closed forever while each kept a channel, a
            // profile and a pump alive.
            //
            // `remove_session_if` keeps a concurrent replacement intact: only the sender
            // being torn down is removed.
            if let Some(tx) = self.ctx.session_sender(peer_pk).await {
                self.ctx.remove_session_if(peer_pk, &tx).await;
            }
        }
        closed
    }

    /// Dials a peer over SSU2 and waits for the handshake to complete.
    ///
    /// `peer_static` is the `s` option address (X25519), `peer_intro` the `i` option
    /// intro key, and `peer_ident_hash` the peer's RouterHash, the identity used for
    /// Initiates an outbound SSU2 session using a caller-specified handshake timeout
    /// (clamped to [`HANDSHAKE_TIMEOUT`]).
    ///
    /// Returns `Ok(handshake_rtt_ms)` measuring strictly the network handshake phase
    /// (excluding session registration and pending-buffer flush). On timeout or future
    /// cancellation before establishment, pending handshake state, watchers, and
    /// half-open accounting are cleaned up safely.
    #[allow(clippy::too_many_arguments)]
    pub async fn dial_with_timeout(
        &self,
        addr: SocketAddr,
        peer_static: [u8; 32],
        peer_intro: [u8; 32],
        peer_ident_hash: [u8; 32],
        peer_mtu: Option<u16>,
        pq_version: u8,
        fallback_pq512: bool,
        candidate_timeout: Duration,
    ) -> std::result::Result<u64, Ssu2DialError> {
        struct PendingDialAbortGuard {
            spec: SpecUdp,
            conn_id: u64,
            armed: bool,
        }
        impl Drop for PendingDialAbortGuard {
            fn drop(&mut self) {
                if self.armed {
                    let spec = self.spec.clone();
                    let conn_id = self.conn_id;
                    if let Ok(rt) = tokio::runtime::Handle::try_current() {
                        rt.spawn(async move {
                            let _ = spec.abort_pending_handshake(conn_id).await;
                        });
                    }
                }
            }
        }

        let dial_start = std::time::Instant::now();
        let conn_id = match self
            .spec
            .connect_with_mtu_and_version_fallback(
                addr,
                x25519_dalek::PublicKey::from(peer_static),
                peer_intro,
                peer_ident_hash,
                peer_mtu,
                pq_version,
                fallback_pq512,
            )
            .await
        {
            Ok(id) => id,
            Err(e) => {
                if let Some(lim) =
                    e.downcast_ref::<i2p_transport_ssu2::transport::HalfOpenLimitReached>()
                {
                    return Err(Ssu2DialError::HalfOpenLimitReached(lim.limit));
                }
                return Err(Ssu2DialError::Failed(e.context("session request failed")));
            }
        };

        let mut abort_guard = PendingDialAbortGuard {
            spec: self.spec.clone(),
            conn_id,
            armed: true,
        };

        let capped_timeout = candidate_timeout.min(HANDSHAKE_TIMEOUT).max(Duration::from_millis(1));
        let deadline = tokio::time::Instant::now() + capped_timeout;
        // Wait for the engine's state broadcast instead of sampling `state()` every
        // 100 ms; a handshake completes in one RTT, so polling added up to 100 ms
        // to every dial and woke 10 times per second.
        let wait_res: std::result::Result<(), Ssu2DialError> =
            match self.spec.watch_state(conn_id).await {
                Some(mut events) => loop {
                    match *events.borrow_and_update() {
                        SpecState::Established => break Ok(()),
                        SpecState::Closed => {
                            break Err(Ssu2DialError::Failed(anyhow!(
                                "SSU2 handshake aborted (session closed)"
                            )));
                        }
                        _ => {}
                    }
                    match tokio::time::timeout_at(deadline, events.changed()).await {
                        Ok(Ok(())) => continue,
                        // The watcher channel closed, so fall back to one last read.
                        Ok(Err(_)) => match self.spec.state(conn_id).await {
                            Some(SpecState::Established) => break Ok(()),
                            _ => {
                                break Err(Ssu2DialError::Failed(anyhow!(
                                    "SSU2 handshake aborted (session closed)"
                                )));
                            }
                        },
                        Err(_) => break Err(Ssu2DialError::HandshakeTimeout),
                    }
                },
                None => Err(Ssu2DialError::Failed(anyhow!(
                    "SSU2 handshake aborted (session closed)"
                ))),
            };

        if let Err(err) = wait_res {
            abort_guard.armed = false;
            // If the session raced to Established right as our timer fired, keep it
            // and finish registration instead of tearing down a working session.
            if !self.spec.abort_pending_handshake(conn_id).await {
                return Err(err);
            }
        } else {
            abort_guard.armed = false;
            self.spec.forget_state_watch(conn_id).await;
        }

        // Capture pure network handshake latency before NetDB/register/flush work.
        let handshake_rtt_ms = dial_start.elapsed().as_millis() as u64;

        // The peer's RouterInfo must be known before the session is registered, and
        // the session key is its RouterHash (one peer identifier). The handshake
        // has already authenticated that hash.
        if self
            .netdb
            .find_by_identity_hash(&peer_ident_hash)
            .await
            .is_none()
        {
            return Err(Ssu2DialError::Failed(anyhow!(
                "no RouterInfo for peer ident hash"
            )));
        }
        self.register(conn_id, peer_ident_hash, true).await;
        if !self.ctx.has_session(&peer_ident_hash).await {
            return Err(Ssu2DialError::Failed(anyhow!(
                "SSU2 session registration did not publish a live route"
            )));
        }
        Ok(handshake_rtt_ms)
    }

    /// Initiates an outbound SSU2 session to `addr` and waits for completion of
    /// the Noise XK handshake. On success the session is registered and its send pump
    /// started.
    #[allow(clippy::too_many_arguments)]
    pub async fn dial(
        &self,
        addr: SocketAddr,
        peer_static: [u8; 32],
        peer_intro: [u8; 32],
        peer_ident_hash: [u8; 32],
        peer_mtu: Option<u16>,
        pq_version: u8,
        fallback_pq512: bool,
    ) -> anyhow::Result<()> {
        self.dial_with_timeout(
            addr,
            peer_static,
            peer_intro,
            peer_ident_hash,
            peer_mtu,
            pq_version,
            fallback_pq512,
            HANDSHAKE_TIMEOUT,
        )
        .await
        .map(|_| ())
        .map_err(|e| anyhow!("{e}"))
    }

    /// The inbound consumer loop resolves the session peer, lazily registers the
    /// session on first traffic, and dispatches messages into the shared I2NP hooks,
    /// the same handlers as NTCP2.
    async fn consume(
        &self,
        mut rx: tokio::sync::mpsc::Receiver<i2p_transport_ssu2::transport::InboundMessage>,
        hooks: Hooks,
    ) {
        // Resolving and registering a brand-new session, through NetDB lookup,
        // Ed25519 RouterInfo check, host-mismatch check and `register`, is a long
        // `.await` chain that must not freeze the cells of sessions already
        // registered. Frames of unregistered connIDs go to a small pool sharded by
        // `conn_id`, while registered connIDs take the fast path below: one
        // synchronous table read, no registration machinery, straight into the
        // hooks.
        let mut shard_tx = Vec::with_capacity(REGISTRATION_WORKERS);
        let (done_tx, mut done_rx) = tokio::sync::mpsc::unbounded_channel::<u64>();
        for _ in 0..REGISTRATION_WORKERS {
            let (tx, worker_rx) = tokio::sync::mpsc::channel::<
                i2p_transport_ssu2::transport::InboundMessage,
            >(REGISTRATION_QUEUE_DEPTH);
            shard_tx.push(tx);
            let worker = self.clone();
            let worker_hooks = hooks.clone();
            let worker_done = done_tx.clone();
            tokio::spawn(async move {
                worker.registration_worker(worker_rx, worker_hooks, worker_done).await;
            });
        }
        // The conn_ids whose frames are currently queued in a registration worker,
        // together with the in-flight count. Frames of such a connID keep the worker path
        // even after registration lands, so a later frame can never overtake an earlier
        // one still queued in the shard.
        let mut cold_pending: HashMap<u64, u32> = HashMap::new();
        loop {
            tokio::select! {
                maybe = rx.recv() => {
                    let Some(m) = maybe else { break };
                    // A single read of `self.registered`: checking `is_none()` and
                    // then re-reading with `.expect(...)` raced a concurrent pump
                    // teardown that removed `conn_id` between the two locks.
                    let warm_peer = if cold_pending.contains_key(&m.conn_id) {
                        None
                    } else {
                        self.registered_peer(m.conn_id)
                    };
                    if let Some(peer_pk) = warm_peer {
                        // Fast path: the peer identity is a property of the
                        // session, resolved once at its first frame and reused
                        // afterwards. The `exp` value is seconds on the wire (the
                        // NTCP2 and SSU2 short header), while the hooks expect
                        // milliseconds, matching the NTCP2 session path.
                        TransportHooks::on_inbound(
                            &hooks,
                            peer_pk,
                            m.msg,
                            m.msg_id,
                            m.exp as u64 * 1000,
                        );
                    } else {
                        // The first cold frame of the session starts the count, and its followers
                        // land on the same shard, preserving strict per-session order until registration
                        // is done.
                        *cold_pending.entry(m.conn_id).or_insert(0) += 1;
                        let shard = &shard_tx[m.conn_id as usize % REGISTRATION_WORKERS];
                        // The send blocks because the cold path is rare, and the engine's own channel
                        // applies backpressure upstream instead of dropping I2NP frames here.
                        let _ = shard.send(m).await;
                    }
                }
                maybe_done = done_rx.recv(), if !cold_pending.is_empty() => {
                    let Some(conn_id) = maybe_done else { break };
                    if let Some(n) = cold_pending.get_mut(&conn_id) {
                        *n -= 1;
                        if *n == 0 {
                            cold_pending.remove(&conn_id);
                        }
                    }
                }
            }
        }
        // The inbound channel closed: dropping the shard senders lets workers finish
        // their queued frames, and waiting them out means a completed consume implies
        // every routed frame was delivered.
        drop(shard_tx);
        drop(done_tx);
        while done_rx.recv().await.is_some() {}
    }

    /// One shard of the new-session registration pool.
    ///
    /// All frames of a connID land on the same shard and are processed strictly in
    /// order: the first frame resolves and registers the session, and the followers
    /// then reach the warm path, so no frame overtakes an earlier one while
    /// registration is pending. Every handled frame reports back through `done_tx`,
    /// letting the consumer end cold routing for that connID.
    async fn registration_worker(
        &self,
        mut rx: tokio::sync::mpsc::Receiver<i2p_transport_ssu2::transport::InboundMessage>,
        hooks: Hooks,
        done_tx: tokio::sync::mpsc::UnboundedSender<u64>,
    ) {
        while let Some(m) = rx.recv().await {
            // A prior frame of the same connID has already registered the session, so
            // this one is delivered on the warm path.
            if let Some(peer_pk) = self.registered_peer(m.conn_id) {
                TransportHooks::on_inbound(&hooks, peer_pk, m.msg, m.msg_id, m.exp as u64 * 1000);
                let _ = done_tx.send(m.conn_id);
                continue;
            }
            let Some(peer_hash) = self.spec.peer_ident_hash(m.conn_id).await else {
                debug!(conn_id = m.conn_id, "SSU2 inbound for unknown session");
                self.inbound_unrouted.fetch_add(1, Ordering::Relaxed);
                let _ = done_tx.send(m.conn_id);
                continue;
            };
            // A peer the NetDB does not know yet must still be able to deliver its
            // SessionConfirmed RouterInfo: the engine wraps it as a no-token DatabaseStore,
            // and the wire convention stores it straight from the session. Requiring the
            // NetDB copy first dropped the very store that would admit the peer, along with
            // every later message of the session (the `live37` run recorded 12 462 such
            // drops in 4 h 50 m).
            let stored_ri = self.netdb.find_by_identity_hash(&peer_hash).await;
            let pk = match &stored_ri {
                // The peer's RouterHash serves as the session key.
                Some(_) => peer_hash,
                None => match Self::session_router_info_peer_pk(&m.msg, &peer_hash) {
                    Some(pk) => pk,
                    None => {
                        // After this fires only for non-RouterInfo traffic from
                        // peers we have never met; the old debug level flooded with
                        // 12 462 drops in 4 h 50 m of `live37`.
                        trace!(conn_id = m.conn_id, "SSU2 inbound from peer not in NetDB");
                        self.inbound_unrouted.fetch_add(1, Ordering::Relaxed);
                        let _ = done_tx.send(m.conn_id);
                        continue;
                    }
                },
            };
            // The host check on SessionConfirmed: the duplication decision, whether the
            // received RouterInfo is older than the NetDB copy, is made in the engine-event
            // drain above. This per-message re-check against the current endpoint only logs,
            // since no received-RouterInfo timestamp is available here, and it is meaningful
            // only once per session.
            if let (Some(ri), Some(addr)) = (stored_ri.as_ref(), self.spec.peer_addr(m.conn_id).await)
            {
                crate::hooks::check_host_mismatch(self.ctx.profiles(), ri, addr, None).await;
            }
            // A responder-side session is observable only when its first message
            // arrives, so it is registered now to route replies. A refusal (`superseded`,
            // session no longer `Established`) keeps the old behavior: the frame is still
            // delivered.
            self.register(m.conn_id, pk, false).await;
            TransportHooks::on_inbound(&hooks, pk, m.msg, m.msg_id, m.exp as u64 * 1000);
            let _ = done_tx.send(m.conn_id);
        }
    }

    /// Peer RouterHash of an inbound no-token RouterInfo DatabaseStore.
    ///
    /// The SSU2 engine delivers the SessionConfirmed RouterInfo (and data-phase
    /// RouterInfo blocks) as a no-token DatabaseStore in `transport.rs`. It may
    /// bypass the NetDB-copy gate only when the embedded RouterInfo is signed by, and
    /// hashes to, the session's already-authenticated peer identity; everything else
    /// stays subject to the regular gates.
    fn session_router_info_peer_pk(msg: &I2npMessage, peer_hash: &[u8; 32]) -> Option<[u8; 32]> {
        if msg.msg_type != I2npMessageType::DatabaseStore {
            return None;
        }
        let store = DatabaseStore::decode(&msg.payload).ok()?;
        if store.store_type != STORE_TYPE_ROUTER_INFO {
            return None;
        }
        let ri = i2p_core::router_info::RouterInfo::deserialize(&store.value).ok()?;
        if ri.identity.ident_hash() != peer_hash || !ri.verify_signature() {
            return None;
        }
        Some(*ri.identity.ident_hash())
    }

    /// A synchronous read guard over the session table, meant for short critical
    /// sections only and never held across an `.await`.
    fn registered_read(&self) -> SessionReadGuard<'_> {
        self.registered
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// A synchronous write guard over the session table.
    fn registered_write(&self) -> SessionWriteGuard<'_> {
        self.registered
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Peer RouterHash already registered for `conn_id` (the session identity is
    /// resolved once, not per inbound message).
    ///
    /// This is a non-blocking synchronous read, since it runs for every inbound
    /// frame and must not park the Tokio task.
    fn registered_peer(&self, conn_id: u64) -> Option<[u8; 32]> {
        self.registered_read().get(&conn_id).map(|e| e.0)
    }

    /// Registers a session's send pump and the router-context session entry,
    /// keeping at most one session per peer. `outgoing` marks sessions we dialed, for
    /// only those may become introducers.
    async fn register(&self, conn_id: u64, peer_pk: [u8; 32], outgoing: bool) {
        // The dial path and the registration workers call this: inbound frames of
        // an already-registered session no longer re-assert it here, because
        // `consume` takes the fast path instead.
        if self.registered_read().contains_key(&conn_id) {
            return;
        }
        // There is one session per router. Inbound traffic on a stale connID must
        // never steal the route back from the live session: a conn whose registration a
        // newer session displaced, its pump having torn down after the sender swap, can
        // never return, and the reference behaviour terminates it with reason 22
        // instead; a conn whose session is no longer `Established`, because peer
        // termination raced the queued frame, has nothing to route. A fresh responder
        // session's first frame and recovery after an un-replaced pump death carry
        // neither marker and register below.
        if self.superseded.lock().await.contains_key(&conn_id) {
            debug!(
                conn_id,
                peer=?peer_pk,
                "stale SSU2 connID ignored (superseded by a newer session)"
            );
            return;
        }
        if self.spec.state(conn_id).await != Some(SpecState::Established) {
            debug!(
                conn_id,
                peer=?peer_pk,
                "SSU2 registration refused: session no longer established"
            );
            return;
        }
        let replaced: Vec<u64> = {
            let mut reg = self.registered_write();
            if reg.contains_key(&conn_id) {
                return; // Registration raced the checks above.
            }
            let replaced = replaced_conns_for_peer(&reg, peer_pk, conn_id);
            reg.insert(conn_id, (peer_pk, outgoing, epoch_secs()));
            replaced
        };
        // This records the transport and direction for the console's peers monitor.
        self.ctx.note_session(
            peer_pk,
            crate::context::SessionMeta::new(crate::context::SessionTransport::Ssu2, outgoing),
        );
        // This is the strongest reachability signal, the same as on the NTCP2 path.
        self.ctx.profiles().connected(&peer_pk).await;

        let (tx, mut rx) = tokio::sync::mpsc::channel::<I2npOutbound>(128);
        let tx_watch = tx.clone();
        // The transport's queue sits behind this channel: the router's first-hop
        // check reads it, and the pump below waits on it.
        let backlog = self.spec.send_backlog(conn_id).await;
        if let Some(old) = self.ctx.register_session(peer_pk, tx).await {
            drop(old);
            // Replacements are routine bookkeeping at high rate (`live89` observed about
            // 95 per minute), so they are logged at debug level.
            debug!(peer=?peer_pk, "replaced existing session for peer (SSU2)");
        }
        self.ctx.set_backlog_probe(peer_pk, &tx_watch, backlog.clone());
        let drain_notify = self.ctx.session_drain_notifier(&peer_pk, &tx_watch);
        // Keep only a `WeakSender` inside the pump task so dropping the router's
        // route (via `close_peer_sessions` or replacement) closes `rx` immediately
        // instead of leaving the pump and `registered` entry alive until the next
        // 10 s maintenance tick.
        let tx_weak = tx_watch.downgrade();
        drop(tx_watch);
        // On an IdentHash collision the old session's queue moves to the new one,
        // flushed by the `register_session` swap above, and then the old session
        // receives `RequestTermination` with the `...ReplacedByNewSession` reason, number
        // 22. Dropping the sender only winds the pump down: without the on-wire
        // termination the peer keeps its old session alive by acking our keepalives, and
        // inbound I2NP on the old connID re-registers it, evicting the new session's
        // pump.
        for old_conn in replaced {
            match self
                .spec
                .close(old_conn, TERMINATION_REASON_REPLACED_BY_NEW_SESSION)
                .await
            {
                Ok(()) => debug!(
                    peer=?peer_pk,
                    old_conn,
                    "terminated replaced SSU2 session (reason 22)"
                ),
                Err(e) => debug!(old_conn, ?e, "replaced SSU2 session already closing"),
            }
        }
        debug!(peer=?peer_pk, conn_id, "SSU2 session registered");

        // Drain any Address block captured during the authenticated SessionCreated
        // handshake immediately instead of waiting for the first pump tick.
        if let Some(ep) = self.spec.take_observed_address(conn_id).await {
            self.on_observed_address(peer_pk, ep, outgoing).await;
        }

        let spec = self.spec.clone();
        let ctx = self.ctx.clone();
        let registered = self.registered.clone();
        let superseded = self.superseded.clone();
        let handle = self.clone();
        tokio::spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(10));
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // A displaced pump must wind down even though it holds its own sender
            // clone, so `rx.recv()` never reports closure. This used to run on a 1
            // s timer for every session, about 900 lock acquisitions per second on
            // an idle router; the ownership check now rides the 10 s maintenance
            // tick, and a displaced pump is also noticed immediately when its next
            // send fails.
            //
            // A message the transport refused because its send queue hit the hard
            // bound was already taken out of the router's channel, so dropping it
            // here loses it for good. The pump keeps the *original* message, since
            // the transport hands it back on a confirmed refusal with no clone, and
            // hands it over before taking anything else, which preserves FIFO
            // order.
            let mut pending: std::collections::VecDeque<(I2npMessage, Option<(u32, u64)>)> =
                std::collections::VecDeque::new();
            loop {
                // Retained messages are retried first. They wait only while the queue remains
                // at its watermark, and a wake-up below means the room they were refused for has
                // returned.
                if !pending.is_empty() && !backlog.is_full() {
                    if let Some((msg, header)) = pending.pop_front() {
                        match pump_send(&spec, conn_id, msg, header, &backlog, &mut pending).await {
                            PumpSend::Sent | PumpSend::Retain => {}
                            PumpSend::Fatal => break,
                        }
                    }
                }
                // Real backpressure: while the session's send queue sits at its
                // high watermark the pump takes nothing more from the channel. The
                // channel then fills, so `is_backlogged` and the senders see the
                // congestion, rather than the queue's hard bound refusing and
                // losing messages.
                let full = backlog.is_full();
                // There is nothing to read from the channel while a message is held.
                let stalled = full || !pending.is_empty();
                tokio::select! {
                    _ = backlog.space(), if stalled => {}
                    out = rx.recv(), if !stalled => {
                        if let Some(n) = &drain_notify {
                            n.notify_one();
                        }
                        let Some(first) = out else { break };
                        let unpack = |ob: I2npOutbound| match ob {
                            I2npOutbound::Auto(m) => (m, None),
                            // The caller's id and expiration are kept, because a
                            // transit hop must forward the header it received
                            // (regenerating it broke reply correlation and carried
                            // an expired or zero deadline onward).
                            I2npOutbound::Forced { msg, msg_id, exp } => {
                                (msg, Some((msg_id, exp)))
                            }
                        };
                        // Zero-latency coalescing: grab up to 7 additional ready
                        // messages already sitting in `rx` without ever blocking, so
                        // small bursts pack into one MTU-sized SSU2 datagram.
                        const MAX_PUMP_BATCH: usize = 8;
                        let mut batch = Vec::with_capacity(MAX_PUMP_BATCH);
                        batch.push(unpack(first));
                        while batch.len() < MAX_PUMP_BATCH {
                            match rx.try_recv() {
                                Ok(next) => batch.push(unpack(next)),
                                Err(_) => break,
                            }
                        }
                        if batch.len() == 1 {
                            let (msg, header) = batch.pop().unwrap();
                            match pump_send(&spec, conn_id, msg, header, &backlog, &mut pending)
                                .await
                            {
                                PumpSend::Sent | PumpSend::Retain => {}
                                PumpSend::Fatal => break,
                            }
                        } else {
                            match spec.send_batch_with_headers_or_return(conn_id, batch).await {
                                Ok(refused) if refused.is_empty() => {}
                                Ok(refused) => {
                                    if !backlog.is_full() {
                                        tokio::time::sleep(Duration::from_millis(5)).await;
                                    }
                                    for item in refused.into_iter().rev() {
                                        pending.push_front(item);
                                    }
                                }
                                Err(e) => {
                                    log_pump_send_failure(&spec, conn_id, &e).await;
                                    break;
                                }
                            }
                        }
                    }
                    _ = iv.tick() => {
                        // This is an ownership check that used to be a 1 s poll of its own.
                        let still_owned = match tx_weak.upgrade() {
                            Some(tx) => ctx.session_holds(&peer_pk, &tx).await,
                            None => false,
                        };
                        if !still_owned {
                            debug!(conn_id, "SSU2 pump wound down (sender replaced or removed)");
                            break;
                        }
                        let st = spec.state(conn_id).await;
                        let alive = matches!(
                            st,
                            Some(SpecState::Idle)
                                | Some(SpecState::RequestSent)
                                | Some(SpecState::CreatedSent)
                                | Some(SpecState::Established)
                                | Some(SpecState::Closing)
                        );
                        if !alive {
                            let reason = spec.termination_reason(conn_id).await;
                            debug!(
                                conn_id,
                                ?st,
                                reason,
                                "SSU2 session closed, winding down session pump"
                            );
                            break;
                        }
                        // These are relay events, including the Charlie role: when we hold a relay tag
                        // from Bob, we answer Bob in session and hole-punch Alice directly.
                        while let Some(ev) = spec.poll_relay(conn_id).await {
                            match ev {
                                RelayEvent::Intro(intro) => {
                                    let h = handle.clone();
                                    tokio::spawn(async move {
                                        h.handle_relay_intro(conn_id, intro).await;
                                    });
                                }
                                RelayEvent::Response(resp) => {
                                    // In the introducer (Bob) role, if this nonce was forwarded to Charlie, his
                                    // answer is relayed back to Alice verbatim.
                                    let fwd = handle.relay_fwd.lock().await.remove(&resp.nonce);
                                    if let Some((alice_conn, _)) = fwd {
                                        let h = handle.clone();
                                        tokio::spawn(async move {
                                            h.forward_relay_response(alice_conn, resp).await;
                                        });
                                    } else {
                                        // In the Alice role, Bob has forwarded Charlie's reply to our RelayRequest.
                                        // The handler awaits `register`, which spans this pump, so it is handed to the
                                        // channel consumer task, keeping the future graph acyclic and `Send`.
                                        let _ = handle.relay_resp_tx.send((conn_id, resp));
                                    }
                                }
                                RelayEvent::Request(req) => {
                                    // In the introducer (Bob) role, Alice's request is routed to the Charlie
                                    // session that holds the relay tag.
                                    let h = handle.clone();
                                    tokio::spawn(async move {
                                        h.handle_relay_request(conn_id, req).await;
                                    });
                                }
                            }
                        }
                        // These are peer test events for in-session msgs 1-4.
                        while let Some(ev) = spec.poll_peer_test(conn_id).await {
                            let h = handle.clone();
                            tokio::spawn(async move {
                                h.handle_peer_test_event(conn_id, ev).await;
                            });
                        }
                        // A peer reported the endpoint it sees us from; the observation feeds the
                        // router's NAT and external-address state.
                        if let Some(ep) = spec.take_observed_address(conn_id).await {
                            handle.on_observed_address(peer_pk, ep, outgoing).await;
                        }
                    }
                }
            }
            // The drain (see `move_dead_send_queue`) must first stop routing to this dying
            // pump, otherwise each forwarded message lands back in the channel being drained,
            // a self-feeding hot loop observed in the `live19` phantom storm. A message the
            // pump retained goes first because it left the channel before anything still
            // queued there.
            let retained: Vec<I2npOutbound> = pending
                .into_iter()
                .map(|(msg, header)| match header {
                    Some((msg_id, exp)) => I2npOutbound::Forced { msg, msg_id, exp },
                    None => I2npOutbound::Auto(msg),
                })
                .collect();
            if let Some(tx) = tx_weak.upgrade() {
                ctx.remove_session_if(&peer_pk, &tx).await;
            }
            let parked = drain_dead_send_queue(&ctx, &peer_pk, retained, &mut rx).await;
            if parked > 0 {
                debug!(
                    peer = ?peer_pk,
                    parked,
                    "winding-down pump parked undeliverable messages"
                );
            }
            // If a different sender holds the peer's route now, a newer session displaced
            // this one: the conn is tombstoned before its `registered` entry disappears, so
            // inbound frames on the old connID can never re-elect it (`register` refuses).
            let was_superseded = match tx_weak.upgrade() {
                Some(tx) => ctx.session_superseded(&peer_pk, &tx).await,
                None => ctx.has_session(&peer_pk).await,
            };
            if was_superseded {
                let mut superseded = superseded.lock().await;
                if superseded.len() > 1024 {
                    let cutoff = epoch_secs().saturating_sub(3600);
                    superseded.retain(|_, t| *t >= cutoff);
                }
                superseded.insert(conn_id, epoch_secs());
            }
            registered
                .write()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .remove(&conn_id);
            debug!(peer=?peer_pk, conn_id, "SSU2 session removed");
        });
    }

    /// Introducer maintenance: collects relay tags from outgoing sessions, since
    /// the RelayTagRequest flag is set on every dial, keeps the newest 3 at most, and
    /// publishes them in the RouterInfo as `ih{i}`, `itag{i}` and `iexp{i}` for the
    /// firewalled SSU2 address.
    fn spawn_introducer_maintenance(&self, tasks: &mut tokio::task::JoinSet<anyhow::Result<()>>) {
        let h = self.clone();
        tasks.spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(60));
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // The first tick fires immediately.
            let mut active: HashMap<[u8; 32], (u64, u32, u64)> = HashMap::new();
            let mut published: Vec<([u8; 32], u32, u64)> = Vec::new();
            // The sessions currently marked as keepalive introducers are tracked here.
            let mut prev_ka: HashSet<u64> = HashSet::new();
            loop {
                iv.tick().await;
                let now = epoch_secs();
                // Candidacy is refreshed from live outgoing sessions that hold tags.
                let sessions: Vec<(u64, [u8; 32], bool, u64)> = h
                    .registered_read()
                    .iter()
                    .map(|(c, (pk, out, created))| (*c, *pk, *out, *created))
                    .collect();
                let mut seen: HashSet<[u8; 32]> = HashSet::new();
                for (conn, pk, outgoing, created) in sessions {
                    if !outgoing {
                        continue;
                    }
                    let Some(tag) = h.spec.relay_tag(conn).await else {
                        continue;
                    };
                    // The session key is the peer's RouterHash, and an unknown peer
                    // is not an introducer candidate.
                    if !h.netdb.contains_router(&pk).await {
                        continue;
                    }
                    let hash = pk;
                    seen.insert(hash);
                    let e = active.entry(hash).or_insert((conn, tag, created));
                    e.1 = tag;
                    e.2 = e.2.min(created);
                }
                // Vanished sessions and expired introducers are dropped.
                active.retain(|hash, (_, _, created)| {
                    seen.contains(hash) && now < *created + INTRODUCER_EXPIRATION_SECS
                });
                // In the introducer (Bob) role, forwarded requests whose response never
                // arrived are dropped.
                {
                    let mut fwd = h.relay_fwd.lock().await;
                    fwd.retain(|_, (_, created)| now < *created + RELAY_FWD_TIMEOUT_SECS);
                }
                // The newest 3 at most are published inside the one-hour publish window.
                let mut list: Vec<([u8; 32], u64, u32, u64)> = active
                    .iter()
                    .filter(|e| now < e.1 .2 + INTRODUCER_DURATION_SECS)
                    .map(|e| (*e.0, e.1 .0, e.1 .1, e.1 .2 + INTRODUCER_EXPIRATION_SECS))
                    .collect();
                list.sort_by_key(|(_, _, _, exp)| std::cmp::Reverse(*exp));
                list.truncate(MAX_INTRODUCERS);
                // Keepalives go only to the sessions published as introducers, not to every
                // established session, so idle sessions can expire.
                let ka_conns: HashSet<u64> = list.iter().map(|(_, c, _, _)| *c).collect();
                for c in ka_conns.difference(&prev_ka) {
                    h.spec.set_keepalive_conn(*c, true).await;
                }
                for c in prev_ka.difference(&ka_conns) {
                    h.spec.set_keepalive_conn(*c, false).await;
                }
                prev_ka = ka_conns;
                let triples: Vec<([u8; 32], u32, u64)> = list
                    .iter()
                    .map(|(h_, _, t, e)| (*h_, *t, *e))
                    .collect();
                if triples != published {
                    info!(
                        count = triples.len(),
                        "SSU2 introducers updated (published in RouterInfo)"
                    );
                    h.ctx.set_ssu2_introducers(triples.clone()).await;
                    published = triples;
                }
            }
        });
    }
    /// Alice: periodic attempt to reach a firewalled peer through one of its
    /// introducers; dialing an unpublished SSU2 address uses an introduction when the
    /// RouterInfo carries `ih` and `itag`. Firewalled routers with introducers are
    /// usable tunnel hops, so a session to them expands our peer pool.
    fn spawn_introduction(&self, tasks: &mut tokio::task::JoinSet<anyhow::Result<()>>) {
        let h = self.clone();
        tasks.spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(INTRO_INTERVAL_SECS));
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            iv.tick().await; // Consume the immediate first tick.
            loop {
                iv.tick().await;
                let now = epoch_secs();
                {
                    let mut p = h.intro_pending.lock().await;
                    p.retain(|n, s| {
                        if now > s.created + INTRO_TIMEOUT_SECS {
                            debug!(nonce = *n, "introduction timed out (no relay response)");
                            false
                        } else {
                            true
                        }
                    });
                }
                {
                    let mut bad = h.intro_bad_tags.lock().await;
                    bad.retain(|_, t| now < *t + INTRO_BAD_TAG_SECS);
                }
                if let Err(e) = h.try_introduce().await {
                    debug!(?e, "introduction attempt failed");
                }
            }
        });
    }

    /// One introduction attempt. It returns after firing at most one RelayRequest.
    async fn try_introduce(&self) -> anyhow::Result<()> {
        let Some(ip) = self.ctx.external_ip().await else {
            return Ok(());
        };
        let claimed = SocketAddr::new(ip, self.ctx.config().ssu2_bind_port);
        let connected: HashSet<[u8; 32]> = {
            let reg = self.registered_read();
            reg.values().map(|v| v.0).collect()
        };
        let now = epoch_secs();
        // This zero-parse filter fetches only firewalled peers advertising SSU2
        // introducers, shuffles the compact hashes, and decodes them in bounded,
        // scan-resistant batches so `hot_cache` is never evicted.
        let mut keys = self.netdb.ssu2_introducer_candidate_keys().await;
        let mut i = keys.len();
        while i > 1 {
            let j = (rand::random::<u64>() as usize) % i;
            keys.swap(i - 1, j);
            i -= 1;
        }
        let mut scanned = 0usize;
        let mut unpub = 0usize;
        let mut with_intro = 0usize;
        let mut over_24h = 0usize;
        // One fallback dial candidate is kept, used only if no target matches an
        // introducer with whom we already hold a session (match-first scan).
        let mut first_dialable: Option<DialCandidate> = None; // The tuple holds endpoint, static key, intro key, identity hash and target hash.
        const INTRO_SCAN_BATCH: usize = 256;
        for (batch_idx, chunk) in keys.chunks(INTRO_SCAN_BATCH).enumerate() {
            if batch_idx > 0 {
                tokio::task::yield_now().await;
            }
            let mut routers = self.netdb.get_many_uncached(chunk).await;
            // `get_many_uncached` returns cache hits before decoded cold entries, so
            // random order is restored within the batch to keep hot peers from being
            // systematically favored.
            let mut k = routers.len();
            while k > 1 {
                let j = (rand::random::<u64>() as usize) % k;
                routers.swap(k - 1, j);
                k -= 1;
            }
            for ri in routers {
                scanned += 1;
                let hash = *ri.identity.ident_hash();
                {
                    let attempts = self.intro_attempts.lock().await;
                    if attempts
                        .get(&hash)
                        .map(|t| now < *t + INTRO_RETRY_SECS)
                        .unwrap_or(false)
                    {
                        continue;
                    }
                }
                let Some(addr) = ri.ssu2_address(true) else {
                    continue;
                };
                // Only firewalled targets, those with no host or port, use introductions.
                if addr.host().is_some() {
                    continue;
                }
                unpub += 1;
                let introducers = ri.ssu2_introducers();
                if introducers.is_empty() {
                    if now + 86400 > ri.timestamp / 1000 {
                        over_24h += 1;
                    }
                    continue;
                }
                with_intro += 1;
                let (Some(charlie_static), Some(charlie_intro)) =
                    (addr.ssu2_static_key(), addr.ssu2_intro_key())
                else {
                    continue;
                };
                // An introducer is chosen with whom we already hold an established outgoing
                // session, the prerequisite on the relay session side. Sessions are keyed
                // directly by RouterHash (`ih`), so `registered` can be checked without touching
                // the NetDB or `hot_cache`.
                let mut chosen: Option<(u64, u32, [u8; 32])> = None; // Each entry holds the connection, tag and Bob hash.
                for (ih, tag, _exp) in &introducers {
                    // Pairs the introducer already rejected, because the tag is stale, are
                    // skipped.
                    {
                        let bad = self.intro_bad_tags.lock().await;
                        if bad
                            .get(&(hash, *tag))
                            .map(|t| now < *t + INTRO_BAD_TAG_SECS)
                            .unwrap_or(false)
                        {
                            continue;
                        }
                    }
                    let bob_conn = {
                        let reg = self.registered_read();
                        reg.iter()
                            .find(|(_, (pk, out, _))| pk == ih && *out)
                            .map(|(c, _)| *c)
                    };
                    let Some(bob_conn) = bob_conn else {
                        continue;
                    };
                    if self.spec.state(bob_conn).await != Some(SpecState::Established) {
                        continue;
                    }
                    chosen = Some((bob_conn, *tag, *ih));
                    break;
                }
                let Some((bob_conn, tag, bob_hash)) = chosen else {
                    // No session exists with any introducer of this target: remember one
                    // introducer worth dialing but keep scanning, since later candidates may already
                    // match a live session.
                    if first_dialable.is_none() {
                        if let Some((ih, _tag, _exp)) = introducers.first() {
                            if !connected.contains(ih) {
                                if let Some(bri) =
                                    self.netdb.get_many_uncached(&[*ih]).await.into_iter().next()
                                {
                                    if let Some(a) = bri.ssu2_address(true) {
                                        if let (Some(host), Some(port), Some(st), Some(si)) = (
                                            a.host(),
                                            a.port(),
                                            a.ssu2_static_key(),
                                            a.ssu2_intro_key(),
                                        ) {
                                            if let Some(ep) = format!("{host}:{port}")
                                                .parse::<SocketAddr>()
                                                .ok()
                                                .and_then(public_ssu2_endpoint)
                                            {
                                                first_dialable = Some((
                                                    ep,
                                                    st,
                                                    si,
                                                    *bri.identity.ident_hash(),
                                                    hash,
                                                    a.ssu2_mtu(),
                                                ));
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                    continue;
                };

                // The RelayRequest is built and signed with the layout "RelayRequestData" ||
                // bhash || chash || nonce..endpoint.
                let nonce = {
                    let n = rand::random::<u32>();
                    if n == 0 {
                        1
                    } else {
                        n
                    }
                };
                let ts = epoch_secs() as u32;
                let ep = address_data(claimed);
                let signed = relay_request_signed_data(&bob_hash, &hash, nonce, tag, ts, 2, &ep);
                let sig = i2p_crypto::sign::sign_bytes(&self.ctx.keys().ed25519_signing, &signed);
                let block = relay_request_block(nonce, tag, ts, 2, &ep, &sig);

                self.spec
                    .register_introduction(
                        nonce,
                        x25519_dalek::PublicKey::from(charlie_static),
                        charlie_intro,
                        hash,
                        None,
                    )
                    .await;
                self.intro_pending.lock().await.insert(
                    nonce,
                    IntroPending {
                        charlie_pk: hash,
                        charlie_hash: hash,
                        relay_tag: tag,
                        bob_hash,
                        created: now,
                    },
                );
                match self.spec.send_blocks(bob_conn, &block).await {
                    Ok(()) => {
                        info!(
                            nonce,
                            tag, "introduction: relay request sent (firewalled peer via introducer)"
                        );
                        self.intro_attempts.lock().await.insert(hash, now);
                    }
                    Err(e) => {
                        warn!(?e, "introduction: relay request send failed");
                        self.intro_pending.lock().await.remove(&nonce);
                    }
                }
                return Ok(());
            }
        }
        if let Some((ep, st, si, ihash, target_hash, peer_mtu)) = first_dialable {
            // No target matched a live introducer session, so one introducer, whose
            // address is published, is dialed in this cycle so a later cycle can send the
            // RelayRequest over it. At most one dial occurs per cycle.
            let h = self.clone();
            tokio::spawn(async move {
                // The introducer relay path stays classic, since the wire rules restrict
                // relay and hole-punch traffic to v2.
                let _ = h.dial(ep, st, si, ihash, peer_mtu, 0, false).await;
            });
            debug!(%ep, "introduction: dialing introducer (no session yet)");
            self.intro_attempts.lock().await.insert(target_hash, now);
            return Ok(());
        }
        debug!(
            scanned,
            unpub,
            with_intro,
            fresh_24h_without = over_24h,
            "introduction scan complete (no actionable candidate)"
        );
        Ok(())
    }

    /// In the Alice role, Bob has forwarded Charlie's RelayResponse. Charlie's
    /// signature is verified, his endpoint and token are recorded, and the
    /// connection then proceeds after the introduction, using the pre-agreed
    /// connIDs and the token.
    async fn handle_relay_response(&self, bob_conn: u64, resp: RelayResponseEvent) {
        let pending = self.intro_pending.lock().await.remove(&resp.nonce);
        let Some(p) = pending else {
            debug!(
                nonce = resp.nonce,
                "introduction response for unknown nonce"
            );
            return;
        };
        debug!(
            conn_id = bob_conn,
            nonce = resp.nonce,
            "introduction response received"
        );
        let charlie_vk = self
            .netdb
            .find_by_identity_hash(&p.charlie_hash)
            .await
            .and_then(|ri| ed25519_vk(&ri));
        let Some(vk) = charlie_vk else {
            debug!(
                nonce = resp.nonce,
                "introduction: no Charlie RouterInfo to verify"
            );
            return;
        };
        match alice_relay_outcome(&resp, &p.bob_hash, &vk) {
            AliceRelayOutcome::Accepted { endpoint, token } => {
                let Some(endpoint) = public_ssu2_endpoint(endpoint) else {
                    debug!(nonce = resp.nonce, %endpoint, "introduction rejected: non-routable Charlie endpoint");
                    return;
                };
                info!(nonce = resp.nonce, %endpoint, "introduction accepted — connecting to Charlie");
                self.spec
                    .introduction_observe(resp.nonce, Some(endpoint), Some(token))
                    .await;
                let conn = match self.spec.connect_after_introduction(resp.nonce).await {
                    Ok(c) => c,
                    Err(e) => {
                        warn!(?e, "introduction: direct connect failed");
                        return;
                    }
                };
                let deadline = tokio::time::Instant::now() + HANDSHAKE_TIMEOUT;
                // The handshake wait is event-driven here, as in `dial`.
                match self.spec.watch_state(conn).await {
                    Some(mut events) => loop {
                        match *events.borrow_and_update() {
                            SpecState::Established => break,
                            SpecState::Closed => {
                                warn!(
                                    nonce = resp.nonce,
                                    "introduction: direct session closed during handshake"
                                );
                                return;
                            }
                            _ => {}
                        }
                        match tokio::time::timeout_at(deadline, events.changed()).await {
                            Ok(Ok(())) => continue,
                            Ok(Err(_)) => match self.spec.state(conn).await {
                                Some(SpecState::Established) => break,
                                _ => {
                                    warn!(
                                        nonce = resp.nonce,
                                        "introduction: direct session closed during handshake"
                                    );
                                    return;
                                }
                            },
                            Err(_) => {
                                warn!(nonce = resp.nonce, "introduction: direct handshake timeout");
                                return;
                            }
                        }
                    },
                    None => {
                        warn!(
                            nonce = resp.nonce,
                            "introduction: direct session closed during handshake"
                        );
                        return;
                    }
                }
                self.spec.forget_state_watch(conn).await;
                self.register(conn, p.charlie_pk, true).await;
                info!(
                    nonce = resp.nonce,
                    "SSU2 session established via introduction"
                );
            }
            AliceRelayOutcome::Rejected(code) => {
                info!(
                    nonce = resp.nonce,
                    code, "introduction rejected (relay response code)"
                );
                // Code 5 (BobRelayTagNotFound): the tag's session died on the introducer, so
                // this `(target, tag)` pair is skipped for a while.
                if code == i2p_transport_ssu2::wire::RELAY_RESPONSE_BOB_RELAY_TAG_NOT_FOUND {
                    self.intro_bad_tags
                        .lock()
                        .await
                        .insert((p.charlie_hash, p.relay_tag), epoch_secs());
                }
            }
            AliceRelayOutcome::Invalid => {
                debug!(
                    nonce = resp.nonce,
                    "introduction response invalid (signature/endpoint)"
                );
            }
        }
    }

    /// Charlie role: Bob forwarded Alice's relay request to us. Alice's signature
    /// is verified, Bob receives our RelayResponse in session with the token Alice
    /// must present, and Alice receives a direct hole punch so she can open a session
    /// to us. This NAT-traversal path makes a firewalled router reachable.
    async fn handle_relay_intro(&self, bob_conn: u64, intro: RelayIntroEvent) {
        // The registered session key is Bob's RouterHash.
        let bob_hash = {
            let reg = self.registered_read();
            match reg.get(&bob_conn).map(|v| v.0) {
                Some(hash) => hash,
                None => return,
            }
        };
        let charlie_hash = *self.ctx.identity().ident_hash();
        if intro.data.len() < 4 {
            return;
        }
        let nonce = u32::from_be_bytes(intro.data[0..4].try_into().unwrap());

        // Alice's RouterInfo is resolved to the raw Ed25519 verification key.
        let alice_ri = self.netdb.find_by_identity_hash(&intro.alice_hash).await;
        let alice_vk: Option<[u8; 32]> = alice_ri.as_ref().and_then(|ri| {
            let raw = ri.identity.signing_public_key_raw();
            if ri.identity.signing_key_type()
                == i2p_core::identity::SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519
                && raw.len() == 32
            {
                let mut vk = [0u8; 32];
                vk.copy_from_slice(raw);
                Some(vk)
            } else {
                None
            }
        });

        let ts = epoch_secs() as u32;
        match charlie_intro_outcome(&intro, &bob_hash, &charlie_hash, alice_vk.as_ref(), true) {
            CharlieIntroOutcome::Accept { endpoint: alice_ep } => {
                // Where Alice should punch: our externally reachable SSU2 endpoint, which is
                // our own SSU2 address.
                let Some(ip) = self.ctx.external_ip().await else {
                    debug!("RelayIntro accepted but no external IP — cannot answer");
                    return;
                };
                let our_ep = SocketAddr::new(ip, self.ctx.config().ssu2_bind_port);
                let ep_data = i2p_transport_ssu2::wire::address_data(our_ep);
                // This is the token Alice must present in her SessionRequest.
                let token = self.spec.incoming_token_for(alice_ep).await;
                let signed = i2p_transport_ssu2::wire::relay_response_signed_data(
                    &bob_hash, nonce, ts, 2, &ep_data,
                );
                let sig = i2p_crypto::sign::sign_bytes(&self.ctx.keys().ed25519_signing, &signed);
                // First, the RelayResponse returns to Bob in session, since he forwards it to
                // Alice.
                if let Err(e) = self
                    .spec
                    .send_relay_response(bob_conn, 0, nonce, ts, 2, &ep_data, &sig, Some(token))
                    .await
                {
                    debug!(?e, "relay response send failed");
                    return;
                }
                // Second, a direct hole punch reaches Alice as a HolePunch datagram carrying
                // the same RelayResponse block and the trailing token.
                let block = i2p_transport_ssu2::wire::relay_response_block(
                    0,
                    nonce,
                    ts,
                    2,
                    &ep_data,
                    &sig,
                    Some(token),
                );
                let alice_intro = alice_ri
                    .as_ref()
                    .and_then(|ri| ri.ssu2_address(true))
                    .and_then(|a| a.ssu2_intro_key());
                if let Some(alice_intro) = alice_intro {
                    // In the Charlie role, dest = htobe64((n << 32) | n) and source = ~dest.
                    let (dest_conn, source_conn) = {
                        let (a, b) = relay_conn_ids(nonce);
                        (a, b)
                    };
                    if let Err(e) = self
                        .spec
                        .send_hole_punch(alice_ep, &alice_intro, source_conn, dest_conn, &block)
                        .await
                    {
                        debug!(?e, "hole punch send failed");
                    }
                }
                info!(
                    alice = %hex::encode(intro.alice_hash),
                    %alice_ep,
                    our = %our_ep,
                    "RelayIntro accepted: response sent to Bob + hole punch to Alice"
                );
            }
            CharlieIntroOutcome::Reject(code) => {
                let signed = i2p_transport_ssu2::wire::relay_response_signed_data(
                    &bob_hash,
                    nonce,
                    ts,
                    2,
                    &[],
                );
                let sig = i2p_crypto::sign::sign_bytes(&self.ctx.keys().ed25519_signing, &signed);
                if let Err(e) = self
                    .spec
                    .send_relay_response(bob_conn, code, nonce, ts, 2, &[], &sig, None)
                    .await
                {
                    debug!(?e, "relay reject send failed");
                }
                debug!(code, alice = %hex::encode(intro.alice_hash), "RelayIntro rejected");
            }
        }
    }

    /// Introducer (Bob) role: Alice asked us for an introduction to the firewalled
    /// Charlie holding `req.relay_tag`. Her signed request is forwarded to the Charlie
    /// session, preceded by her RouterInfo, and the nonce is remembered so Charlie's
    /// RelayResponse can return to Alice.
    async fn handle_relay_request(&self, alice_conn: u64, req: RelayRequestEvent) {
        let alice_pk = {
            let reg = self.registered_read();
            reg.get(&alice_conn).map(|v| v.0)
        };
        let Some(alice_pk) = alice_pk else {
            debug!(
                conn_id = alice_conn,
                nonce = req.nonce,
                "relay request from an unregistered session"
            );
            return;
        };
        // The tag routes to the session we issued it to, Charlie. A missing tag
        // receives the `BobRelayTagNotFound` reject, signed by us, so Alice can skip this
        // `(target, tag)` pair.
        let Some(charlie_conn) = self.spec.find_relay_session(req.relay_tag).await else {
            let our_hash = *self.ctx.identity().ident_hash();
            let ts = epoch_secs() as u32;
            let signed = i2p_transport_ssu2::wire::relay_response_signed_data(
                &our_hash,
                req.nonce,
                ts,
                2,
                &[],
            );
            let sig = i2p_crypto::sign::sign_bytes(&self.ctx.keys().ed25519_signing, &signed);
            if let Err(e) = self
                .spec
                .send_relay_response(
                    alice_conn,
                    i2p_transport_ssu2::wire::RELAY_RESPONSE_BOB_RELAY_TAG_NOT_FOUND,
                    req.nonce,
                    ts,
                    2,
                    &[],
                    &sig,
                    None,
                )
                .await
            {
                debug!(?e, "relay tag-not-found response failed");
            }
            info!(
                nonce = req.nonce,
                tag = req.relay_tag,
                "relay request rejected: tag not found"
            );
            return;
        };
        // Alice's RouterInfo must reach Charlie before the introduction; it is sent as
        // a DatabaseStore, though a RouterInfo block would also be legal.
        let Some(alice_ri) = self.netdb.get(&alice_pk).await else {
            warn!(nonce = req.nonce, "relay request: no Alice RouterInfo");
            return;
        };
        let alice_hash = *alice_ri.identity.ident_hash();
        let charlie_pk = {
            let reg = self.registered_read();
            reg.get(&charlie_conn).map(|v| v.0)
        };
        if let Some(charlie_pk) = charlie_pk {
            let store = DatabaseStore {
                key: alice_hash,
                store_type: STORE_TYPE_ROUTER_INFO,
                value: alice_ri.serialize(),
                ..Default::default()
            };
            let msg = I2npMessage {
                msg_type: I2npMessageType::DatabaseStore,
                payload: store.encode(),
            };
            if let Err(e) = self
                .ctx
                .send_i2np(&charlie_pk, I2npOutbound::Auto(msg))
                .await
            {
                debug!(?e, "relay request: Alice RI send failed");
            }
        }
        let block = bob_intro_block(&alice_hash, &req);
        match self.spec.send_blocks(charlie_conn, &block).await {
            Ok(()) => {
                self.relay_fwd
                    .lock()
                    .await
                    .insert(req.nonce, (alice_conn, epoch_secs()));
                info!(
                    nonce = req.nonce,
                    tag = req.relay_tag,
                    alice = %hex::encode(alice_hash),
                    "relay request forwarded to Charlie"
                );
            }
            Err(e) => warn!(?e, "relay request forward failed"),
        }
    }

    /// In the introducer (Bob) role, Charlie's RelayResponse is relayed back to
    /// Alice verbatim, copying the block as-is.
    async fn forward_relay_response(&self, alice_conn: u64, resp: RelayResponseEvent) {
        let block = bob_response_block(&resp);
        match self.spec.send_blocks(alice_conn, &block).await {
            Ok(()) => info!(
                nonce = resp.nonce,
                code = resp.code,
                "relay response forwarded to Alice"
            ),
            Err(e) => debug!(?e, "relay response forward failed"),
        }
    }

    /// This peer test maintenance loop drives the Alice-side periodic test and
    /// retires stale tests, resending msg 5 (Charlie) and the delayed msg 6 (Alice)
    /// where needed.
    fn spawn_peer_testing(&self, tasks: &mut tokio::task::JoinSet<anyhow::Result<()>>) {
        let h = self.clone();
        tasks.spawn(async move {
            let mut iv = tokio::time::interval(Duration::from_secs(5));
            iv.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            // The first Alice-side test runs soon after startup, following the
            // start-of-boot test timing, and later tests run at the regular interval.
            let mut last_driver = epoch_secs() - (PEER_TEST_INTERVAL_SECS - 30);
            loop {
                iv.tick().await;
                // These are inbound out-of-session messages, msgs 5-7.
                while let Some(m) = h.spec.poll_peer_test_message().await {
                    h.handle_peer_test_inbound(m).await;
                }
                let now = epoch_secs();
                // Resends and pruning occur here.
                let due: Vec<(u32, PtState)> = {
                    let m = h.peer_tests.lock().await;
                    m.iter()
                        .filter(|(_, s)| {
                            now.saturating_sub(s.created) <= PEER_TEST_TIMEOUT_SECS
                                && now.saturating_sub(s.last_send) >= 3
                        })
                        .map(|(n, s)| (*n, s.clone()))
                        .collect()
                };
                for (nonce, s) in due {
                    match s.role {
                        PtRole::Charlie if s.msg5_resends < 3 => {
                            if let Some(link) = s.link {
                                let _ = h
                                    .spec
                                    .send_peer_test_msg(link, 5, None, &s.charlie_data)
                                    .await;
                            }
                            if let Some(st) = h.peer_tests.lock().await.get_mut(&nonce) {
                                st.msg5_resends += 1;
                                st.last_send = now;
                            }
                        }
                        PtRole::Alice if !s.msg6_sent && s.charlie_ep.is_some() => {
                            // The delayed msg 6 is sent here, giving msg 5 a chance to arrive first.
                            h.send_peer_test_msg6(&nonce, &s).await;
                        }
                        _ => {
                            if let Some(st) = h.peer_tests.lock().await.get_mut(&nonce) {
                                st.last_send = now;
                            }
                        }
                    }
                }
                // Stale tests are retired here.
                let stale: Vec<(u32, PtState)> = {
                    let mut m = h.peer_tests.lock().await;
                    let keys: Vec<u32> = m
                        .iter()
                        .filter(|(_, s)| now.saturating_sub(s.created) > PEER_TEST_TIMEOUT_SECS)
                        .map(|(n, _)| *n)
                        .collect();
                    keys.into_iter()
                        .filter_map(|n| m.remove(&n).map(|s| (n, s)))
                        .collect()
                };
                for (nonce, s) in stale {
                    if let Some(link) = s.link {
                        h.spec.close_peer_test_link(link).await;
                    }
                    debug!(nonce, role = ?s.role, "peer test timed out");
                }
                // The periodic Alice-side test runs here.
                if now.saturating_sub(last_driver) >= PEER_TEST_INTERVAL_SECS {
                    last_driver = now;
                    let pending = h.peer_tests.lock().await.len();
                    debug!(pending, "peer test: driver fired");
                    if pending == 0
                        && (h.ctx.external_ip().await.is_none() || !h.start_peer_test().await)
                    {
                        // Retry soon if external IP is not detected yet or no usable session exists.
                        last_driver = now.saturating_sub(PEER_TEST_INTERVAL_SECS - 30);
                    }
                }
            }
        });
    }

    /// Alice: starts a peer test by claiming our external endpoint and asking Bob,
    /// a random outgoing session, with msg 1.
    async fn start_peer_test(&self) -> bool {
        let Some(ip) = self.ctx.external_ip().await else {
            debug!("peer test: no external IP yet");
            return false;
        };
        let bind_port = self.ctx.config().ssu2_bind_port;
        // Until an endpoint is PROVEN, the configured SSU2 port is claimed: a
        // mapped-but-remapped port means a symmetric NAT, where claiming it would not
        // help because the next Charlie probe still could not arrive.
        let claimed = self
            .ctx
            .ssu2_external_endpoint()
            .await
            .unwrap_or(SocketAddr::new(ip, bind_port));
        // Bob is chosen as the first established outgoing session with a RouterInfo.
        let sessions: Vec<(u64, [u8; 32])> = self
            .registered_read()
            .iter()
            .filter(|(_, (_, out, _))| *out)
            .map(|(c, (pk, _, _))| (*c, *pk))
            .collect();
        if sessions.is_empty() {
            debug!("peer test: no outgoing SSU2 sessions");
            return false;
        }
        let mut chosen: Option<(u64, [u8; 32])> = None;
        let mut chosen_seen: Option<tokio::time::Instant> = None;
        for (conn, pk) in sessions {
            if self.spec.state(conn).await != Some(SpecState::Established) {
                continue;
            }
            let seen = self.spec.last_received(conn).await;
            // The session that heard from its peer most recently is preferred, since
            // stale sessions look `Established` long after the peer vanished, and msg 1 to a
            // dead session simply disappears.
            if chosen.is_none() || seen > chosen_seen {
                chosen_seen = seen;
                chosen = Some((conn, pk));
            }
        }
        let Some((bob_conn, bob_pk)) = chosen.filter(|_| {
            chosen_seen
                .map(|s| s.elapsed() < Duration::from_secs(30))
                .unwrap_or(false)
        }) else {
            debug!("peer test: no recently-active established SSU2 session");
            return false;
        };
        let Some(bob_ri) = self.netdb.get(&bob_pk).await else {
            return false;
        };
        let bob_hash = *bob_ri.identity.ident_hash();

        let nonce: u32 = {
            let n = rand::random::<u32>();
            if n == 0 {
                1
            } else {
                n
            }
        };
        let ts = epoch_secs() as u32;
        let prefix = peer_test_prefix(
            2,
            nonce,
            ts,
            &i2p_transport_ssu2::wire::address_data(claimed),
        );
        let sig = i2p_crypto::sign::sign_bytes(
            &self.ctx.keys().ed25519_signing,
            &peer_test_validate_data1(&bob_hash, &prefix),
        );
        let mut signed = prefix;
        signed.extend_from_slice(&sig);

        let link = self.spec.open_peer_test_link(nonce, [0u8; 32]).await;
        let state = PtState {
            role: PtRole::Alice,
            link: Some(link),
            peer_hash: bob_hash,
            alice_conn: None,
            claimed: Some(claimed),
            charlie_ep: None,
            charlie_data: Vec::new(),
            msg5_received: false,
            msg6_sent: false,
            msg5_resends: 0,
            last_send: epoch_secs(),
            created: epoch_secs(),
        };
        self.peer_tests.lock().await.insert(nonce, state);
        if let Err(e) = self
            .spec
            .send_peer_test(bob_conn, 1, 0, None, &signed)
            .await
        {
            warn!(?e, "peer test msg 1 send failed");
            self.peer_tests.lock().await.remove(&nonce);
            self.spec.close_peer_test_link(link).await;
            return false;
        }
        info!(%claimed, nonce, "peer test started (msg 1 sent)");
        true
    }

    /// Alice: sends msg 6 to Charlie with the forwarded Charlie-signed data and an
    /// Address block carrying Charlie's endpoint, guarded once.
    async fn send_peer_test_msg6(&self, nonce: &u32, s: &PtState) {
        {
            let mut m = self.peer_tests.lock().await;
            match m.get_mut(nonce) {
                Some(st) if !st.msg6_sent => st.msg6_sent = true,
                _ => return,
            }
        }
        if let (Some(link), Some(cep)) = (s.link, s.charlie_ep) {
            // msg 6 goes directly to Charlie at the endpoint from msg 4's RouterInfo, and
            // his intro key was set when msg 4 was processed.
            self.spec.set_peer_test_remote(link, cep).await;
            if let Err(e) = self
                .spec
                .send_peer_test_msg(link, 6, Some(cep), &s.charlie_data)
                .await
            {
                debug!(?e, "peer test msg 6 send failed");
            } else {
                info!(nonce, %cep, "peer test: msg 6 sent to Charlie");
            }
        }
    }

    /// This picks a Charlie for a Bob-role test: an established outgoing session to
    /// a peer other than the excluded one.
    async fn pick_peer_test_charlie(&self, exclude_conn: u64) -> Option<u64> {
        let sessions: Vec<u64> = self
            .registered_read()
            .iter()
            .filter(|(c, (_, out, _))| **c != exclude_conn && *out)
            .map(|(c, _)| *c)
            .collect();
        for c in sessions {
            if self.spec.state(c).await == Some(SpecState::Established) {
                return Some(c);
            }
        }
        None
    }

    /// A peer told us which endpoint it sees us from. Only outgoing sessions are
    /// trusted (to prevent inbound Sybil spoofing); non-routable, unspecified, and
    /// zero-port addresses are rejected; and a per-family peer quorum is required
    /// before adopting or rotating a `Source::Peer` external IP. Higher-priority
    /// sources (`Config`, `Upnp`, `LocalInterface`) are never overwritten.
    async fn on_observed_address(
        &self,
        peer_pk: [u8; 32],
        ep: std::net::SocketAddr,
        outgoing: bool,
    ) {
        use i2p_transport_ssu2::transport::is_reserved_range;
        if !outgoing {
            debug!(%ep, "Address block from inbound session ignored");
            return;
        }
        let ep = i2p_core::net::canonical_sockaddr(ep);
        if ep.port() == 0 || is_reserved_range(&ep) {
            debug!(%ep, "SSU2 Address block ignored (reserved or zero port)");
            return;
        }
        match ep.ip() {
            std::net::IpAddr::V4(ip) if crate::external_ip::publishable_external_v4(ip) => {
                debug!(%ep, "outgoing SSU2 peer reports our external IPv4");
                self.ctx.set_ssu2_last_observed(Some(ep)).await;
                let current_v4 = match self.ctx.external_ip().await {
                    Some(std::net::IpAddr::V4(v4)) => Some(v4),
                    _ => None,
                };
                let source = self.ctx.external_ip_source();
                let adopted = self
                    .peer_ip_votes
                    .lock()
                    .await
                    .v4
                    .record_and_decide(peer_pk, ip, current_v4, source);
                if let Some(new_v4) = adopted {
                    tracing::info!("external IPv4 detected from SSU2 peers");
                    debug!(%new_v4, prev = ?current_v4, "external IPv4 updated from SSU2 peer quorum");
                    self.ctx
                        .set_external_ip_from(
                            Some(std::net::IpAddr::V4(new_v4)),
                            crate::external_ip::Source::Peer,
                        )
                        .await;
                    if matches!(
                        self.ctx.ssu2_external_endpoint().await,
                        Some(SocketAddr::V4(old_ep)) if *old_ep.ip() != new_v4
                    ) {
                        self.ctx.set_ssu2_external_endpoint(None).await;
                    }
                }
            }
            std::net::IpAddr::V6(ip)
                if i2p_core::router_info::is_globally_routable_host(&ip.to_string()) =>
            {
                debug!(%ep, "outgoing SSU2 peer reports our external IPv6");
                self.ctx.set_ssu2_last_observed(Some(ep)).await;
                let current_v6 = self.ctx.external_ip_v6().await;
                let source = self.ctx.external_ip_v6_source();
                let adopted = self
                    .peer_ip_votes
                    .lock()
                    .await
                    .v6
                    .record_and_decide(peer_pk, ip, current_v6, source);
                if let Some(new_v6) = adopted {
                    tracing::info!("external IPv6 detected from SSU2 peers");
                    debug!(%new_v6, prev = ?current_v6, "external IPv6 updated from SSU2 peer quorum");
                    self.ctx
                        .set_external_ip_v6_from(Some(new_v6), crate::external_ip::Source::Peer)
                        .await;
                    if matches!(
                        self.ctx.ssu2_external_endpoint().await,
                        Some(SocketAddr::V6(old_ep)) if *old_ep.ip() != new_v6
                    ) {
                        self.ctx.set_ssu2_external_endpoint(None).await;
                    }
                }
            }
            _ => {
                debug!(%ep, "SSU2 Address block ignored (not globally routable)");
            }
        }
    }

    /// In-session peer test messages, msgs 1-4. We can be Bob (msg 1 from Alice,
    /// msg 3 from Charlie), Charlie (msg 2 from Bob) or Alice (msg 4 from Bob).
    async fn handle_peer_test_event(&self, conn: u64, ev: PeerTestEvent) {
        let own_hash = *self.ctx.identity().ident_hash();
        let Some(peer_pk) = self.registered_read().get(&conn).map(|v| v.0) else {
            return;
        };
        let Some(peer_ri) = self.netdb.get(&peer_pk).await else {
            return;
        };
        let peer_hash = *peer_ri.identity.ident_hash();
        let nonce = nonce_of(&ev.data);
        match ev.msg {
            // In the Bob role, the request is forwarded to a Charlie.
            1 => {
                let alice_hash = peer_hash;
                let charlie = self.pick_peer_test_charlie(conn).await;
                let Some(charlie_conn) = charlie else {
                    // With no Charlie available, error msg 4 returns straight back with a zero
                    // hash.
                    let zero = [0u8; 32];
                    let _ = self
                        .spec
                        .send_peer_test(conn, 4, 2, Some(zero), &ev.data)
                        .await;
                    debug!(nonce, "peer test: no Charlie available, msg 4 error sent");
                    return;
                };
                if nonce != 0 {
                    self.peer_tests.lock().await.insert(
                        nonce,
                        PtState {
                            role: PtRole::Bob,
                            link: None,
                            peer_hash: [0u8; 32],
                            alice_conn: Some(conn),
                            claimed: None,
                            charlie_ep: None,
                            charlie_data: Vec::new(),
                            msg5_received: false,
                            msg6_sent: false,
                            msg5_resends: 0,
                            last_send: epoch_secs(),
                            created: epoch_secs(),
                        },
                    );
                }
                // Alice's RouterInfo rides in the msg 2 datagram so Charlie can verify
                // without a NetDB lookup; gzip wins when it is smaller.
                let alice_ri_bytes = peer_ri.wire_bytes();
                if let Err(e) = self
                    .spec
                    .send_peer_test_with_ri(
                        charlie_conn,
                        2,
                        0,
                        Some(alice_hash),
                        &ev.data,
                        Some(&alice_ri_bytes),
                    )
                    .await
                {
                    warn!(?e, "peer test msg 2 send failed");
                }
                debug!(nonce, "peer test: msg 1 forwarded as msg 2 (we are Bob)");
            }
            // In the Charlie role, Bob receives msg 3 and Alice receives the direct probe
            // msg 5.
            2 => {
                let Some(alice_hash) = ev.router_hash else {
                    return;
                };
                let bob_hash = peer_hash;
                // The RouterInfo block in the same datagram is delivered through the router
                // channel, so the store is given a brief chance to land before the decision;
                // retries with delays run while the RouterInfo is still missing.
                let mut alice_vk = None;
                for attempt in 0..4 {
                    alice_vk = self
                        .netdb
                        .find_by_identity_hash(&alice_hash)
                        .await
                        .and_then(|ri| ed25519_vk(&ri));
                    if alice_vk.is_some() || attempt == 3 {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(50)).await;
                }
                let decision = charlie_decide_msg2(&ev, &bob_hash, alice_vk.as_ref(), true, false);
                let sig = i2p_crypto::sign::sign_bytes(
                    &self.ctx.keys().ed25519_signing,
                    &peer_test_validate_data34(&bob_hash, &alice_hash, &decision.prefix),
                );
                let mut signed3 = decision.prefix.clone();
                signed3.extend_from_slice(&sig);
                if let Err(e) = self
                    .spec
                    .send_peer_test(conn, 3, decision.code, None, &signed3)
                    .await
                {
                    warn!(?e, "peer test msg 3 send failed");
                }
                if decision.code != 0 {
                    debug!(
                        code = decision.code,
                        "peer test: msg 2 rejected (we are Charlie)"
                    );
                    return;
                }
                let Some(alice_ep) = decision.endpoint.and_then(public_ssu2_endpoint) else {
                    return;
                };
                // Alice's intro key is used for the direct probe and for msg 7 encryption.
                let alice_intro = match self.netdb.find_by_identity_hash(&alice_hash).await {
                    Some(ri) => ri.ssu2_address(true).and_then(|a| a.ssu2_intro_key()),
                    None => None,
                };
                let Some(alice_intro) = alice_intro else {
                    return;
                };
                let link = self
                    .spec
                    .open_peer_test_link_remote(decision.nonce, alice_ep, alice_intro)
                    .await;
                self.peer_tests.lock().await.insert(
                    decision.nonce,
                    PtState {
                        role: PtRole::Charlie,
                        link: Some(link),
                        peer_hash: bob_hash,
                        alice_conn: None,
                        claimed: None,
                        charlie_ep: Some(alice_ep),
                        charlie_data: signed3.clone(),
                        msg5_received: false,
                        msg6_sent: false,
                        msg5_resends: 0,
                        last_send: epoch_secs(),
                        created: epoch_secs(),
                    },
                );
                if let Err(e) = self.spec.send_peer_test_msg(link, 5, None, &signed3).await {
                    debug!(?e, "peer test msg 5 send failed");
                } else {
                    info!(nonce = decision.nonce, %alice_ep, "peer test: msg 5 probe sent to Alice (we are Charlie)");
                }
            }
            // In the Bob role, Charlie's msg 3 is forwarded to Alice as msg 4.
            3 => {
                let st = self.peer_tests.lock().await.get(&nonce).cloned();
                let Some(st) = st else {
                    return;
                };
                let Some(alice_conn) = st.alice_conn else {
                    return;
                };
                // msg 4 carries the block (4, code, Charlie's hash, msg 3 signed data), sent
                // on Alice's session with Charlie's RouterInfo block first, so Alice can reach
                // Charlie for msg 6 without a NetDB lookup.
                let charlie_ri_bytes = peer_ri.wire_bytes();
                if let Err(e) = self
                    .spec
                    .send_peer_test_with_ri(
                        alice_conn,
                        4,
                        ev.code,
                        Some(peer_hash),
                        &ev.data,
                        Some(&charlie_ri_bytes),
                    )
                    .await
                {
                    debug!(?e, "peer test msg 4 send failed");
                } else {
                    debug!(nonce, "peer test: msg 3 forwarded as msg 4 (we are Bob)");
                }
                self.peer_tests.lock().await.remove(&nonce);
            }
            // In the Alice role, Charlie has responded with msg 4 from Bob.
            4 => {
                let st = self.peer_tests.lock().await.get(&nonce).cloned();
                let Some(st) = st else {
                    return;
                };
                if st.role != PtRole::Alice {
                    return;
                }
                let charlie_hash = ev.router_hash;
                let charlie_vk = match charlie_hash {
                    Some(h) => self
                        .netdb
                        .find_by_identity_hash(&h)
                        .await
                        .and_then(|ri| ed25519_vk(&ri)),
                    None => None,
                };
                let decision =
                    alice_decide_msg4(&ev, &st.peer_hash, &own_hash, charlie_vk.as_ref());
                if decision.code != 0 {
                    info!(code = decision.code, nonce, "peer test: msg 4 error");
                    self.cleanup_peer_test(&nonce).await;
                    return;
                }
                // Charlie's endpoint and intro key come from his RouterInfo.
                let charlie = match charlie_hash {
                    Some(h) => self.netdb.find_by_identity_hash(&h).await.and_then(|ri| {
                        let a = ri.ssu2_address(true)?;
                        let host = a.host()?;
                        let port = a.port()?;
                        let ep: SocketAddr = format!("{host}:{port}").parse().ok()?;
                        let ep = public_ssu2_endpoint(ep)?;
                        let intro = a.ssu2_intro_key()?;
                        Some((ep, intro))
                    }),
                    None => None,
                };
                let Some((charlie_ep, charlie_intro)) = charlie else {
                    self.cleanup_peer_test(&nonce).await;
                    return;
                };
                {
                    let mut m = self.peer_tests.lock().await;
                    if let Some(s) = m.get_mut(&nonce) {
                        s.charlie_ep = Some(charlie_ep);
                        s.charlie_data = ev.data.clone();
                    }
                }
                if let Some(link) = st.link {
                    self.spec.set_peer_test_intro(link, charlie_intro).await;
                }
                info!(nonce, %charlie_ep, "peer test: Charlie responded (msg 4)");
                // msg 6 is sent immediately when the direct probe has already arrived;
                // otherwise the maintenance loop sends it after a short delay.
                if st.msg5_received {
                    let st2 = self.peer_tests.lock().await.get(&nonce).cloned();
                    if let Some(st2) = st2 {
                        self.send_peer_test_msg6(&nonce, &st2).await;
                    }
                } else {
                    let mut m = self.peer_tests.lock().await;
                    if let Some(s) = m.get_mut(&nonce) {
                        // The delayed msg 6 is triggered on the next loop tick.
                        s.last_send = 0;
                    }
                }
            }
            _ => debug!(msg = ev.msg, "peer test: unknown msg"),
        }
    }

    /// This handles the out-of-session peer test messages, msgs 5-7.
    async fn handle_peer_test_inbound(&self, m: PeerTestInbound) {
        match m.msg {
            // Alice: Charlie's direct probe arrived, proving our claimed endpoint
            // reachable; reachability is recorded as OK, the endpoint is published, and the
            // handshake finishes with msg 6.
            5 => {
                let st = self.peer_tests.lock().await.get(&m.nonce).cloned();
                let Some(st) = st else { return };
                if st.role != PtRole::Alice {
                    return;
                }
                {
                    let mut mm = self.peer_tests.lock().await;
                    if let Some(s) = mm.get_mut(&m.nonce) {
                        s.msg5_received = true;
                    }
                }
                if let Some(ep) = st.claimed {
                    info!(%ep, nonce = m.nonce, "peer test: DIRECT probe received — endpoint proven reachable, publishing it");
                    self.ctx.set_ssu2_external_endpoint(Some(ep)).await;
                }
                if !st.msg6_sent && st.charlie_ep.is_some() {
                    let st2 = self.peer_tests.lock().await.get(&m.nonce).cloned();
                    if let Some(st2) = st2 {
                        self.send_peer_test_msg6(&m.nonce, &st2).await;
                    }
                }
            }
            // Charlie: Alice acknowledged our probe, so msg 7 answers with her observed
            // endpoint, the datagram source, and the test finishes.
            6 => {
                let st = self.peer_tests.lock().await.get(&m.nonce).cloned();
                let Some(st) = st else { return };
                if st.role != PtRole::Charlie {
                    return;
                }
                if let Some(link) = st.link {
                    if let Err(e) = self
                        .spec
                        .send_peer_test_msg(link, 7, Some(m.source), &m.data)
                        .await
                    {
                        debug!(?e, "peer test msg 7 send failed");
                    } else {
                        info!(nonce = m.nonce, observed = %m.source, "peer test: msg 6 received, msg 7 sent (we are Charlie)");
                    }
                }
                self.cleanup_peer_test(&m.nonce).await;
            }
            // Alice: Charlie's msg 7 carries our observed endpoint in its Address block.
            7 => {
                let st = self.peer_tests.lock().await.get(&m.nonce).cloned();
                let Some(st) = st else { return };
                if st.role != PtRole::Alice {
                    return;
                }
                if let Some(observed) = m.address {
                    let bind_port = self.ctx.config().ssu2_bind_port;
                    if st.msg5_received {
                        // The endpoint was published when the direct probe (msg 5) arrived, and msg 7
                        // never publishes it, only running the symmetric-NAT check below. The guard (from
                        // the `live14` run) exists because a peer once reported the source port of our
                        // msg 6, a NAT mapping differing from the proven claim; adopting it poisoned the
                        // published address and every later peer test probed the wrong port.
                        if self.ctx.ssu2_external_endpoint().await != Some(observed) {
                            debug!(%observed, nonce = m.nonce, "peer test: msg 7 address differs from the proven endpoint; kept published endpoint");
                        } else {
                            info!(%observed, nonce = m.nonce, "peer test: complete (direct reachability confirmed)");
                        }
                    } else {
                        self.ctx.set_ssu2_last_observed(Some(observed)).await;
                        if observed.port() == bind_port {
                            info!(%observed, nonce = m.nonce, "peer test: firewalled, UDP port preserved (claim kept for retry)");
                        } else {
                            info!(%observed, nonce = m.nonce, "peer test: symmetric NAT (mapped port differs from bind) — direct reachability needs a port forward");
                        }
                    }
                } else {
                    debug!(nonce = m.nonce, "peer test: msg 7 without address block");
                }
                self.cleanup_peer_test(&m.nonce).await;
            }
            _ => {}
        }
    }

    /// Drops a peer test: closes its link and forgets the state.
    async fn cleanup_peer_test(&self, nonce: &u32) {
        let st = self.peer_tests.lock().await.remove(nonce);
        if let Some(st) = st {
            if let Some(link) = st.link {
                self.spec.close_peer_test_link(link).await;
            }
        }
    }
}

/// Returns seconds since the Unix epoch.
fn epoch_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Extracts the nonce from the signed-data prefix of a peer test, laid out as
/// `ver`, `nonce` in big-endian order, `ts`, and the remaining fields.
fn nonce_of(data: &[u8]) -> u32 {
    if data.len() >= 5 {
        u32::from_be_bytes(data[1..5].try_into().unwrap())
    } else {
        0
    }
}

/// Returns the raw Ed25519 verification key of a RouterInfo identity.
fn ed25519_vk(ri: &i2p_core::RouterInfo) -> Option<[u8; 32]> {
    if ri.identity.signing_key_type() != i2p_core::identity::SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519 {
        return None;
    }
    let raw = ri.identity.signing_public_key_raw();
    if raw.len() != 32 {
        return None;
    }
    let mut vk = [0u8; 32];
    vk.copy_from_slice(raw);
    Some(vk)
}

/// Sessions already registered for `peer_pk`, other than `new_conn`: the
/// candidates an IdentHash collision must terminate, with reason 22.
fn replaced_conns_for_peer(
    reg: &HashMap<u64, ([u8; 32], bool, u64)>,
    peer_pk: [u8; 32],
    new_conn: u64,
) -> Vec<u64> {
    reg.iter()
        .filter(|(c, (pk, _, _))| *pk == peer_pk && **c != new_conn)
        .map(|(c, _)| *c)
        .collect()
}

/// Wind-down of a session pump's send queue.
///
/// Routing to the dying pump stops FIRST: while the peer's route still maps to
/// this pump's sender, forwarding a drained message through `send_i2np` posts it
/// straight back into the very channel being drained, a self-feeding hot loop
/// observed live at about 1.5 M `send_i2np` calls per second for hours, inflating
/// bandwidth statistics to terabytes while the wire stayed quiet. Buffered
/// messages are then handed to the session that now owns the peer's route, the
/// replacement, or parked in the dial-on-demand queue for the next registration.
/// Returns the number of messages parked.
#[cfg(test)]
async fn move_dead_send_queue(
    ctx: &RouterContext,
    peer_pk: &[u8; 32],
    tx_watch: &tokio::sync::mpsc::Sender<I2npOutbound>,
    retained: Option<I2npOutbound>,
    rx: &mut tokio::sync::mpsc::Receiver<I2npOutbound>,
) -> usize {
    ctx.remove_session_if(peer_pk, tx_watch).await;
    drain_dead_send_queue(ctx, peer_pk, retained.into_iter().collect(), rx).await
}

async fn drain_dead_send_queue(
    ctx: &RouterContext,
    peer_pk: &[u8; 32],
    retained: Vec<I2npOutbound>,
    rx: &mut tokio::sync::mpsc::Receiver<I2npOutbound>,
) -> usize {
    let mut parked = 0usize;
    // Because the pump's retained messages left the channel ahead of everything
    // still queued there, they are handed over first in FIFO order.
    let mut first = retained.into_iter();
    loop {
        let msg = match first.next() {
            Some(msg) => msg,
            None => match rx.try_recv() {
                Ok(msg) => msg,
                Err(_) => break,
            },
        };
        if ctx.send_i2np(peer_pk, msg.clone()).await.is_err() && ctx.queue_i2np(*peer_pk, msg) {
            parked += 1;
        }
    }
    parked
}

/// What one pump send attempt decided.
enum PumpSend {
    /// The transport took the message, which either went out or waits in its
    /// queue.
    Sent,
    /// A confirmed local refusal returned the same message in `pending`.
    Retain,
    /// The transport owns the message, so the pump must wind down.
    Fatal,
}

/// Hands one message to the transport **by value**, with no payload clone, and
/// settles the pump's pending slot from the outcome.
///
/// The payload is handed back only on a confirmed local refusal, when nothing was
/// accepted and nothing reached the wire, so the retry cannot duplicate it. Every
/// other failure is a single, final outcome, and the message stays with the
/// transport.
async fn pump_send(
    spec: &SpecUdp,
    conn_id: u64,
    msg: I2npMessage,
    header: Option<(u32, u64)>,
    backlog: &i2p_transport_ssu2::transport::SendBacklog,
    pending: &mut std::collections::VecDeque<(I2npMessage, Option<(u32, u64)>)>,
) -> PumpSend {
    match spec.send_with_header_or_return(conn_id, msg, header).await {
        Ok(SendAttempt::Accepted) => PumpSend::Sent,
        Ok(SendAttempt::Refused(msg, header)) => {
            // The hard byte bound can refuse while the published watermark still says the
            // queue is not full, because a large message may sit behind a nearly full queue,
            // so the pump pauses instead of spinning on that edge.
            if !backlog.is_full() {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            pending.push_front((msg, header));
            PumpSend::Retain
        }
        Err(e) => {
            log_pump_send_failure(spec, conn_id, &e).await;
            PumpSend::Fatal
        }
    }
}

/// Logs why an SSU2 session pump gives up after a send failure and lets the caller
/// wind it down (two send sites, one message).
async fn log_pump_send_failure(spec: &SpecUdp, conn_id: u64, e: &anyhow::Error) {
    let st = spec.state(conn_id).await;
    let reason = spec.termination_reason(conn_id).await;
    debug!(
        conn_id,
        ?st,
        reason,
        ?e,
        "SSU2 send failed, winding down session pump"
    );
}

#[cfg(test)]
#[path = "tests.rs"]
mod replacement_tests;
