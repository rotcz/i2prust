//! A SOCKS proxy over I2P, serving SOCKS5 with no authentication or the
//! no-op user and password subnegotiation, SOCKS4a, and the SOCKS5 UDP
//! ASSOCIATE relay of RFC 1928 section 7 over the I2P datagram transport.
//!
//! The behaviour follows the reference conventions:
//! - only `ADDR_DNS` (domain) destinations are routable inside I2P; literal
//!   IPv4 and IPv6 requests receive `SOCKS5_ADDR_UNSUP`, and a SOCKS4 request
//!   carrying a real IPv4 address is rejected in the same way, for an upstream
//!   proxy would be needed to reach it,
//! - `CONNECT` pumps raw bytes without retrying, since the client sees a plain
//!   TCP connection and may reconnect by itself, while `BIND` is rejected with
//!   `SOCKS5_CMD_UNSUP`,
//! - SOCKS4a is detected by `0.0.0.X` with `X` in `1..=255` and the hostname
//!   following the user id, and its replies use the SOCKS4 code space, where
//!   90 means granted,
//! - the version 5 success reply for a `.i2p` name is rewritten to the all-zero
//!   IPv4 address, the "six HEX zeros" of the wire convention, which SOCKS5
//!   clients accept as an opaque bound address.
//!
//! UDP ASSOCIATE follows the reference UDP relay:
//! - the ASSOCIATE reply carries the address of the relay UDP socket, on an
//!   ephemeral port, and the association lives while the TCP control connection
//!   stays open,
//! - client datagrams `[RSV:2][FRAG:1][ATYP][DST.ADDR][DST.PORT][DATA]` are
//!   unwrapped, with `FRAG != 0` and non-domain address types dropped, the
//!   destination is resolved, and the payload is sent as an I2P datagram with
//!   `fromPort` equal to the relay port so that replies route back to this
//!   association,
//! - the original header of the client is cached per `(destination, port)` and
//!   prepended to replies, so that a reply appears to come from the address the
//!   client addressed, while replies from unknown sources are dropped as
//!   RFC 1928 requires.

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::sync::Mutex as StdMutex;

use anyhow::Result;
use i2p_streaming::stream::StreamingDestination;
use tokio::io::{
    AsyncBufRead, AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader,
};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::Mutex;
use tracing::{debug, error, info, warn};

use crate::activity::ListenerActivity;
use crate::destination::DestinationContext;
use crate::http_proxy::{
    destination_backoff_secs, is_blocked_outproxy_target, is_i2p_host, pump_stream,
    resolve_destination, resolve_destination_wait, select_outproxy, upstream_http_connect,
    upstream_socks5_connect, OutproxyEndpoint, OutproxyScheme, ProxyIdentityProvider,
    ProxyIsolationKey, StreamGate, ASYNC_RESOLVE_WAIT,
};
use crate::pump::StreamLease;
use crate::LookupCb;

/// The cache of reply headers, mapping `(destination, port)` to the original header sent by the client.
type ReplyHeaderCache = Arc<StdMutex<HashMap<([u8; 32], u16), Vec<u8>>>>;

/// The upper bound of [`ReplyHeaderCache`]: a client that talks to thousands
/// of destinations would otherwise let the cache grow for the whole lifetime
/// of the association. Evicting an entry merely means that a reply from that
/// source is dropped, which RFC 1928 already requires for unknown sources.
const MAX_UDP_DESTINATIONS: usize = 256;

/// Remembers the client's header for one `(destination, port)`, evicting an
/// arbitrary older entry when the cache is full.
fn cache_reply_header(
    cache: &mut HashMap<([u8; 32], u16), Vec<u8>>,
    key: ([u8; 32], u16),
    header: Vec<u8>,
) {
    if cache.len() >= MAX_UDP_DESTINATIONS && !cache.contains_key(&key) {
        if let Some(old) = cache.keys().next().copied() {
            cache.remove(&old);
        }
    }
    cache.insert(key, header);
}

/// The largest hostname that a SOCKS request may carry, namely 255 bytes.
const MAX_HOSTNAME: usize = 255;

/// The largest UDP relay datagram, header and payload together, since 64 KiB is the limit of UDP itself.
const MAX_UDP_PACKET: usize = 65536;

/// How long a client may take to finish the SOCKS negotiation, covering the
/// greeting, the authentication and the request. A silent peer once held a
/// connection slot forever, so the negotiation is bounded by 15 seconds, the
/// initial socket timeout of the reference behaviour; that timeout applies
/// only to the negotiation and is lifted afterwards, leaving the data phase
/// untimed here as it is there.
const HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(15);

/// The number of concurrent SOCKS connections served before new accepts are
/// dropped. An unbounded `tokio::spawn` per accepted socket would let any
/// local process, or a malicious I2P peer for other listeners, exhaust the
/// file descriptors of the process.
const MAX_CONCURRENT_CONNECTIONS: usize = 256;

/// The SOCKS5 reply codes of RFC 1928.
const REP5_OK: u8 = 0;
const REP5_GENERAL_FAILURE: u8 = 1;
const REP5_HOST_UNREACH: u8 = 4;
const REP5_CONN_REFUSED: u8 = 5;
const REP5_CMD_UNSUP: u8 = 7;
const REP5_ADDR_UNSUP: u8 = 8;
/// The SOCKS4 reply codes, where 90 grants the request and 91 refuses it.
const REP4_OK: u8 = 90;
const REP4_FAIL: u8 = 91;

/// The SOCKS5 address types of RFC 1928.
const ATYP_IPV4: u8 = 1;
const ATYP_DNS: u8 = 3;
const ATYP_IPV6: u8 = 4;

/// The configuration of the SOCKS proxy.
#[derive(Debug, Clone)]
pub struct SocksConfig {
    /// Reports whether the proxy is enabled.
    pub enabled: bool,
    /// The bind address of the proxy listener.
    pub bind_address: String,
    /// The port of the proxy listener, which convention fixes at 4447.
    pub port: u16,
    /// Whether UDP ASSOCIATE is served; this requires the datagram transport
    /// hooks of the router, and without them the command is rejected either
    /// way.
    pub udp_enabled: bool,
    /// Optional I2P outproxies for clearnet and literal IP requests, chosen
    /// stickily by target host; both the HTTP CONNECT scheme, which is the
    /// default, and the `socks5://` scheme are supported.
    pub outproxies: Vec<OutproxyEndpoint>,
}

impl Default for SocksConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            bind_address: "127.0.0.1".to_string(),
            port: 4447,
            udp_enabled: true,
            outproxies: Vec::new(),
        }
    }
}

/// A single datagram arriving from I2P for a UDP association.
#[derive(Debug, Clone)]
pub struct SocksInboundDatagram {
    /// The destination hash of the sender.
    pub from_hash: [u8; 32],
    /// The sender port, the `fromPort` of I2CP, which is the source port of the remote datagram.
    pub from_port: u16,
    /// The datagram payload, to which the SOCKS5 UDP header is prepended from
    /// the header cache of the association.
    pub payload: Vec<u8>,
}

/// Sends one I2P datagram, taking `(association, to_hash, from_port, to_port,
/// payload)`. The `from_port` is the relay port of the association, so that
/// replies come back to the matching receiver.
///
/// The association is handed over so that the transport can tie its work to
/// it, and a datagram admitted for an association that has since closed is
/// dropped. A local refusal is returned as an error and must be treated as a
/// dropped datagram, for there is no network delivery to report.
pub type DatagramSendCb = Arc<
    dyn Fn(&UdpAssociation, [u8; 32], u16, u16, Vec<u8>) -> Result<()> + Send + Sync,
>;

/// The lifetime of one SOCKS5 UDP association, created with the association
/// and cancelled when its TCP control connection ends, as RFC 1928 requires.
pub type UdpAssociation = crate::cancel::SendCancel;

/// The callback that registers a datagram receiver for `port`; the token it
/// returns unregisters the receiver when the association closes.
pub type DatagramSubscribeCb = Arc<
    dyn Fn(u16, Arc<dyn Fn(SocksInboundDatagram) + Send + Sync>) -> Box<dyn Fn() + Send + Sync>
        + Send
        + Sync,
>;

/// The `Box<dyn Fn()>` token returned by a datagram subscribe callback.
pub type DatagramUnsubscribe = Box<dyn Fn() + Send + Sync>;

/// Unregisters the datagram receiver of an association when dropped.
///
/// The SOCKS loop once called the token only on its clean exit path, so a
/// cancelled task or an early `?` left the receiver of a dead association
/// registered forever; the drop guard closes that path.
struct UnsubscribeOnDrop(Option<DatagramUnsubscribe>);

impl UnsubscribeOnDrop {
    fn new(token: DatagramUnsubscribe) -> Self {
        Self(Some(token))
    }

    /// Runs the token now, so that dropping the guard later does nothing.
    fn call(mut self) {
        if let Some(token) = self.0.take() {
            token();
        }
    }
}

impl Drop for UnsubscribeOnDrop {
    fn drop(&mut self) {
        if let Some(token) = self.0.take() {
            token();
        }
    }
}

/// The router-side UDP transport hooks that UDP ASSOCIATE requires.
#[derive(Clone)]
pub struct SocksUdpHooks {
    /// The destination hash that owns the outgoing datagrams.
    pub from_hash: [u8; 32],
    /// The datagram send callback, admitted by the bounded scheduler of the
    /// router, where `Ok` means queued rather than delivered.
    pub send: DatagramSendCb,
    /// The callback that registers a receiver on the datagram service of the destination.
    pub subscribe: DatagramSubscribeCb,
}

/// The SOCKS proxy, which bridges local SOCKS clients to I2P streams and
/// datagrams.
pub struct SocksProxy {
    config: SocksConfig,
    /// The streaming endpoint of the hosted destination that owns the outgoing
    /// connections.
    streaming: Arc<Mutex<StreamingDestination>>,
    /// The optional name lookup, covering the address book and b33 resolution.
    lookup_cb: Option<LookupCb>,
    /// The optional UDP ASSOCIATE transport, given as datagram service hooks.
    udp: Option<SocksUdpHooks>,
    /// The open client connections, read by the console of the router.
    listener: ListenerActivity,
    /// The per-destination stream budget and `429` cooldown, shared with the
    /// HTTP proxy, since both reach the same destinations from one hosted
    /// destination.
    gate: StreamGate,
    /// The context of the hosted destination, which carries the per-destination
    /// connect backoff, so that a destination that has just refused us is not
    /// fed another connection.
    dest_ctx: Option<Arc<Mutex<DestinationContext>>>,
    /// The optional Proposal 166 per-host identity multiplexer.
    identity_provider: Option<ProxyIdentityProvider>,
}

impl SocksProxy {
    pub fn new(
        config: SocksConfig,
        streaming: Arc<Mutex<StreamingDestination>>,
        lookup_cb: Option<LookupCb>,
    ) -> Self {
        Self {
            config,
            streaming,
            lookup_cb,
            udp: None,
            listener: ListenerActivity::default(),
            gate: StreamGate::new(),
            dest_ctx: None,
            identity_provider: None,
        }
    }

    /// Attaches a Proposal 166 host-isolated identity multiplexer.
    pub fn set_identity_provider(&mut self, provider: ProxyIdentityProvider) {
        self.identity_provider = Some(provider);
    }

    /// The live counters of client connections.
    pub fn activity(&self) -> ListenerActivity {
        self.listener.clone()
    }

    /// Attaches the datagram transport of the router for UDP ASSOCIATE.
    pub fn set_udp(&mut self, hooks: SocksUdpHooks) {
        self.udp = Some(hooks);
    }

    /// Shares one [`StreamGate`] with the HTTP proxy (see
    /// [`crate::http_proxy::HttpProxy::set_gate`]).
    pub fn set_gate(&mut self, gate: StreamGate) {
        self.gate = gate;
    }

    /// Attaches the context of the hosted destination, whose connect backoff
    /// refuses further connections to a destination that keeps swallowing
    /// `SYN`s.
    pub fn set_destination_context(&mut self, ctx: Arc<Mutex<DestinationContext>>) {
        self.dest_ctx = Some(ctx);
    }

    /// Starts the proxy listener.
    pub async fn run(&self) -> Result<()> {
        if !self.config.enabled {
            info!("SOCKS proxy is disabled");
            return Ok(());
        }
        let addr = format!("{}:{}", self.config.bind_address, self.config.port);
        let listener = TcpListener::bind(&addr).await?;
        info!(addr = %addr, "SOCKS proxy started");
        let streaming = self.streaming.clone();
        let lookup = self.lookup_cb.clone();
        let udp = if self.config.udp_enabled {
            self.udp.clone()
        } else {
            None
        };
        // The UDP relay sockets bind on ephemeral ports alongside the proxy listener.
        let udp_bind = format!("{}:0", self.config.bind_address);
        let limiter = Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CONNECTIONS));
        let listener_activity = self.listener.clone();
        // The gate is shared with the HTTP proxy when the router owns both, so
        // that one destination never sees two independent stream budgets.
        let gate = self.gate.clone();
        gate.spawn_pruner();
        let dest_ctx = self.dest_ctx.clone();
        let outproxies = self.config.outproxies.clone();
        let identity_provider = self.identity_provider.clone();
        loop {
            match listener.accept().await {
                Ok((tcp, peer)) => {
                    // Nagle would hold the SOCKS replies, and the small tunnel
                    // segments, until the delayed acknowledgement arrives, so
                    // it is disabled.
                    let _ = tcp.set_nodelay(true);
                    let Ok(permit) = limiter.clone().try_acquire_owned() else {
                        debug!(peer = %peer, "SOCKS proxy: connection limit reached, dropping");
                        listener_activity.rejected();
                        drop(tcp);
                        continue;
                    };
                    debug!(peer = %peer, "SOCKS proxy connection");
                    let streaming = streaming.clone();
                    let lookup = lookup.clone();
                    let udp = udp.clone();
                    let udp_bind = udp_bind.clone();
                    let listener_activity = listener_activity.clone();
                    let gate = gate.clone();
                    let dest_ctx = dest_ctx.clone();
                    let outproxies = outproxies.clone();
                    let identity_provider = identity_provider.clone();
                    tokio::spawn(async move {
                        let _connection = listener_activity.accepted();
                        let _permit = permit;
                        if let Err(e) = handle_client(
                            tcp,
                            streaming,
                            lookup,
                            udp,
                            udp_bind,
                            gate,
                            dest_ctx,
                            outproxies,
                            identity_provider,
                        )
                        .await
                        {
                            debug!(error = %e, "SOCKS proxy connection ended");
                        }
                    });
                }
                Err(e) => {
                    error!(error = %e, "SOCKS proxy accept error");
                    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                }
            }
        }
    }
}

/// Picks the authentication method: no authentication whenever it is offered,
/// which is a saner choice than scanning for the last method and yields the
/// same wire result for ordinary clients, otherwise the no-op user and
/// password subnegotiation, and `None` when no method is acceptable, in which
/// case the reply is `0xFF` and the connection closes.
pub fn choose_auth(methods: &[u8]) -> Option<u8> {
    if methods.contains(&0) {
        Some(0)
    } else if methods.contains(&2) {
        Some(2)
    } else {
        None
    }
}

/// Builds a SOCKS5 reply. A `.i2p` domain reply is rewritten to the all-zero
/// IPv4 address, the "six HEX zeros" of the wire convention, because no
/// literal address can describe an I2P destination; RFC 1928 allows this, and
/// clients treat the address as opaque. Names longer than the 255-byte field,
/// such as full Base64 destinations used as hostnames, take the same zero
/// form so that the reply is always well-formed.
pub fn socks5_reply(rep: u8, atyp: u8, addr: &[u8], name: &str, port: u16) -> Vec<u8> {
    match atyp {
        ATYP_DNS
            if name.ends_with(".i2p")
                || name.ends_with(".i2p.alt")
                || name.len() > MAX_HOSTNAME =>
        {
            vec![5, rep, 0, ATYP_IPV4, 0, 0, 0, 0, 0, 0]
        }
        ATYP_DNS => {
            let n = name.as_bytes();
            let n = &n[..n.len().min(MAX_HOSTNAME)];
            let mut v = vec![5, rep, 0, ATYP_DNS, n.len() as u8];
            v.extend_from_slice(n);
            v.extend_from_slice(&port.to_be_bytes());
            v
        }
        ATYP_IPV6 => {
            let mut v = vec![5, rep, 0, ATYP_IPV6];
            v.extend_from_slice(addr);
            v.extend_from_slice(&port.to_be_bytes());
            v
        }
        _ => {
            let mut v = vec![5, rep, 0, ATYP_IPV4];
            v.extend_from_slice(addr);
            v.extend_from_slice(&port.to_be_bytes());
            v
        }
    }
}

/// Builds a SOCKS4 reply in the form `[0][code][port BE][ip]`.
pub fn socks4_reply(code: u8, ip: [u8; 4], port: u16) -> [u8; 8] {
    let p = port.to_be_bytes();
    [0, code, p[0], p[1], ip[0], ip[1], ip[2], ip[3]]
}

/// Formats a SOCKS5 target `(atyp, addr, host)` into a clearnet host string,
/// either `1.2.3.4`, `[2001:db8::1]` or `example.com`, for HTTP CONNECT and
/// sticky outproxy selection.
fn format_socks_target_host(atyp: u8, addr: &[u8], host: &str) -> Option<String> {
    match atyp {
        ATYP_DNS => (!host.is_empty()).then(|| host.to_string()),
        ATYP_IPV4 if addr.len() == 4 => {
            Some(std::net::Ipv4Addr::new(addr[0], addr[1], addr[2], addr[3]).to_string())
        }
        ATYP_IPV6 if addr.len() == 16 => {
            let octets: [u8; 16] = addr.try_into().ok()?;
            Some(format!("[{}]", std::net::Ipv6Addr::from(octets)))
        }
        _ => None,
    }
}

/// The timeout for the upstream outproxy handshake, whether `CONNECT` or `SOCKS5`.
const OUTPROXY_HANDSHAKE_TIMEOUT: std::time::Duration = std::time::Duration::from_secs(60);

/// Serves one proxied client connection.
#[allow(clippy::too_many_arguments)]
async fn handle_client(
    tcp: TcpStream,
    streaming: Arc<Mutex<StreamingDestination>>,
    lookup_cb: Option<LookupCb>,
    udp: Option<SocksUdpHooks>,
    udp_bind: String,
    gate: StreamGate,
    dest_ctx: Option<Arc<Mutex<DestinationContext>>>,
    outproxies: Vec<OutproxyEndpoint>,
    identity_provider: Option<ProxyIdentityProvider>,
) -> Result<()> {
    // The UDP relay accepts datagrams only from the address of this peer, which
    // is captured before the stream is split.
    let tcp_peer_ip = tcp.peer_addr().ok().map(|a| a.ip());
    let (r, mut w) = tcp.into_split();
    let mut reader = BufReader::new(r);
    // The first byte decides the protocol version, and a peer that connects and
    // then says nothing would otherwise hold this task, and its descriptor,
    // forever.
    let version = match tokio::time::timeout(HANDSHAKE_TIMEOUT, read_u8(&mut reader)).await {
        Ok(Ok(v)) => v,
        Ok(Err(_)) => return Ok(()), // The client hung up before sending the version byte.
        Err(_) => {
            warn!("SOCKS: connection timed out before the version byte");
            return Ok(());
        }
    };
    match version {
        5 => {
            handle_v5_with_routing(
                &mut reader,
                &mut w,
                streaming,
                lookup_cb,
                udp,
                &udp_bind,
                &gate,
                &dest_ctx,
                tcp_peer_ip,
                &outproxies,
                &identity_provider,
            )
            .await
        }
        4 => {
            handle_v4_with_routing(
                &mut reader,
                &mut w,
                streaming,
                lookup_cb,
                &gate,
                &dest_ctx,
                &outproxies,
                &identity_provider,
            )
            .await
        }
        v => {
            warn!(version = v, "SOCKS: unsupported protocol version");
            Ok(())
        }
    }
}

async fn read_u8<R: AsyncRead + Unpin>(r: &mut R) -> Result<u8> {
    let mut b = [0u8; 1];
    r.read_exact(&mut b).await?;
    Ok(b[0])
}

async fn read_u16<R: AsyncRead + Unpin>(r: &mut R) -> Result<u16> {
    let mut b = [0u8; 2];
    r.read_exact(&mut b).await?;
    Ok(u16::from_be_bytes(b))
}

async fn read_n<R: AsyncRead + Unpin>(r: &mut R, n: usize) -> Result<Vec<u8>> {
    let mut v = vec![0u8; n];
    r.read_exact(&mut v).await?;
    Ok(v)
}

/// Reads a NUL-terminated string, stopping at the first `\0` and capping the
/// text at [`MAX_HOSTNAME`].
///
/// The buffered slice is scanned for `0` and consumption stops exactly after
/// it, so the next field, whether the host or the first payload byte, stays
/// in the reader.
async fn read_nul_string<R: AsyncBufRead + Unpin>(r: &mut R, max: usize) -> Result<String> {
    let mut out = Vec::new();
    loop {
        let consumed;
        let mut done = false;
        {
            let available = r.fill_buf().await?;
            if available.is_empty() {
                anyhow::bail!("SOCKS: connection closed inside a NUL-terminated string");
            }
            match available.iter().position(|&b| b == 0) {
                Some(pos) => {
                    out.extend_from_slice(&available[..pos]);
                    consumed = pos + 1;
                    done = true;
                }
                None => {
                    out.extend_from_slice(available);
                    consumed = available.len();
                }
            }
        }
        if out.len() > max {
            anyhow::bail!("SOCKS: NUL-terminated string too long");
        }
        r.consume(consumed);
        if done {
            return Ok(String::from_utf8_lossy(&out).into_owned());
        }
    }
}

/// The fields of a parsed SOCKS5 request.
struct V5Request {
    cmd: u8,
    atyp: u8,
    host: String,
    addr: Vec<u8>,
    port: u16,
}

/// How far the SOCKS5 negotiation has progressed, so that a timeout can answer
/// in the proper framing: a request reply written before the method selection,
/// and the no-op authentication reply, have reached the client would be read
/// as the next handshake message and would desynchronize it.
#[derive(Default)]
struct V5Phase {
    /// The greeting and the optional authentication are complete, so the
    /// client is now waiting for a reply to its request.
    greeted: bool,
}

/// Reads the SOCKS5 greeting, the optional no-op authentication and the
/// request. `Ok(None)` means that the negotiation has been answered with a
/// rejection and that the connection should simply close.
async fn negotiate_v5<R, W>(reader: &mut R, w: &mut W, phase: &mut V5Phase) -> Result<Option<V5Request>>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // The greeting begins after the version byte, which has already been consumed, and carries the method list.
    let nmethods = read_u8(reader).await? as usize;
    let methods = read_n(reader, nmethods.min(MAX_HOSTNAME)).await?;
    let Some(chosen) = choose_auth(&methods) else {
        warn!("SOCKS5: no acceptable authentication method");
        w.write_all(&[5, 0xFF]).await?;
        return Ok(None);
    };
    w.write_all(&[5, chosen]).await?;
    if chosen == 2 {
        // The user and password subnegotiation is a no-op, for any credentials are accepted.
        let _ver = read_u8(reader).await?;
        let ulen = read_u8(reader).await? as usize;
        let _user = read_n(reader, ulen).await?;
        let plen = read_u8(reader).await? as usize;
        let _passwd = read_n(reader, plen).await?;
        w.write_all(&[1, 0]).await?;
    }
    // From here on the client waits for a reply to its request rather than for
    // the greeting or the authentication reply, so a timeout may be reported in
    // request framing.
    phase.greeted = true;

    // The request consists of the version, the command, a reserved byte, the address type, the address and the port.
    let ver = read_u8(reader).await?;
    if ver != 5 {
        warn!(version = ver, "SOCKS5: unknown request version");
        w.write_all(&socks5_reply(1, ATYP_IPV4, &[0; 4], "", 0)).await?;
        return Ok(None);
    }
    let cmd = read_u8(reader).await?;
    let _rsv = read_u8(reader).await?;
    let atyp = read_u8(reader).await?;
    let (host, addr, port) = match atyp {
        ATYP_IPV4 => {
            let a = read_n(reader, 4).await?;
            (String::new(), a, read_u16(reader).await?)
        }
        ATYP_DNS => {
            let len = read_u8(reader).await? as usize;
            let name = String::from_utf8_lossy(&read_n(reader, len).await?).into_owned();
            let port = read_u16(reader).await?;
            (name, Vec::new(), port)
        }
        ATYP_IPV6 => {
            let a = read_n(reader, 16).await?;
            (String::new(), a, read_u16(reader).await?)
        }
        other => {
            // An unknown ATYP code is answered with the generic failure of
            // value 1; only known but unroutable types such as IPv4 and IPv6,
            // which are rejected below, receive `ADDR_UNSUP` of value 8.
            warn!(atyp = other, "SOCKS5: unknown address type");
            w.write_all(&socks5_reply(REP5_GENERAL_FAILURE, ATYP_IPV4, &[0; 4], "", 0))
                .await?;
            return Ok(None);
        }
    };
    Ok(Some(V5Request {
        cmd,
        atyp,
        host,
        addr,
        port,
    }))
}

/// Performs the SOCKS5 handshake and then either CONNECT or UDP ASSOCIATE.
#[cfg_attr(not(test), allow(dead_code))]
#[allow(clippy::too_many_arguments)]
async fn handle_v5<R, W>(
    reader: &mut R,
    w: &mut W,
    streaming: Arc<Mutex<StreamingDestination>>,
    lookup_cb: Option<LookupCb>,
    udp: Option<SocksUdpHooks>,
    udp_bind: &str,
    gate: &StreamGate,
    dest_ctx: &Option<Arc<Mutex<DestinationContext>>>,
    tcp_peer_ip: Option<IpAddr>,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    handle_v5_with_routing(
        reader,
        w,
        streaming,
        lookup_cb,
        udp,
        udp_bind,
        gate,
        dest_ctx,
        tcp_peer_ip,
        &[],
        &None,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
async fn handle_v5_with_routing<R, W>(
    reader: &mut R,
    w: &mut W,
    streaming: Arc<Mutex<StreamingDestination>>,
    lookup_cb: Option<LookupCb>,
    udp: Option<SocksUdpHooks>,
    udp_bind: &str,
    gate: &StreamGate,
    dest_ctx: &Option<Arc<Mutex<DestinationContext>>>,
    tcp_peer_ip: Option<IpAddr>,
    outproxies: &[OutproxyEndpoint],
    identity_provider: &Option<ProxyIdentityProvider>,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // The negotiation is bounded by `HANDSHAKE_TIMEOUT`, because a peer that
    // stalls in the middle of the greeting would otherwise pin this task and
    // its descriptor indefinitely; the data phase below is deliberately left
    // without a bound.
    let mut phase = V5Phase::default();
    let request = match tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        negotiate_v5(reader, w, &mut phase),
    )
    .await
    {
        Ok(Ok(Some(req))) => req,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            warn!("SOCKS5: handshake timed out");
            // The client expects a reply in request framing only once it has
            // seen the method selection; before that, a ten-byte reply would be
            // read as the greeting and would desynchronize it.
            if phase.greeted {
                let _ = w
                    .write_all(&socks5_reply(
                        REP5_GENERAL_FAILURE,
                        ATYP_IPV4,
                        &[0; 4],
                        "",
                        0,
                    ))
                    .await;
            }
            return Ok(());
        }
    };
    let V5Request {
        cmd,
        atyp,
        host,
        addr,
        port,
    } = request;

    if cmd == 3 {
        // UDP ASSOCIATE, from RFC 1928 section 7, is served over the datagram
        // transport of the router; the DST.ADDR and DST.PORT of the request,
        // usually 0.0.0.0:0, are ignored, and the client endpoint is learned
        // from the first datagram it relays.
        return handle_udp_associate(reader, w, udp, udp_bind, lookup_cb, tcp_peer_ip).await;
    }
    if cmd != 1 {
        // BIND is not supported, since only CONNECT and the UDP ASSOCIATE
        // handled above are served.
        warn!(cmd, "SOCKS5: unsupported command");
        w.write_all(&socks5_reply(REP5_CMD_UNSUP, atyp, &addr, &host, port))
            .await?;
        return Ok(());
    }
    if atyp != ATYP_DNS && outproxies.is_empty() {
        // Literal IPv4 and IPv6 addresses cannot be routed inside I2P, so they
        // are rejected unless an upstream proxy is configured.
        warn!("SOCKS5: literal IP destinations are not supported");
        w.write_all(&socks5_reply(REP5_ADDR_UNSUP, atyp, &addr, &host, port))
            .await?;
        return Ok(());
    }
    if atyp == ATYP_DNS && host.is_empty() {
        w.write_all(&socks5_reply(REP5_HOST_UNREACH, ATYP_DNS, &[], &host, 0))
            .await?;
        return Ok(());
    }

    let direct_hash = if atyp == ATYP_DNS {
        resolve_destination_wait(&host, &lookup_cb, ASYNC_RESOLVE_WAIT).await
    } else {
        None
    };

    let (hash, dial_port, outproxy_used): ([u8; 32], u16, Option<OutproxyEndpoint>) =
        if let Some(h) = direct_hash {
            (h, port, None)
        } else if !outproxies.is_empty() && (atyp != ATYP_DNS || !is_i2p_host(&host)) {
            let Some(target_host) = format_socks_target_host(atyp, &addr, &host) else {
                w.write_all(&socks5_reply(REP5_ADDR_UNSUP, atyp, &addr, &host, port))
                    .await?;
                return Ok(());
            };
            if is_blocked_outproxy_target(&target_host) {
                warn!(target = %target_host, "SOCKS5: refusing to route local target to outproxy");
                w.write_all(&socks5_reply(REP5_HOST_UNREACH, atyp, &addr, &host, port))
                    .await?;
                return Ok(());
            }
            let ep = select_outproxy(outproxies, &target_host)
                .expect("non-empty outproxies")
                .clone();
            let Some(out_hash) =
                resolve_destination_wait(&ep.host, &lookup_cb, ASYNC_RESOLVE_WAIT).await
            else {
                warn!(outproxy = %ep.host, "SOCKS5: cannot resolve configured outproxy");
                w.write_all(&socks5_reply(REP5_HOST_UNREACH, atyp, &addr, &host, port))
                    .await?;
                return Ok(());
            };
            debug!(
                target = %target_host,
                port,
                outproxy = %ep.host,
                outproxy_port = ep.port,
                scheme = ?ep.scheme,
                "SOCKS5: routing clearnet target via I2P outproxy"
            );
            (out_hash, ep.port, Some(ep))
        } else {
            warn!(host = %host, "SOCKS5: cannot resolve destination");
            w.write_all(&socks5_reply(REP5_HOST_UNREACH, ATYP_DNS, &[], &host, port))
                .await?;
            return Ok(());
        };

    // Proposal 166: the connection switches to the isolated identity belonging to this destination or outproxy.
    let isolated_identity = if let Some(provider) = identity_provider {
        let key = if outproxy_used.is_some() {
            ProxyIsolationKey::Outproxy(hash)
        } else {
            ProxyIsolationKey::I2pDestination(hash)
        };
        Some(provider(key).await)
    } else {
        None
    };
    let streaming = isolated_identity
        .as_ref()
        .map(|id| id.streaming.clone())
        .unwrap_or(streaming);
    let dest_ctx = isolated_identity
        .as_ref()
        .map(|id| &id.dest_ctx)
        .unwrap_or(dest_ctx);
    let gate = isolated_identity
        .as_ref()
        .map(|id| &id.gate)
        .unwrap_or(gate);

    // The budget and the refusals apply to SOCKS exactly as they do to HTTP:
    // the destination is shared, and a client that has reopened its SOCKS
    // socket must not become a fresh burst of `SYN`s that the site counts
    // against us.
    if let Some(secs) = destination_backoff_secs(dest_ctx, &hash).await {
        warn!(
            host = %host,
            retry_after_secs = secs,
            "SOCKS5: destination in connect backoff; refusing"
        );
        w.write_all(&socks5_reply(REP5_HOST_UNREACH, atyp, &addr, &host, port))
            .await?;
        return Ok(());
    }
    if let Some(wait_ms) = gate.blocked_for_ms(&hash) {
        warn!(
            host = %host,
            wait_secs = wait_ms / 1000,
            "SOCKS5: destination is throttling this router; refusing"
        );
        // A local throttle is a server-side failure rather than an expired
        // TTL, so it is reported as a general failure; the former
        // `REP5_TTL_EXPIRED` wrongly told the application that the lease of
        // the destination had aged out.
        w.write_all(&socks5_reply(
            REP5_GENERAL_FAILURE,
            atyp,
            &addr,
            &host,
            port,
        ))
        .await?;
        return Ok(());
    }
    let _permit = match gate.acquire(hash).await {
        Ok(permit) => permit,
        Err(reason) => {
            warn!(
                host = %host,
                ?reason,
                "SOCKS5: destination stream budget unavailable; refusing"
            );
            w.write_all(&socks5_reply(
                REP5_CONN_REFUSED,
                atyp,
                &addr,
                &host,
                port,
            ))
            .await?;
            return Ok(());
        }
    };
    // The wait for a slot can be long, so a connect backoff or a `429`
    // cooldown learned in the meantime must stop this dial before any stream
    // is opened.
    if destination_backoff_secs(dest_ctx, &hash).await.is_some() {
        warn!(
            host = %host,
            "SOCKS5: destination in connect backoff while waiting; refusing"
        );
        w.write_all(&socks5_reply(REP5_HOST_UNREACH, atyp, &addr, &host, port))
            .await?;
        return Ok(());
    }
    if let Some(wait_ms) = gate.blocked_for_ms(&hash) {
        warn!(
            host = %host,
            wait_secs = wait_ms / 1000,
            "SOCKS5: destination is throttling this router; refusing"
        );
        w.write_all(&socks5_reply(
            REP5_GENERAL_FAILURE,
            atyp,
            &addr,
            &host,
            port,
        ))
        .await?;
        return Ok(());
    }
    gate.pace_dial(hash).await;
    // The pacing sleep is one more wait, so the state is checked again right
    // before the dial.
    if destination_backoff_secs(dest_ctx, &hash).await.is_some() {
        warn!(
            host = %host,
            "SOCKS5: destination in connect backoff after pacing; refusing"
        );
        w.write_all(&socks5_reply(REP5_HOST_UNREACH, atyp, &addr, &host, port))
            .await?;
        return Ok(());
    }
    if let Some(wait_ms) = gate.blocked_for_ms(&hash) {
        warn!(
            host = %host,
            wait_secs = wait_ms / 1000,
            "SOCKS5: destination is throttling this router after pacing; refusing"
        );
        w.write_all(&socks5_reply(
            REP5_GENERAL_FAILURE,
            atyp,
            &addr,
            &host,
            port,
        ))
        .await?;
        return Ok(());
    }

    let stream = {
        streaming
            .lock()
            .await
            .create_outgoing_stream(hash, dial_port)
    };
    // A browser that hangs up while the success reply is being written must not
    // leave the stream behind, so the lease closes it when dropped.
    let mut lease = StreamLease::new(stream);
    let trailing = if let Some(ep) = outproxy_used {
        let target_host = format_socks_target_host(atyp, &addr, &host).unwrap_or_default();
        let res = match ep.scheme {
            OutproxyScheme::Http => {
                let target = format!("{target_host}:{port}");
                upstream_http_connect(lease.handle(), &target, OUTPROXY_HANDSHAKE_TIMEOUT).await
            }
            OutproxyScheme::Socks5 => {
                upstream_socks5_connect(
                    lease.handle(),
                    atyp,
                    &addr,
                    &host,
                    port,
                    OUTPROXY_HANDSHAKE_TIMEOUT,
                )
                .await
            }
        };
        match res {
            Ok(extra) => extra,
            Err(err) => {
                warn!(outproxy = %ep.host, %err, "SOCKS5: upstream outproxy handshake failed");
                lease.mark_abort();
                w.write_all(&socks5_reply(
                    REP5_GENERAL_FAILURE,
                    atyp,
                    &addr,
                    &host,
                    port,
                ))
                .await?;
                return Ok(());
            }
        }
    } else {
        // The tunnel is transparent, so the SYN is sent before the first byte
        // of the client, allowing a server-first service to speak without
        // waiting for a greeting from us; the success reply reports only the
        // local opening of the stream.
        if let Ok(mut st) = lease.handle().lock() {
            st.open();
        }
        Vec::new()
    };
    // The success reply follows, with `.i2p` names taking the all-zero IPv4 form.
    w.write_all(&socks5_reply(REP5_OK, atyp, &addr, &host, port))
        .await?;
    if !trailing.is_empty() {
        w.write_all(&trailing).await?;
    }
    debug!(host = %host, port, "SOCKS5: connection established");
    // The socket timeout of the reference SOCKS tunnel is cleared after the
    // handshake, so the data phase is untimed.
    pump_stream(reader, w, lease.handle(), None, None, None, None).await?;
    Ok(())
}

/// The fields of a parsed SOCKS5 UDP request datagram.
struct UdpRequest {
    /// The resolved destination hash of `DST.ADDR`.
    to_hash: [u8; 32],
    /// The value of `DST.PORT`.
    to_port: u16,
    /// The original header, `[RSV:2][FRAG:1][ATYP][DST.ADDR][DST.PORT]`, cached
    /// for replies so that a reply appears to come from the addressed
    /// destination.
    header: Vec<u8>,
    /// The offset at which the payload begins inside the datagram.
    payload_offset: usize,
}

/// Parses a client UDP datagram, laid out per RFC 1928 as
/// `[RSV:2][FRAG:1][ATYP][DST.ADDR][DST.PORT][DATA]`. Only domain destinations
/// are routable, by the same policy as CONNECT, and a datagram with
/// `FRAG != 0` is dropped because fragmentation is not supported; `None` means
/// that the datagram is to be dropped.
fn parse_udp_request(buf: &[u8], lookup_cb: &Option<LookupCb>) -> Option<UdpRequest> {
    if buf.len() < 4 {
        return None;
    }
    if buf[0] != 0 || buf[1] != 0 {
        // The reserved bytes must be zero, or the datagram is dropped.
        return None;
    }
    if buf[2] != 0 {
        // Fragmentation is not supported, so RFC 1928 requires a datagram with FRAG != 0 to be dropped.
        return None;
    }
    let atyp = buf[3];
    if atyp != ATYP_DNS {
        // Literal IPv4 and IPv6 addresses cannot be routed inside I2P.
        return None;
    }
    let len = *buf.get(4)? as usize;
    if len == 0 {
        return None;
    }
    let name = std::str::from_utf8(buf.get(5..5 + len)?).ok()?;
    let port_off = 5 + len;
    let port = u16::from_be_bytes(buf.get(port_off..port_off + 2)?.try_into().ok()?);
    let to_hash = resolve_destination(name, lookup_cb)?;
    Some(UdpRequest {
        to_hash,
        to_port: port,
        header: buf[..port_off + 2].to_vec(),
        payload_offset: port_off + 2,
    })
}

/// Serves SOCKS5 UDP ASSOCIATE as described in RFC 1928 section 7.
///
/// The function binds a relay UDP socket, reported as `BND.ADDR:BND.PORT`,
/// registers the association as the datagram receiver of the destination for
/// the relay port, and bridges both directions until the TCP control
/// connection closes, which is the standard lifetime of an association.
async fn handle_udp_associate<R, W>(
    reader: &mut R,
    w: &mut W,
    udp: Option<SocksUdpHooks>,
    udp_bind: &str,
    lookup_cb: Option<LookupCb>,
    tcp_peer_ip: Option<IpAddr>,
) -> Result<()>
where
    R: AsyncRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let Some(hooks) = udp else {
        warn!("SOCKS5: UDP ASSOCIATE without datagram transport");
        w.write_all(&socks5_reply(REP5_CMD_UNSUP, ATYP_IPV4, &[0; 4], "", 0))
            .await?;
        return Ok(());
    };

    let socket = Arc::new(UdpSocket::bind(udp_bind).await?);
    let local = socket.local_addr()?;
    let relay_port = local.port();
    // The BND.ADDR and BND.PORT fields name the relay socket to which the client must send its datagrams.
    match local {
        SocketAddr::V4(v4) => {
            w.write_all(&socks5_reply(
                REP5_OK,
                ATYP_IPV4,
                &v4.ip().octets(),
                "",
                relay_port,
            ))
            .await?;
        }
        SocketAddr::V6(v6) => {
            w.write_all(&socks5_reply(
                REP5_OK,
                ATYP_IPV6,
                &v6.ip().octets(),
                "",
                relay_port,
            ))
            .await?;
        }
    }
    w.flush().await?;
    debug!(
        port = relay_port,
        from = %i2p_core::i2p_base64::encode(hooks.from_hash),
        "SOCKS5: UDP association established"
    );

    // The reply-header cache maps `(destination, port)` to the original header
    // of the client: it is filled when a datagram is sent and re-emitted when a
    // reply is received.
    let cache: ReplyHeaderCache = Arc::new(StdMutex::new(HashMap::new()));
    // The UDP endpoint of the client, learned from its first datagram and pinned there.
    let client_ep: Arc<StdMutex<Option<SocketAddr>>> = Arc::new(StdMutex::new(None));
    // The lifetime of the association: every datagram send admitted for it is
    // cancelled through this handle when the control connection ends.
    let association = UdpAssociation::new();

    // The association is registered as the receiver for the relay port;
    // inbound datagrams arrive on the application loop of the router, so the
    // relay send must never block that loop.
    let unsubscribe = {
        let socket = socket.clone();
        let cache = cache.clone();
        let client_ep = client_ep.clone();
        let cb = Arc::new(move |d: SocksInboundDatagram| {
            let header = cache
                .lock()
                .ok()
                .and_then(|c| c.get(&(d.from_hash, d.from_port)).cloned());
            let Some(header) = header else {
                // Replies without a matching outbound request are dropped, as
                // RFC 1928 requires.
                debug!(
                    from = %i2p_core::i2p_base64::encode(d.from_hash),
                    "SOCKS5 UDP: reply from unknown source dropped"
                );
                return;
            };
            let Some(dest) = client_ep.lock().ok().and_then(|g| *g) else {
                return;
            };
            let mut packet = Vec::with_capacity(header.len() + d.payload.len());
            packet.extend_from_slice(&header);
            packet.extend_from_slice(&d.payload);
            // The send is non-blocking, because this callback runs on the
            // datagram loop of the router; spawning a `tokio::spawn` for every
            // datagram reordered packets and grew the executor for nothing.
            // When the socket buffer is full the datagram is dropped, which is
            // the contract of UDP.
            if let Err(e) = socket.try_send_to(&packet, dest) {
                debug!(error = %e, "SOCKS5 UDP: relay send failed");
            }
        });
        UnsubscribeOnDrop::new((hooks.subscribe)(relay_port, cb))
    };

    let mut buf = vec![0u8; MAX_UDP_PACKET];
    let mut control = [0u8; 1];
    loop {
        tokio::select! {
            res = socket.recv_from(&mut buf) => {
                let (n, src) = match res {
                    Ok(v) => v,
                    Err(e) => {
                        debug!(error = %e, "SOCKS5 UDP: relay receive error");
                        break;
                    }
                };
                match parse_udp_request(&buf[..n], &lookup_cb) {
                    Some(req) => {
                        // The relay feeds inbound datagrams to one endpoint
                        // only, so that endpoint must belong to the process
                        // that owns the control connection: only the IP address
                        // of the TCP peer may deliver, and the first valid
                        // datagram pins the endpoint.
                        if let Some(expected) = tcp_peer_ip {
                            if src.ip() != expected && !expected.is_unspecified() {
                                debug!(
                                    src = %src,
                                    "SOCKS5 UDP: datagram from a foreign IP dropped"
                                );
                                continue;
                            }
                        }
                        let admitted = match client_ep.lock() {
                            Ok(mut ep) => match *ep {
                                Some(pinned) if pinned != src => false,
                                _ => {
                                    *ep = Some(src);
                                    true
                                }
                            },
                            Err(_) => false,
                        };
                        if !admitted {
                            debug!(
                                src = %src,
                                "SOCKS5 UDP: datagram from an unpinned endpoint dropped"
                            );
                            continue;
                        }
                        if let Ok(mut c) = cache.lock() {
                            cache_reply_header(&mut c, (req.to_hash, req.to_port), req.header);
                        }
                        if let Err(e) = (hooks.send)(
                            &association,
                            req.to_hash,
                            relay_port,
                            req.to_port,
                            buf[req.payload_offset..n].to_vec(),
                        ) {
                            // A local refusal, such as an exhausted send
                            // budget, or an unwritable envelope leaves the
                            // datagram dropped, which is what UDP promises.
                            debug!(error = %e, "SOCKS5 UDP: datagram not queued");
                        }
                    }
                    None => debug!("SOCKS5 UDP: datagram dropped (frag/unroutable/unparsable)"),
                }
            }
            res = reader.read(&mut control) => {
                // The association lives as long as the TCP control
                // connection, as RFC 1928 prescribes; EOF or a read error ends
                // it.
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
        }
    }
    unsubscribe.call();
    // No new send of this association starts from here on, and the sends
    // still queued are dropped together with their payloads instead of
    // completing for a client that is gone.
    association.cancel();
    debug!(port = relay_port, "SOCKS5: UDP association closed");
    Ok(())
}

/// Reads the SOCKS4 or SOCKS4a request. `Ok(None)` means that a rejection
/// reply has already been sent, or that the request is not routable, and that
/// the connection should close.
async fn negotiate_v4<R, W>(
    reader: &mut R,
    w: &mut W,
    allow_literal_ip: bool,
) -> Result<Option<(String, Option<[u8; 4]>, u16, u8)>>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    let cmd = read_u8(reader).await?;
    let port = read_u16(reader).await?;
    let ip: [u8; 4] = read_n(reader, 4).await?.try_into().expect("4 bytes");
    let _userid = read_nul_string(reader, MAX_HOSTNAME).await?;

    // SOCKS4a is recognised by `0.0.0.X` with X in `1..=255` followed by the
    // hostname after the user id; any other address, including X equal to zero
    // or greater than 255, denotes plain SOCKS4.
    let is_4a = ip[0] == 0 && ip[1] == 0 && ip[2] == 0 && ip[3] >= 1;
    if !is_4a {
        if !allow_literal_ip || cmd != 1 {
            // A plain SOCKS4 request with a real IPv4 destination is not routable inside I2P.
            warn!(?ip, "SOCKS4: literal IP destination is not supported (use 4a)");
            w.write_all(&socks4_reply(REP4_FAIL, ip, port)).await?;
            return Ok(None);
        }
        let host = std::net::Ipv4Addr::from(ip).to_string();
        return Ok(Some((host, Some(ip), port, ip[3])));
    }
    let host = read_nul_string(reader, MAX_HOSTNAME).await?;
    if cmd != 1 || host.is_empty() {
        warn!(cmd, "SOCKS4a: unsupported command or empty hostname");
        w.write_all(&socks4_reply(REP4_FAIL, [0, 0, 0, ip[3]], port))
            .await?;
        return Ok(None);
    }
    Ok(Some((host, None, port, ip[3])))
}

/// Performs the SOCKS4 or SOCKS4a handshake and then CONNECT.
#[cfg_attr(not(test), allow(dead_code))]
async fn handle_v4<R, W>(
    reader: &mut R,
    w: &mut W,
    streaming: Arc<Mutex<StreamingDestination>>,
    lookup_cb: Option<LookupCb>,
    gate: &StreamGate,
    dest_ctx: &Option<Arc<Mutex<DestinationContext>>>,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    handle_v4_with_routing(reader, w, streaming, lookup_cb, gate, dest_ctx, &[], &None).await
}

#[allow(clippy::too_many_arguments)]
async fn handle_v4_with_routing<R, W>(
    reader: &mut R,
    w: &mut W,
    streaming: Arc<Mutex<StreamingDestination>>,
    lookup_cb: Option<LookupCb>,
    gate: &StreamGate,
    dest_ctx: &Option<Arc<Mutex<DestinationContext>>>,
    outproxies: &[OutproxyEndpoint],
    identity_provider: &Option<ProxyIdentityProvider>,
) -> Result<()>
where
    R: AsyncBufRead + Unpin,
    W: AsyncWrite + Unpin,
{
    // The negotiation is bounded by `HANDSHAKE_TIMEOUT`, as the SOCKS5 negotiation is.
    let (host, literal_ip, port, reply_octet) = match tokio::time::timeout(
        HANDSHAKE_TIMEOUT,
        negotiate_v4(reader, w, !outproxies.is_empty()),
    )
    .await
    {
        Ok(Ok(Some(req))) => req,
        Ok(Ok(None)) => return Ok(()),
        Ok(Err(e)) => return Err(e),
        Err(_) => {
            warn!("SOCKS4a: handshake timed out");
            let _ = w
                .write_all(&socks4_reply(REP4_FAIL, [0, 0, 0, 0], 0))
                .await;
            return Ok(());
        }
    };
    let direct_hash = if literal_ip.is_none() {
        resolve_destination_wait(&host, &lookup_cb, ASYNC_RESOLVE_WAIT).await
    } else {
        None
    };
    let (hash, dial_port, outproxy_used): ([u8; 32], u16, Option<OutproxyEndpoint>) =
        if let Some(h) = direct_hash {
            (h, port, None)
        } else if !outproxies.is_empty() && (literal_ip.is_some() || !is_i2p_host(&host)) {
            if is_blocked_outproxy_target(&host) {
                warn!(host = %host, "SOCKS4: refusing to route local target to outproxy");
                w.write_all(&socks4_reply(REP4_FAIL, [0, 0, 0, reply_octet], port))
                    .await?;
                return Ok(());
            }
            let ep = select_outproxy(outproxies, &host)
                .expect("non-empty outproxies")
                .clone();
            let Some(out_hash) =
                resolve_destination_wait(&ep.host, &lookup_cb, ASYNC_RESOLVE_WAIT).await
            else {
                warn!(outproxy = %ep.host, "SOCKS4: cannot resolve configured outproxy");
                w.write_all(&socks4_reply(REP4_FAIL, [0, 0, 0, reply_octet], port))
                    .await?;
                return Ok(());
            };
            (out_hash, ep.port, Some(ep))
        } else {
            warn!(host = %host, "SOCKS4a: cannot resolve destination");
            w.write_all(&socks4_reply(REP4_FAIL, [0, 0, 0, reply_octet], port))
                .await?;
            return Ok(());
        };

    // Proposal 166: the connection switches to the isolated identity when one is configured.
    let isolated_identity = if let Some(provider) = identity_provider {
        let key = if outproxy_used.is_some() {
            ProxyIsolationKey::Outproxy(hash)
        } else {
            ProxyIsolationKey::I2pDestination(hash)
        };
        Some(provider(key).await)
    } else {
        None
    };
    let streaming = isolated_identity
        .as_ref()
        .map(|id| id.streaming.clone())
        .unwrap_or(streaming);
    let dest_ctx = isolated_identity
        .as_ref()
        .map(|id| &id.dest_ctx)
        .unwrap_or(dest_ctx);
    let gate = isolated_identity
        .as_ref()
        .map(|id| &id.gate)
        .unwrap_or(gate);

    // The budget and the refusals are the same as for SOCKS5, and the SOCKS4
    // code space has only one failure code to report them with.
    if destination_backoff_secs(dest_ctx, &hash).await.is_some()
        || gate.blocked_for_ms(&hash).is_some()
    {
        warn!(host = %host, "SOCKS4a: destination refused (backoff or throttle)");
        w.write_all(&socks4_reply(REP4_FAIL, [0, 0, 0, reply_octet], port))
            .await?;
        return Ok(());
    }
    let _permit = match gate.acquire(hash).await {
        Ok(permit) => permit,
        Err(reason) => {
            warn!(
                host = %host,
                ?reason,
                "SOCKS4a: destination stream budget unavailable"
            );
            w.write_all(&socks4_reply(REP4_FAIL, [0, 0, 0, reply_octet], port))
                .await?;
            return Ok(());
        }
    };
    // A backoff or a `429` cooldown learned while waiting for the slot must
    // stop this dial as well.
    if destination_backoff_secs(dest_ctx, &hash).await.is_some()
        || gate.blocked_for_ms(&hash).is_some()
    {
        warn!(
            host = %host,
            "SOCKS4a: destination refused after the slot wait (backoff or throttle)"
        );
        w.write_all(&socks4_reply(REP4_FAIL, [0, 0, 0, reply_octet], port))
            .await?;
        return Ok(());
    }
    gate.pace_dial(hash).await;
    // The pacing sleep is one more wait, so the state is checked again right
    // before the dial.
    if destination_backoff_secs(dest_ctx, &hash).await.is_some()
        || gate.blocked_for_ms(&hash).is_some()
    {
        warn!(
            host = %host,
            "SOCKS4a: destination refused after pacing (backoff or throttle)"
        );
        w.write_all(&socks4_reply(REP4_FAIL, [0, 0, 0, reply_octet], port))
            .await?;
        return Ok(());
    }
    let stream = {
        streaming
            .lock()
            .await
            .create_outgoing_stream(hash, dial_port)
    };
    // As in `handle_v5`, the lease closes a stream that the client abandoned
    // before the data phase began.
    let mut lease = StreamLease::new(stream);
    let trailing = if let Some(ep) = outproxy_used {
        let res = match ep.scheme {
            OutproxyScheme::Http => {
                let target = format!("{host}:{port}");
                upstream_http_connect(lease.handle(), &target, OUTPROXY_HANDSHAKE_TIMEOUT).await
            }
            OutproxyScheme::Socks5 => {
                let (atyp, addr) = match literal_ip {
                    Some(ip) => (ATYP_IPV4, ip.to_vec()),
                    None => (ATYP_DNS, Vec::new()),
                };
                upstream_socks5_connect(
                    lease.handle(),
                    atyp,
                    &addr,
                    &host,
                    port,
                    OUTPROXY_HANDSHAKE_TIMEOUT,
                )
                .await
            }
        };
        match res {
            Ok(extra) => extra,
            Err(err) => {
                warn!(outproxy = %ep.host, %err, "SOCKS4: upstream outproxy handshake failed");
                lease.mark_abort();
                w.write_all(&socks4_reply(REP4_FAIL, [0, 0, 0, reply_octet], port))
                    .await?;
                return Ok(());
            }
        }
    } else {
        // The handshake begins as early as in SOCKS5, so the SYN leaves before the client's first byte.
        if let Ok(mut st) = lease.handle().lock() {
            st.open();
        }
        Vec::new()
    };
    w.write_all(&socks4_reply(REP4_OK, [0, 0, 0, 0], port)).await?;
    if !trailing.is_empty() {
        w.write_all(&trailing).await?;
    }
    debug!(host = %host, port, "SOCKS4a: connection established");
    // The socket timeout of the reference SOCKS tunnel is cleared after the
    // handshake, so the data phase is untimed.
    pump_stream(reader, w, lease.handle(), None, None, None, None).await?;
    Ok(())
}

#[cfg(test)]
mod tests;
