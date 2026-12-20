use tokio::net::UdpSocket;
use tracing::{debug, info, warn};

#[cfg(windows)]
#[path = "windows.rs"]
mod platform;
#[cfg(any(target_os = "linux", target_os = "android"))]
#[path = "linux.rs"]
mod platform;
#[cfg(target_os = "freebsd")]
#[path = "freebsd.rs"]
mod platform;
#[cfg(not(any(windows, target_os = "linux", target_os = "android", target_os = "freebsd")))]
#[path = "fallback.rs"]
mod platform;

/// Binds the SSU2 UDP socket, and for a wildcard IPv6 host asks for a
/// dual-stack socket, because Windows otherwise leans a `[::]` bind towards
/// `IPV6_V6ONLY=1`, a quiet preference that drops the whole IPv4 network from
/// view, or worse, breaks every outbound IPv4 path. An IPv6 literal arrives
/// already bracketed, while any other host is passed through untouched.
///
/// The function is public so the embedding router binds through the same
/// path, and it leaves the socket buffers of the operating system alone:
/// [`bind_udp_for_bandwidth`] is the companion that sizes them from the
/// router's bandwidth.
pub async fn bind_udp(host: &str, port: u16) -> std::io::Result<UdpSocket> {
    let sock = bind_udp_raw(host, port).await?;
    tune_udp_socket(&sock, None);
    Ok(sock)
}

/// The published bounds on an SSU2 socket buffer: `SSU2_SOCKET_MIN_BUFFER_SIZE`
/// at 128 KiB and `SSU2_SOCKET_MAX_BUFFER_SIZE` at 4 MiB, outside which the
/// tuning neither shrinks nor reaches.
pub const SSU2_SOCKET_MIN_BUFFER_SIZE: usize = 128 * 1024;
pub const SSU2_SOCKET_MAX_BUFFER_SIZE: usize = 4 * 1024 * 1024;

/// Computes the socket buffer for a bandwidth limit given in KBytes/s as
/// 200 ms worth of traffic, which is the maximum lag of 200 ms that the
/// reference rule allows, and clamps that number between 128 KiB and 4 MiB.
/// A limit of `0`, which means unlimited, receives the maximum buffer.
pub fn socket_buffer_for_bandwidth(kbps: u32) -> usize {
    if kbps == 0 {
        return SSU2_SOCKET_MAX_BUFFER_SIZE;
    }
    let bytes = (kbps as u64).saturating_mul(1024) / 5;
    (bytes.min(usize::MAX as u64) as usize)
        .clamp(SSU2_SOCKET_MIN_BUFFER_SIZE, SSU2_SOCKET_MAX_BUFFER_SIZE)
}

/// `bind_udp_raw` followed by the socket tuning: the receive and send buffers are
/// sized from `bandwidth_kbps` on every platform, as the reference behaviour does,
/// and the request is halved down to 128 KiB whenever the kernel refuses it. The
/// Winsock, FreeBSD and Linux defaults all sit far below what one busy router
/// gathers between two reads, so the sizes that the operating system actually
/// granted are logged, leaving a capped buffer visible.
pub async fn bind_udp_for_bandwidth(
    host: &str,
    port: u16,
    bandwidth_kbps: u32,
) -> std::io::Result<UdpSocket> {
    let sock = bind_udp_raw(host, port).await?;
    tune_udp_socket(&sock, Some(socket_buffer_for_bandwidth(bandwidth_kbps)));
    Ok(sock)
}

/// Binds the UDP socket, or sockets, for SSU2 with buffers scaled to the
/// given bandwidth.
///
/// On FreeBSD a dual-stack `[::]` socket refuses `IP_DONTFRAG` for IPv4 packets,
/// which quietly disables IPv4 uplink PMTU discovery. When a wildcard IPv6 host is
/// bound there, this function therefore opens two separate sockets on the same
/// port, an IPv6-only `[::]:port` socket and an IPv4 `0.0.0.0:port` socket, so that
/// both families receive full `Don't Fragment` support. Everywhere else, and for a
/// single-family bind, it returns `(sock, None)`.
pub async fn bind_udp_pair_for_bandwidth(
    host: &str,
    port: u16,
    bandwidth_kbps: u32,
) -> std::io::Result<(UdpSocket, Option<UdpSocket>)> {
    let buf = Some(socket_buffer_for_bandwidth(bandwidth_kbps));
    platform::bind_udp_pair_for_bandwidth(host, port, buf).await
}

pub(super) async fn bind_udp_single(
    host: &str,
    port: u16,
    buf: Option<usize>,
) -> std::io::Result<(UdpSocket, Option<UdpSocket>)> {
    let sock = bind_udp_raw(host, port).await?;
    tune_udp_socket(&sock, buf);
    Ok((sock, None))
}

/// A pair of flags records which address families received `Don't Fragment` on the
/// UDP socket.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SocketDfStatus {
    pub v4: bool,
    pub v6: bool,
}

/// Best-effort `Don't Fragment` for a UDP socket.
///
/// With DF set, the kernel reports an oversized datagram as `EMSGSIZE`
/// rather than silently fragmenting it in the IP layer on IPv4 or dropping it
/// behind a stale PMTU estimate on IPv6. That error is the signal which lets
/// the session shrink its MTU at once instead of feeding a blackhole until
/// the RTO timer ends the session.
///
/// Every failure is logged at debug level and otherwise ignored, because a
/// socket without DF still works, and a host that forbids the option must not
/// lose its bind.
pub fn enable_dont_fragment(sock: &UdpSocket) -> SocketDfStatus {
    let mut status = SocketDfStatus::default();
    let mut wildcard_v6 = false;
    match sock.local_addr() {
        Ok(addr) if addr.is_ipv4() => status.v4 = platform::set_df(sock, false),
        Ok(addr) => {
            wildcard_v6 = addr.ip().is_unspecified();
            status.v6 = platform::set_df(sock, true);
            // A dual-stack `[::]` socket carries IPv4 datagrams as well and accepts the
            // IPv4-level option, whereas a v6-only socket rejects it. The result of the
            // set call is taken as the signal on purpose, since socket2's `only_v6()`
            // misreads the Windows option length after its own `set_only_v6` wrote a
            // single byte, and a debug build would assert or `getsockopt` would return
            // garbage.
            status.v4 = platform::set_df(sock, false);
        }
        Err(e) => debug!(?e, "SSU2: socket address unknown, Don't Fragment not set"),
    }
    platform::warn_if_dual_stack_df_incomplete(sock, wildcard_v6, status);
    status
}

/// Asks the kernel for `size` and halves the request down to
/// [`SSU2_SOCKET_MIN_BUFFER_SIZE`] for as long as the kernel refuses it.
///
/// FreeBSD 15.0 and later start a UDP socket at 42 KiB of receive buffer and 9 KiB
/// of send buffer, while Linux starts at `net.core.rmem_default`; both reject a
/// larger request, FreeBSD against `kern.ipc.maxsockbuf`, or silently cap it, Linux
/// against `rmem_max`, so the retry settles on the best size the kernel is willing
/// to grant.
pub(crate) fn apply_buffer_size(
    which: &'static str,
    size: usize,
    mut set: impl FnMut(usize) -> std::io::Result<()>,
) -> Option<usize> {
    let mut attempt = size;
    loop {
        match set(attempt) {
            Ok(()) => return Some(attempt),
            Err(e) if attempt > SSU2_SOCKET_MIN_BUFFER_SIZE => {
                let smaller = (attempt / 2).max(SSU2_SOCKET_MIN_BUFFER_SIZE);
                warn!(
                    which,
                    attempt, smaller, ?e, "SSU2: socket buffer rejected; retrying smaller"
                );
                attempt = smaller;
            }
            Err(e) => {
                warn!(which, attempt, ?e, "SSU2: socket buffer rejected");
                return None;
            }
        }
    }
}

/// Sizes `SO_RCVBUF` and `SO_SNDBUF` from `buffer` on every platform, suppresses
/// `SIO_UDP_CONNRESET` on Windows, and logs what the operating system granted.
/// Every failure is logged and ignored, since a socket with its default options
/// still works.
pub(super) fn tune_udp_socket(sock: &UdpSocket, buffer: Option<usize>) {
    let sref = socket2::SockRef::from(sock);
    if let Some(size) = buffer {
        apply_buffer_size("SO_RCVBUF", size, |s| sref.set_recv_buffer_size(s));
        apply_buffer_size("SO_SNDBUF", size, |s| sref.set_send_buffer_size(s));
    }
    platform::tune_platform(sock);
    let rcv = sref.recv_buffer_size().ok();
    let snd = sref.send_buffer_size().ok();
    let capped = |granted: Option<usize>| match (buffer, granted) {
        (Some(size), Some(got)) => got < size,
        _ => false,
    };
    if capped(rcv) || capped(snd) {
        warn!(
            ?buffer,
            ?rcv,
            ?snd,
            "SSU2: kernel capped a socket buffer below the requested size"
        );
    } else {
        info!(?rcv, ?snd, ?buffer, "SSU2: socket buffers");
    }
}

/// Returns `true` when `err` means that the operating system has no IPv6 stack or
/// address family, rather than that the requested port is busy or forbidden.
pub(crate) fn is_ipv6_family_unavailable(err: &std::io::Error) -> bool {
    if err.kind() == std::io::ErrorKind::AddrNotAvailable {
        return true;
    }
    err.raw_os_error()
        .is_some_and(platform::raw_is_ipv6_family_unavailable)
}

pub(crate) fn is_wildcard_v6_host(host: &str) -> bool {
    let host = host.trim();
    host.is_empty() || host == "::" || host == "[::]"
}

pub(crate) fn should_fallback_to_v4(host: &str, err: &std::io::Error) -> bool {
    is_wildcard_v6_host(host) && is_ipv6_family_unavailable(err)
}

pub(crate) fn bind_udp_socket(addr: std::net::SocketAddr, only_v6: Option<bool>) -> std::io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = match addr {
        std::net::SocketAddr::V4(_) => Domain::IPV4,
        std::net::SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::DGRAM, Some(Protocol::UDP))?;
    if let Some(v6_only) = only_v6 {
        socket.set_only_v6(v6_only)?;
    }
    platform::configure_bind_reuse(&socket)?;
    socket.bind(&addr.into())?;
    socket.set_nonblocking(true)?;
    UdpSocket::from_std(socket.into())
}

pub(crate) fn dual_stack_udp(port: u16) -> std::io::Result<UdpSocket> {
    let addr: std::net::SocketAddr = format!("[::]:{port}")
        .parse()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    bind_udp_socket(addr, Some(false))
}

async fn bind_udp_raw(host: &str, port: u16) -> std::io::Result<UdpSocket> {
    if is_wildcard_v6_host(host) {
        match dual_stack_udp(port) {
            Ok(socket) => Ok(socket),
            Err(e) if should_fallback_to_v4(host, &e) => {
                tracing::warn!(
                    error = %e,
                    "dual-stack SSU2 bind failed; falling back to 0.0.0.0"
                );
                bind_udp_socket(std::net::SocketAddr::from(([0, 0, 0, 0], port)), None)
            }
            Err(e) => Err(e),
        }
    } else {
        let addr_str = if host.contains(':') && !host.starts_with('[') {
            format!("[{host}]:{port}")
        } else {
            format!("{host}:{port}")
        };
        let resolved = tokio::net::lookup_host(&addr_str)
            .await?
            .next()
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("could not resolve UDP bind address {addr_str}"),
                )
            })?;
        bind_udp_socket(resolved, None)
    }
}

