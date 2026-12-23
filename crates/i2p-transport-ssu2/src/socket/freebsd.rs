use socket2::Socket;
use std::io;
use tokio::net::UdpSocket;
use tracing::{debug, warn};

const IPPROTO_IP: i32 = 0;
const IPPROTO_IPV6: i32 = 41;

pub(super) async fn bind_udp_pair_for_bandwidth(
    host: &str,
    port: u16,
    buf: Option<usize>,
) -> io::Result<(UdpSocket, Option<UdpSocket>)> {
    if super::is_wildcard_v6_host(host) {
        let v6_addr: std::net::SocketAddr = format!("[::]:{port}")
            .parse()
            .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
        match super::bind_udp_socket(v6_addr, Some(true)) {
            Ok(v6_sock) => {
                let bound_port = v6_sock.local_addr()?.port();
                super::tune_udp_socket(&v6_sock, buf);
                let v4_addr = std::net::SocketAddr::from(([0, 0, 0, 0], bound_port));
                match super::bind_udp_socket(v4_addr, None) {
                    Ok(v4_sock) => {
                        super::tune_udp_socket(&v4_sock, buf);
                        return Ok((v6_sock, Some(v4_sock)));
                    }
                    Err(e) => {
                        warn!(
                            error = %e,
                            port = bound_port,
                            "SSU2: FreeBSD separate IPv4 UDP bind failed; continuing IPv6-only"
                        );
                        return Ok((v6_sock, None));
                    }
                }
            }
            Err(e) if super::should_fallback_to_v4(host, &e) => {
                warn!(
                    error = %e,
                    "SSU2: IPv6 unavailable on FreeBSD; falling back to 0.0.0.0"
                );
                let v4_sock = super::bind_udp_socket(
                    std::net::SocketAddr::from(([0, 0, 0, 0], port)),
                    None,
                )?;
                super::tune_udp_socket(&v4_sock, buf);
                return Ok((v4_sock, None));
            }
            Err(e) => return Err(e),
        }
    }
    super::bind_udp_single(host, port, buf).await
}

pub(super) fn set_df(sock: &UdpSocket, ipv6: bool) -> bool {
    use std::os::unix::io::AsRawFd;
    /// The socket options `IP_DONTFRAG` and `IPV6_DONTFRAG` are the constants that
    /// FreeBSD 15.0 and later expect when Don't Fragment is requested.
    const IP_DONTFRAG: i32 = 67;
    const IPV6_DONTFRAG: i32 = 62;
    extern "C" {
        fn setsockopt(
            sockfd: i32,
            level: i32,
            optname: i32,
            optval: *const std::ffi::c_void,
            optlen: i32,
        ) -> i32;
    }
    let on: i32 = 1;
    // SAFETY: the call receives a valid file descriptor owned by `sock` and a
    // pointer to a four-byte integer that outlives the call.
    let rc = unsafe {
        setsockopt(
            sock.as_raw_fd(),
            if ipv6 { IPPROTO_IPV6 } else { IPPROTO_IP },
            if ipv6 { IPV6_DONTFRAG } else { IP_DONTFRAG },
            (&on as *const i32).cast(),
            std::mem::size_of::<i32>() as i32,
        )
    };
    let ok = rc == 0;
    if !ok {
        debug!(
            ipv6,
            error = ?std::io::Error::last_os_error(),
            "SSU2: IP Don't Fragment not available"
        );
    }
    ok
}

pub(super) fn warn_if_dual_stack_df_incomplete(
    sock: &UdpSocket,
    wildcard_v6: bool,
    status: super::SocketDfStatus,
) {
    // FreeBSD rejects `setsockopt(IPPROTO_IP, IP_DONTFRAG)` on a dual-stack
    // AF_INET6 socket in `ip6_ctloutput`, so the IPv4 uplink MTU samples are
    // ignored and `df.v4` remains false. The operator is told once, with the
    // supported workaround, since a bind to a specific IPv6 literal is IPv6-only
    // and therefore not dual-stack.
    if wildcard_v6
        && status.v6
        && !status.v4
        && !socket2::SockRef::from(sock).only_v6().unwrap_or(false)
    {
        tracing::warn!(
            "SSU2: FreeBSD does not apply IP_DONTFRAG to a dual-stack AF_INET6 socket \
             (df.v4 = false; IPv4 uplink MTU scan is disabled); set ssu2_bind_host = \
             \"0.0.0.0\" for full IPv4 Don't Fragment support"
        );
    }
}

pub(super) fn tune_platform(_sock: &UdpSocket) {}

pub(super) fn raw_is_ipv6_family_unavailable(code: i32) -> bool {
    // On macOS, iOS and FreeBSD, `EPROTONOSUPPORT` and `EAFNOSUPPORT` are the
    // two error numbers that announce an unavailable IPv6 family.
    code == 43 || code == 47
}

pub(super) fn configure_bind_reuse(_socket: &Socket) -> io::Result<()> {
    // UDP has no TIME_WAIT state, so SO_REUSEADDR is unnecessary on UDP
    // listeners and widens local port-binding exposure.
    Ok(())
}
