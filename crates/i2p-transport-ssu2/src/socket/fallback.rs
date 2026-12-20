use socket2::Socket;
use std::io;
use tokio::net::UdpSocket;
#[cfg(any(target_os = "macos", target_os = "ios"))]
use tracing::debug;

#[cfg(any(target_os = "macos", target_os = "ios"))]
const IPPROTO_IP: i32 = 0;
#[cfg(any(target_os = "macos", target_os = "ios"))]
const IPPROTO_IPV6: i32 = 41;

pub(super) async fn bind_udp_pair_for_bandwidth(
    host: &str,
    port: u16,
    buf: Option<usize>,
) -> io::Result<(UdpSocket, Option<UdpSocket>)> {
    super::bind_udp_single(host, port, buf).await
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(super) fn set_df(sock: &UdpSocket, ipv6: bool) -> bool {
    use std::os::unix::io::AsRawFd;
    /// The socket options `IP_DONTFRAG` and `IPV6_DONTFRAG`, which ask the Darwin
    /// stack to keep the Don't Fragment bit on the packets it sends.
    const IP_DONTFRAG: i32 = 28;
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

#[cfg(not(any(target_os = "macos", target_os = "ios")))]
pub(super) fn set_df(_sock: &UdpSocket, _ipv6: bool) -> bool {
    false
}

pub(super) fn warn_if_dual_stack_df_incomplete(
    _sock: &UdpSocket,
    _wildcard_v6: bool,
    _status: super::SocketDfStatus,
) {
}

pub(super) fn tune_platform(_sock: &UdpSocket) {}

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub(super) fn raw_is_ipv6_family_unavailable(code: i32) -> bool {
    // On macOS, iOS and FreeBSD, `EPROTONOSUPPORT` and `EAFNOSUPPORT` are the
    // two error numbers that announce an unavailable IPv6 family.
    code == 43 || code == 47
}

#[cfg(not(any(target_os = "macos", target_os = "ios")))]
pub(super) fn raw_is_ipv6_family_unavailable(_code: i32) -> bool {
    false
}

#[cfg(unix)]
pub(super) fn configure_bind_reuse(socket: &Socket) -> io::Result<()> {
    socket.set_reuse_address(true)
}

#[cfg(not(unix))]
pub(super) fn configure_bind_reuse(_socket: &Socket) -> io::Result<()> {
    Ok(())
}
