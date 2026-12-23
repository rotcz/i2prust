use socket2::Socket;
use std::io;
use tokio::net::UdpSocket;
use tracing::debug;

const IPPROTO_IP: i32 = 0;
const IPPROTO_IPV6: i32 = 41;

pub(super) async fn bind_udp_pair_for_bandwidth(
    host: &str,
    port: u16,
    buf: Option<usize>,
) -> io::Result<(UdpSocket, Option<UdpSocket>)> {
    super::bind_udp_single(host, port, buf).await
}

pub(super) fn set_df(sock: &UdpSocket, ipv6: bool) -> bool {
    use std::os::unix::io::AsRawFd;
    /// The socket options `IP_MTU_DISCOVER` and `IPV6_MTU_DISCOVER`, paired with
    /// `PMTUDISC_DO`, ask the Linux stack to perform path MTU discovery and to
    /// keep the Don't Fragment bit on the packets it sends.
    const IP_MTU_DISCOVER: i32 = 10;
    const IPV6_MTU_DISCOVER: i32 = 23;
    const IP_PMTUDISC_DO: i32 = 2;
    const IPV6_PMTUDISC_DO: i32 = 2;
    extern "C" {
        fn setsockopt(
            sockfd: i32,
            level: i32,
            optname: i32,
            optval: *const std::ffi::c_void,
            optlen: u32,
        ) -> i32;
    }
    let value: i32 = if ipv6 { IPV6_PMTUDISC_DO } else { IP_PMTUDISC_DO };
    // SAFETY: the call receives a valid file descriptor owned by `sock` and a
    // pointer to a four-byte integer that outlives the call.
    let rc = unsafe {
        setsockopt(
            sock.as_raw_fd(),
            if ipv6 { IPPROTO_IPV6 } else { IPPROTO_IP },
            if ipv6 { IPV6_MTU_DISCOVER } else { IP_MTU_DISCOVER },
            (&value as *const i32).cast(),
            std::mem::size_of::<i32>() as u32,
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
    if wildcard_v6
        && status.v6
        && !status.v4
        && !socket2::SockRef::from(sock).only_v6().unwrap_or(false)
    {
        tracing::warn!(
            "SSU2: Linux dual-stack AF_INET6 socket did not accept IP_MTU_DISCOVER \
             (df.v4 = false; IPv4 uplink MTU scan is disabled)"
        );
    }
}

pub(super) fn tune_platform(_sock: &UdpSocket) {}

pub(super) fn raw_is_ipv6_family_unavailable(code: i32) -> bool {
    // On Linux and Android, `EPROTONOSUPPORT` and `EAFNOSUPPORT` are the two
    // error numbers that announce an unavailable IPv6 family.
    code == 93 || code == 97
}

pub(super) fn configure_bind_reuse(_socket: &Socket) -> io::Result<()> {
    // UDP sockets have no TIME_WAIT state; enabling SO_REUSEADDR on Linux would
    // allow another unprivileged local process (even with a different UID) to
    // bind the same UDP port and hijack inbound SSU2 datagrams.
    Ok(())
}
