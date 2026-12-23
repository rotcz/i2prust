use socket2::Socket;
use std::io;
use tokio::net::UdpSocket;
use tracing::{debug, warn};

const IPPROTO_IP: i32 = 0;
const IPPROTO_IPV6: i32 = 41;

pub(super) fn set_df(sock: &UdpSocket, ipv6: bool) -> bool {
    use std::os::windows::io::AsRawSocket;
    /// `IP_DONTFRAGMENT` and `IPV6_DONTFRAG` are the Windows socket options that
    /// ask Winsock to keep the Don't Fragment bit on outgoing datagrams.
    const IP_DONTFRAGMENT: i32 = 14;
    const IPV6_DONTFRAG: i32 = 14;
    #[link(name = "ws2_32")]
    extern "system" {
        fn setsockopt(
            s: usize,
            level: i32,
            optname: i32,
            optval: *const std::ffi::c_char,
            optlen: i32,
        ) -> i32;
    }
    let on: u32 = 1; // A Win32 BOOL, four bytes wide, holding TRUE.
    // SAFETY: the call receives a valid socket handle owned by `sock`, a
    // four-byte BOOL that outlives the call, and the matching length.
    let rc = unsafe {
        setsockopt(
            sock.as_raw_socket() as usize,
            if ipv6 { IPPROTO_IPV6 } else { IPPROTO_IP },
            if ipv6 { IPV6_DONTFRAG } else { IP_DONTFRAGMENT },
            (&on as *const u32).cast(),
            std::mem::size_of::<u32>() as i32,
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


/// Stops Winsock from reporting an ICMP "port unreachable" for an earlier `send_to`
/// as `WSAECONNRESET` (10054) on the next `recv_from`, by setting
/// `SIO_UDP_CONNRESET` to `FALSE`. Such an error says nothing about the datagram
/// being read, and each one once cost the receive loop a sleep of 10 ms.
fn disable_udp_connreset(sock: &UdpSocket) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    /// The control code `_WSAIOW(IOC_VENDOR, 12)`, which names the
    /// `SIO_UDP_CONNRESET` option.
    const SIO_UDP_CONNRESET: u32 = 0x9800_000C;
    #[link(name = "ws2_32")]
    extern "system" {
        fn WSAIoctl(
            s: usize,
            io_control_code: u32,
            in_buffer: *const std::ffi::c_void,
            in_buffer_len: u32,
            out_buffer: *mut std::ffi::c_void,
            out_buffer_len: u32,
            bytes_returned: *mut u32,
            overlapped: *mut std::ffi::c_void,
            completion_routine: *const std::ffi::c_void,
        ) -> i32;
    }
    let report_resets: u32 = 0; // A Win32 BOOL, four bytes wide, holding FALSE.
    let mut returned = 0u32;
    // SAFETY: the call receives a valid socket handle owned by `sock` for the
    // whole call, a four-byte input buffer that outlives it, no output buffer,
    // and is synchronous, with neither an OVERLAPPED structure nor a completion
    // routine.
    let rc = unsafe {
        WSAIoctl(
            sock.as_raw_socket() as usize,
            SIO_UDP_CONNRESET,
            (&report_resets as *const u32).cast(),
            std::mem::size_of::<u32>() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
            std::ptr::null(),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}


pub(super) fn tune_platform(sock: &UdpSocket) {
    if let Err(e) = disable_udp_connreset(sock) {
        warn!(?e, "SSU2: SIO_UDP_CONNRESET could not be disabled");
    }
}

pub(super) fn raw_is_ipv6_family_unavailable(code: i32) -> bool {
    // On Windows, `WSAEPROTONOSUPPORT` and `WSAEAFNOSUPPORT` are the two error
    // numbers that announce an unavailable IPv6 family.
    code == 10043 || code == 10047
}


fn set_exclusive_addruse(socket: &socket2::Socket) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    const SOL_SOCKET: i32 = 0xFFFF;
    const SO_EXCLUSIVEADDRUSE: i32 = -5;
    #[link(name = "ws2_32")]
    extern "system" {
        fn setsockopt(
            s: usize,
            level: i32,
            optname: i32,
            optval: *const std::ffi::c_char,
            optlen: i32,
        ) -> i32;
    }
    let on: u32 = 1;
    let rc = unsafe {
        setsockopt(
            socket.as_raw_socket() as usize,
            SOL_SOCKET,
            SO_EXCLUSIVEADDRUSE,
            (&on as *const u32).cast(),
            std::mem::size_of::<u32>() as i32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}


pub(super) async fn bind_udp_pair_for_bandwidth(
    host: &str,
    port: u16,
    buf: Option<usize>,
) -> io::Result<(UdpSocket, Option<UdpSocket>)> {
    super::bind_udp_single(host, port, buf).await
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
        warn!(
            "SSU2: Windows dual-stack AF_INET6 socket did not accept IP_DONTFRAGMENT \
             (df.v4 = false; IPv4 uplink MTU scan is disabled)"
        );
    }
}

pub(super) fn configure_bind_reuse(socket: &Socket) -> io::Result<()> {
    // Windows is never given `SO_REUSEADDR`; instead `SO_EXCLUSIVEADDRUSE` is set,
    // so that a local process cannot quietly steal traffic from our wildcard UDP
    // listener.
    set_exclusive_addruse(socket)
}
