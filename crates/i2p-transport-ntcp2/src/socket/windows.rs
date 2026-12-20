use socket2::Socket;
use std::io;

pub(super) fn raw_is_ipv6_family_unavailable(code: i32) -> bool {
    // These Winsock codes report an unsupported protocol or address family: 10043
    // is WSAEPROTONOSUPPORT and 10047 is WSAEAFNOSUPPORT.
    code == 10043 || code == 10047
}


fn set_exclusive_addruse(socket: &socket2::Socket) -> std::io::Result<()> {
    use std::os::windows::io::AsRawSocket;
    const SOL_SOCKET: i32 = 0xFFFF;
    // The Winsock option `SO_EXCLUSIVEADDRUSE` is the complement of
    // `SO_REUSEADDR`, which places its value at -5 and forbids another socket from
    // claiming the same address.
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


pub(super) fn configure_bind_reuse(socket: &Socket) -> io::Result<()> {
    set_exclusive_addruse(socket)
}
