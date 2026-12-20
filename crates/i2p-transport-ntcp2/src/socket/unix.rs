use socket2::Socket;
use std::io;

#[cfg(any(target_os = "linux", target_os = "android"))]
pub(super) fn raw_is_ipv6_family_unavailable(code: i32) -> bool {
    // These two Linux errno values name a protocol or address family that the
    // kernel does not support: 93 is EPROTONOSUPPORT and 97 is EAFNOSUPPORT.
    code == 93 || code == 97
}


#[cfg(any(target_os = "macos", target_os = "ios", target_os = "freebsd"))]
pub(super) fn raw_is_ipv6_family_unavailable(code: i32) -> bool {
    // On the BSD family the same two conditions arrive as errno 43
    // (EPROTONOSUPPORT) and 47 (EAFNOSUPPORT).
    code == 43 || code == 47
}


#[cfg(not(any(target_os = "linux", target_os = "android", target_os = "macos", target_os = "ios", target_os = "freebsd")))]
pub(super) fn raw_is_ipv6_family_unavailable(_code: i32) -> bool { false }

pub(super) fn configure_bind_reuse(socket: &Socket) -> io::Result<()> {
    socket.set_reuse_address(true)
}
