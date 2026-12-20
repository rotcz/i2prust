use socket2::Socket;
use std::io;

pub(super) fn raw_is_ipv6_family_unavailable(_code: i32) -> bool { false }
pub(super) fn configure_bind_reuse(_socket: &Socket) -> io::Result<()> { Ok(()) }
