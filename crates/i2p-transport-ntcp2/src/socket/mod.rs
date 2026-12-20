use tokio::net::TcpListener;

#[cfg(windows)]
#[path = "windows.rs"]
mod platform;
#[cfg(unix)]
#[path = "unix.rs"]
mod platform;
#[cfg(not(any(windows, unix)))]
#[path = "fallback.rs"]
mod platform;

/// Returns `true` when `err` speaks of an operating system without an IPv6 stack or
/// address family, rather than of a port that is busy or forbidden; the distinction
/// is the one the caller to preserve.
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

/// Binds the NTCP2 listener with the dual-stack semantics that wildcard hosts
/// require. On Windows a `[::]` bind is IPv6-only by default
/// (`IPV6_V6ONLY=1`), so every IPv4 connection -- the whole I2P network and any
/// NAT port forwarding -- would be refused; `only_v6` is therefore disabled
/// explicitly so that one socket welcomes both families, as the reference
/// deployment does.
///
/// The listener and the families its socket actually serves, `(v4, v6)`, are
/// reported by the surrounding bind helpers: a wildcard `[::]` fallback to
/// `0.0.0.0` reports IPv4-only, so RouterInfo never advertises an unreachable IPv6
/// endpoint.
///
/// This function itself binds a TCP listener at `addr`, using `SO_EXCLUSIVEADDRUSE`
/// on Windows to prevent local port hijacking of wildcard listeners and
/// `SO_REUSEADDR` on Unix.
pub(crate) fn bind_tcp_socket(addr: std::net::SocketAddr, dual_stack: bool) -> std::io::Result<TcpListener> {
    use socket2::{Domain, Protocol, Socket, Type};
    let domain = match addr {
        std::net::SocketAddr::V4(_) => Domain::IPV4,
        std::net::SocketAddr::V6(_) => Domain::IPV6,
    };
    let socket = Socket::new(domain, Type::STREAM, Some(Protocol::TCP))?;
    if dual_stack {
        socket.set_only_v6(false)?;
    }
    platform::configure_bind_reuse(&socket)?;
    socket.bind(&addr.into())?;
    socket.listen(1024)?;
    socket.set_nonblocking(true)?;
    TcpListener::from_std(socket.into())
}

pub(crate) async fn bind_listener_with_families(
    host: &str,
    port: u16,
) -> std::io::Result<(TcpListener, (bool, bool))> {
    if is_wildcard_v6_host(host) {
        match dual_stack_listener(port) {
            Ok(listener) => Ok((listener, (true, true))),
            Err(e) if should_fallback_to_v4(host, &e) => {
                // A host whose operating system has disabled the IPv6 stack cannot bind
                // `::`, yet the IPv4 wildcard still serves the whole network (binding
                // `0.0.0.0` by default is the reference choice for precisely this reason);
                // before this fallback existed, the bind error ended the whole router at
                // startup.
                tracing::warn!(
                    error = %e,
                    "dual-stack NTCP2 bind failed; falling back to 0.0.0.0"
                );
                let addr = std::net::SocketAddr::from(([0, 0, 0, 0], port));
                let listener = bind_tcp_socket(addr, false)?;
                Ok((listener, (true, false)))
            }
            Err(e) => Err(e),
        }
    } else {
        // An IPv6 literal needs its brackets before a port may be appended; plain host
        // names and IPv4 addresses are used as they stand.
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
                    format!("could not resolve bind address {addr_str}"),
                )
            })?;
        let listener = bind_tcp_socket(resolved, false)?;
        let families = match listener.local_addr()? {
            std::net::SocketAddr::V4(_) => (true, false),
            std::net::SocketAddr::V6(_) => (false, true),
        };
        Ok((listener, families))
    }
}

#[cfg(test)]
pub(crate) async fn bind_listener(host: &str, port: u16) -> std::io::Result<TcpListener> {
    bind_listener_with_families(host, port)
        .await
        .map(|(listener, _)| listener)
}

/// Creates a dual-stack `[::]` listener; on Windows such a bind is IPv6-only by
/// default (`IPV6_V6ONLY=1`), so every IPv4 connection would be refused unless
/// the socket is told otherwise.
pub(crate) fn dual_stack_listener(port: u16) -> std::io::Result<TcpListener> {
    let addr: std::net::SocketAddr = format!("[::]:{port}")
        .parse()
        .map_err(|e| std::io::Error::new(std::io::ErrorKind::InvalidInput, e))?;
    bind_tcp_socket(addr, true)
}

