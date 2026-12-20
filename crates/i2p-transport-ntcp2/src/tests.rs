use super::*;
#[cfg(windows)]
use tokio::net::TcpListener;

/// The wildcard listener has to welcome IPv4 connections as well as IPv6:
/// Windows treats a `[::]` bind as IPv6-only by default, which silently broke
/// every IPv4 inbound connection and left this router unreachable as a tunnel
/// hop.
#[tokio::test]
async fn wildcard_bind_is_dual_stack_v4() {
    let listener = bind_listener("::", 0).await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let accept = tokio::spawn(async move { listener.accept().await.is_ok() });
    let conn = tokio::net::TcpStream::connect(("127.0.0.1", port)).await;
    assert!(
        conn.is_ok(),
        "IPv4 connect to the wildcard listener must succeed"
    );
    assert!(accept.await.unwrap(), "accept must see the IPv4 connection");
}

/// The same socket must still carry IPv6 traffic to `::1`.
#[tokio::test]
async fn wildcard_bind_accepts_v6_too() {
    let listener = bind_listener("::", 0).await.expect("bind");
    let port = listener.local_addr().unwrap().port();
    let accept = tokio::spawn(async move { listener.accept().await.is_ok() });
    let conn = tokio::net::TcpStream::connect(("::1", port)).await;
    assert!(conn.is_ok(), "IPv6 connect must still work");
    assert!(accept.await.unwrap());
}

/// A second bind to a port the listener already holds must be refused rather than
/// quietly take the port over. Windows is the system where `SO_REUSEADDR` once let
/// any local process steal a live port; Unix keeps that option for `TIME_WAIT`
/// rebinds, so the assertion is Windows-only.
#[cfg(windows)]
#[tokio::test]
async fn second_bind_on_same_port_is_rejected() {
    let first = dual_stack_listener(0).expect("first bind");
    let port = first.local_addr().expect("local addr").port();
    let err = dual_stack_listener(port)
        .err()
        .unwrap_or_else(|| panic!("second bind on port {port} must not succeed"));
    assert!(
        matches!(
            err.kind(),
            std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
        ),
        "unexpected error for a busy port: {err:?}"
    );
}
/// Permits a fallback to `0.0.0.0` only for a wildcard IPv6 bind whose operating
/// system reports IPv6 as unavailable; a busy port, or an explicit IPv6 literal,
/// must return the original error untouched.
#[test]
fn family_fallback_only_for_unavailable_ipv6_wildcard() {
    let unavailable = std::io::Error::new(
        std::io::ErrorKind::AddrNotAvailable,
        "no IPv6 stack",
    );
    let busy = std::io::Error::new(std::io::ErrorKind::AddrInUse, "port in use");
    assert!(should_fallback_to_v4("::", &unavailable));
    assert!(should_fallback_to_v4("", &unavailable));
    assert!(should_fallback_to_v4("[::]", &unavailable));
    assert!(!should_fallback_to_v4("::1", &unavailable));
    assert!(!should_fallback_to_v4("::", &busy));
    assert!(!should_fallback_to_v4("0.0.0.0", &unavailable));

    #[cfg(windows)]
    {
        assert!(is_ipv6_family_unavailable(
            &std::io::Error::from_raw_os_error(10047)
        ));
        assert!(is_ipv6_family_unavailable(
            &std::io::Error::from_raw_os_error(10043)
        ));
        assert!(!is_ipv6_family_unavailable(
            &std::io::Error::from_raw_os_error(10048)
        ));
    }
}

/// A wildcard bind on an already-held port carries the busy-port error upward
/// instead of disguising it as a family fallback.
#[tokio::test]
async fn wildcard_busy_port_is_not_masked_by_family_fallback() {
    let (first, _) = bind_listener_with_families("::", 0)
        .await
        .expect("first wildcard bind");
    let port = first.local_addr().unwrap().port();
    let err = bind_listener_with_families("::", port)
        .await
        .expect_err("busy wildcard port must not fall back to IPv4");
    assert!(
        matches!(
            err.kind(),
            std::io::ErrorKind::AddrInUse | std::io::ErrorKind::PermissionDenied
        ),
        "unexpected busy-port error: {err:?}"
    );
}

/// The families reported to the router must describe the socket that was
/// actually bound, including after a wildcard fallback to IPv4.
#[tokio::test]
async fn bound_families_match_the_actual_listener() {
    let (listener, families) = bind_listener_with_families("::", 0)
        .await
        .expect("wildcard bind");
    match listener.local_addr().unwrap() {
        std::net::SocketAddr::V4(_) => assert_eq!(
            families,
            (true, false),
            "IPv4 fallback must report v4-only"
        ),
        std::net::SocketAddr::V6(_) => assert_eq!(
            families,
            (true, true),
            "dual-stack wildcard must report both families"
        ),
    }
    let (listener, families) = bind_listener_with_families("127.0.0.1", 0)
        .await
        .expect("loopback bind");
    assert!(listener.local_addr().unwrap().is_ipv4());
    assert_eq!(families, (true, false));
}

/// [`TransportHooks::on_unreachable`] fires when the crypto processing of
/// SessionCreated fails, the classic symptom of a peer whose advertised `s` does
/// not match the static key it really used, just as the reference transport
/// marks such a peer unreachable at that point.
#[tokio::test]
async fn session_created_crypto_failure_marks_peer_unreachable() {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct Recorder(Arc<AtomicBool>);
    impl TransportHooks for Recorder {
        fn on_unreachable(&self, _peer_key: [u8; 32]) {
            self.0.store(true, Ordering::SeqCst);
        }
    }

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind");
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();
        // Drain the SessionRequest (m1), then answer with a deliberately broken
        // SessionCreated: [encrypted Y:32][bad options MAC:32]. The options AEAD
        // decryption fails, exactly as it does when a peer uses a static key different
        // from the `s` it advertised.
        let mut buf = [0u8; 512];
        let _ = sock.read(&mut buf).await;
        let _ = sock.write_all(&[0x5Au8; 64]).await;
    });

    let keys = RouterKeys::generate();
    let bob = RouterKeys::generate();
    let hit = Arc::new(AtomicBool::new(false));
    let hooks: Arc<dyn TransportHooks> = Arc::new(Recorder(hit.clone()));
    let res = open_session_with_incoming(
        &format!("127.0.0.1:{port}"),
        &keys,
        &bob.x25519_public,
        &[0x11u8; 32],
        &[0u8; 16],
        &[1u8, 2, 3], // Arbitrary local RouterInfo bytes; the handshake fails before m3 is ever sent.
        PqVariant::Classic,
        Some(hooks),
    )
    .await;
    assert!(res.is_err(), "the handshake must fail");
    assert!(
        hit.load(Ordering::SeqCst),
        "on_unreachable must fire on a SessionCreated crypto failure"
    );
}

/// On Windows, `SO_EXCLUSIVEADDRUSE` stops another local process from hijacking a
/// wildcard listener by binding a specific IP address on the same port.
#[cfg(windows)]
#[tokio::test]
async fn windows_ntcp2_listener_blocks_specific_ip_hijack() {
    let listener = bind_listener("0.0.0.0", 0).await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let hijack = TcpListener::bind(("127.0.0.1", port)).await;
    assert!(
        hijack.is_err(),
        "SO_EXCLUSIVEADDRUSE must reject specific-IP hijack on port {port}"
    );
}
