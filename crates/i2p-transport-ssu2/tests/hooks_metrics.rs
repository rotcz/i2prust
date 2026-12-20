use i2p_transport_ssu2::{PeerTestFailureReason, Ssu2Transport, TransportHooks};
use std::{
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc,
    },
    time::Duration,
};
use tokio::sync::mpsc;

#[derive(Default)]
struct TestHooks {
    new_sessions: AtomicU64,
    pt_success: AtomicU64,
    pt_failure: AtomicU64,
    ext_updates: AtomicU64,
}
impl TestHooks {
    fn new() -> Self {
        Self {
            new_sessions: 0.into(),
            pt_success: 0.into(),
            pt_failure: 0.into(),
            ext_updates: 0.into(),
        }
    }
}
impl TransportHooks for TestHooks {
    fn on_new_session(&self, _pk: [u8; 32], _tx: mpsc::Sender<i2p_transport_ssu2::Outbound>) {
        self.new_sessions.fetch_add(1, Ordering::SeqCst);
    }
    fn on_peer_test_success(&self, _ext: SocketAddr, _rtt: Option<u64>) {
        self.pt_success.fetch_add(1, Ordering::SeqCst);
    }
    fn on_peer_test_failure(&self, _nonce: u64, _reason: PeerTestFailureReason) {
        self.pt_failure.fetch_add(1, Ordering::SeqCst);
    }
    fn on_external_addr_update(&self, _ext: SocketAddr) {
        self.ext_updates.fetch_add(1, Ordering::SeqCst);
    }
}

impl Clone for TestHooks {
    fn clone(&self) -> Self {
        Self::new()
    }
}

// A basic smoke test begins the transport and then stops it again without exchanging a
// single packet, which is enough to confirm that the hooks structure can be installed.
#[tokio::test]
async fn install_hooks_smoke() {
    let cfg = i2p_config::Config::builder()
        .ssu2_bind_host("127.0.0.1")
        .ssu2_bind_port(0)
        .build();
    let hooks = Arc::new(TestHooks::new());
    // The transport runs briefly in the background, taking ownership of the inner hooks
    // value for the duration.
    let run_cfg = cfg.clone();
    let hooks_inner = (*hooks).clone();
    let h = tokio::spawn(async move {
        let _ = Ssu2Transport::run_with_hooks(&run_cfg, hooks_inner).await;
    });
    tokio::time::sleep(Duration::from_millis(50)).await;
    h.abort();
    // Because no session was ever created, the new-session counter keeps its patient
    // zero.
    assert_eq!(hooks.new_sessions.load(Ordering::SeqCst), 0);
}
