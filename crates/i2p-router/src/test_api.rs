//! Test-facing facade for the integration tests under `tests/`.
//!
//! Because the router is one crate whose modules remain private, while an
//! integration test can link only a library, opening every module with `pub`
//! would draw each internal type into the public API and trouble the
//! `private_interfaces` lint. This module therefore offers the smallest surface
//! the observability test requires, gathered behind a single opaque handle: a
//! router context, the NTCP2 transport hooks that own the inbound dispatcher, and
//! a web console serving `/api/status`.

use i2p_core::identity::IdentityEx;
use i2p_crypto::keys::RouterKeys;
use i2p_i2np::msg::{I2npMessage, I2npMessageType};
use i2p_netdb::floodfill::FloodfillDb;
use i2p_netdb::NetDb;
use i2p_transport_ntcp2::TransportHooks;

use crate::context::RouterContext;
use crate::hooks::{FloodfillStats, Hooks};
use crate::web_console::{WebConsole, WebConsoleConfig};

/// A router context together with the transport hooks that feed its inbound
/// dispatcher: the whole apparatus the observability integration test drives.
pub struct TestNode {
    ctx: RouterContext,
    hooks: Hooks,
}

impl TestNode {
    /// Builds a context and its hooks with test settings: freshly generated
    /// keys, no NetDB files, no transports and no background tasks.
    pub fn new() -> Self {
        let keys = RouterKeys::generate();
        let (pub_key, sign_key) = keys.router_identity();
        let identity = IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
        let config = i2p_config::ConfigBuilder::default().build();
        let ctx = RouterContext::new(identity.clone(), keys.clone(), config);

        let netdb = NetDb::new();
        let floodfill = FloodfillDb::new(netdb.clone());
        let tunnels = crate::tunnel::TunnelManager::new();
        let stats = std::sync::Arc::new(FloodfillStats::default());
        // The binary calls the same constructor, so a test router and a real
        // router fill their dispatch lanes in exactly the same way.
        let hooks = crate::build_hooks(
            &ctx,
            &netdb,
            &floodfill,
            &stats,
            &tunnels,
            &identity,
            &keys,
            crate::dest::DestinationRegistry::new(),
            None,
        );

        Self { ctx, hooks }
    }

    /// Serves the web console, including `GET /api/status`, on `listener` in a
    /// background task, returning the console handle so a test can drive the same
    /// status refresh the router's 1 Hz tick performs.
    pub async fn serve_console(&self, listener: tokio::net::TcpListener) -> WebConsole {
        let console = WebConsole::new(WebConsoleConfig::default());
        console.set_router_context(self.ctx.clone()).await;
        console.spawn_accept_loop(listener);
        console
    }

    /// Rebuilds the `/api/status` snapshot now.
    ///
    /// Requests normally read from a cache that the 1 Hz refresher replaces; when a
    /// test changes router state and polls immediately, this refresh must fall
    /// between the two so the change becomes visible.
    pub async fn refresh_status(&self, console: &WebConsole) {
        console.refresh_status_snapshot().await;
    }

    /// Feeds one `TunnelData` I2NP message into the inbound dispatcher through
    /// the same `TransportHooks::on_inbound` entry point the NTCP2 session uses.
    pub fn tunnel_data(&self, peer: [u8; 32], msg_id: u32) {
        let msg = I2npMessage {
            msg_type: I2npMessageType::TunnelData,
            payload: vec![0u8; 4],
        };
        let exp = i2p_i2np::msg::now_ms() + 60_000;
        TransportHooks::on_inbound(&self.hooks, peer, msg, msg_id, exp);
    }

    /// Messages the inbound dispatcher has dropped so far on both planes.
    pub fn dispatcher_drops(&self) -> usize {
        self.hooks.inbound_dropped()
    }
}

impl Default for TestNode {
    fn default() -> Self {
        Self::new()
    }
}
