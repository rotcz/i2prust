//! Identities and peer discovery for the two local routers.
//!
//! The test is ignored by default, and `tools\p23_ab_stand.ps1` runs it once
//! to fill the template data directories:
//!
//! ```text
//! P23_NODE_A=<...>\template\A\i2p-rs P23_NODE_B=<...>\template\B\i2p-rs
//! P23_TRANSPORT=ntcp2 cargo test -p i2p-router --test p23_stand_seed -- --ignored
//! ```
//!
//! A router publishes a transport address only when the configured bind host is
//! globally routable, so two loopback-bound routers never learn a dialable
//! endpoint from one another. The stand supplies the discovery data that a
//! public reseed would supply: it generates both identities (`keys.json`) and
//! signs each peer's RouterInfo itself -- the same keys, the same ports that
//! the router binds, with the host forced to loopback -- then writes a
//! `netdb.dat` holding both entries into both data directories. Only the node
//! that others must dial receives the published endpoint (`publish = true`);
//! the client node stays unpublished so that the reverse direction cannot start
//! a session and overwrite the crafted entry. Product code is untouched; only
//! the two stand directories are written, and the real routers replace their
//! own entry with their canonical one on start-up.

use std::path::{Path, PathBuf};

use i2p_config::Config;
use i2p_core::identity::IdentityEx;
use i2p_core::router_info::RouterInfo;
use i2p_crypto::keys::RouterKeys;
use i2p_crypto::sign;
use i2p_netdb::NetDb;

struct Seeded {
    keys: RouterKeys,
    ri: RouterInfo,
}

/// Generates the identity for one stand node and signs its RouterInfo with the
/// loopback endpoint that the router itself will bind, so that the crafted
/// entry and the living node answer to the same keys.
fn seed(dir: &Path, publish: bool, transport: &str) -> Seeded {
    let cfg = Config::load_or_create(Some(dir.join("config.json")))
        .unwrap_or_else(|e| panic!("{}: load config: {e}", dir.display()));
    let keys = RouterKeys::generate();
    keys.save_to(dir.join("keys.json"))
        .unwrap_or_else(|e| panic!("{}: save router keys: {e}", dir.display()));
    let identity = IdentityEx::from_router_keys(&keys);

    let ntcp2_s = i2p_core::i2p_base64::encode(keys.x25519_public.to_bytes());
    let ntcp2_i = i2p_core::i2p_base64::encode(keys.ntcp2_iv);
    let mut ri = RouterInfo::with_ntcp2_version(
        identity,
        cfg.ntcp2_bind_host.clone(),
        cfg.ntcp2_bind_port,
        ntcp2_s,
        ntcp2_i,
        0,
    );

    if transport == "ntcp2" || transport == "both" {
        // `with_ntcp2_version` leaves a loopback host unpublished, since real peers
        // would banish a router that advertised such an address. Only the transit node
        // receives a published endpoint: it is the one that the client node must dial
        // for every tunnel hop. The client node stays unpublished so that the transit
        // node's pre-emptive dialer cannot start a session in the reverse direction --
        // NTCP2 sends only the *initiator's* RouterInfo, so a client-initiated session
        // leaves the client's crafted transit entry intact.
        if publish {
            let address = ri.addresses.first_mut().expect("ntcp2 address");
            address.cost = 1;
            address
                .options
                .insert("host".into(), cfg.ntcp2_bind_host.clone());
            address
                .options
                .insert("port".into(), cfg.ntcp2_bind_port.to_string());
            address
                .options
                .insert("i".into(), i2p_core::i2p_base64::encode(keys.ntcp2_iv));
        }
    }
    if transport == "ssu2" || transport == "both" {
        ri.add_ssu2_address(
            cfg.ssu2_bind_host.clone(),
            cfg.ssu2_bind_port,
            i2p_core::i2p_base64::encode(keys.ssu2_static_public().to_bytes()),
            i2p_core::i2p_base64::encode(keys.ssu2_intro_key()),
            String::new(),
            &[],
        );
        if publish {
            let address = ri.addresses.last_mut().expect("ssu2 address");
            address.cost = 1;
            address
                .options
                .insert("host".into(), cfg.ssu2_bind_host.clone());
            address
                .options
                .insert("port".into(), cfg.ssu2_bind_port.to_string());
        }
    }
    // The bandwidth class is `X`, and no `R` or `U` cap is set here, so the stand's
    // entry is not marked unreachable before the router has had time to rewrite
    // its own copy.
    ri.properties.insert("caps".into(), String::from("X"));

    let canon = ri.canonical_bytes_without_sig();
    ri.signature = sign::sign_bytes(&keys.ed25519_signing, &canon);
    assert!(
        sign::verify_bytes(&keys.ed25519_verify, &canon, &ri.signature),
        "stand RouterInfo must verify"
    );

    Seeded { keys, ri }
}

fn report(label: &str, node: &Seeded) {
    let hash = node.keys.ident_hash();
    let hex: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    println!(
        "{label} hash={hex} addr={:?}",
        node.ri
            .addresses
            .iter()
            .map(|a| format!("{}:{:?}", a.transport, a.options))
            .collect::<Vec<_>>()
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "P23 stand preparation: writes keys.json and netdb.dat into the stand dirs"]
async fn seed_two_router_stand() {    let dir_a = PathBuf::from(std::env::var("P23_NODE_A").expect("P23_NODE_A"));
    let dir_b = PathBuf::from(std::env::var("P23_NODE_B").expect("P23_NODE_B"));
    let transport = std::env::var("P23_TRANSPORT").unwrap_or_else(|_| "ssu2".to_string());
    assert!(
        matches!(transport.as_str(), "ssu2" | "ntcp2" | "both"),
        "P23_TRANSPORT must be ssu2, ntcp2 or both"
    );

    // Node B is pure transit and the only node with a published endpoint, while
    // the destination lives on node A, so the stand never needs a NetDB lookup: a
    // firewalled router is not eligible to be a floodfill, and no loopback stand
    // can publish a globally routable address.
    let a = seed(&dir_a, false, &transport);
    let b = seed(&dir_b, true, &transport);
    report("node A", &a);
    report("node B", &b);

    for dir in [&dir_a, &dir_b] {
        let netdb = NetDb::new();
        netdb
            .insert(a.ri.clone().verify_seal().expect("fixture signature verifies"))
            .await;
        netdb
            .insert(b.ri.clone().verify_seal().expect("fixture signature verifies"))
            .await;
        netdb.save_binary(dir.join("netdb.dat"))
            .await
            .unwrap_or_else(|e| panic!("{}: save netdb: {e}", dir.display()));
    }
}
