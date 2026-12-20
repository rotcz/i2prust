use i2p_config::Config;
use i2p_core::{identity::IdentityEx, RouterInfo};
use i2p_crypto::keys::RouterKeys;
use i2p_crypto::sign;
use i2p_netdb::NetDb;
use i2p_transport_ntcp2::{connect_via_router_info, Ntcp2Transport};

fn make_signed_ri(keys: &RouterKeys, host: &str, port: u16) -> RouterInfo {
    let identity = IdentityEx::from_router_keys(keys);
    let mut ri = RouterInfo::with_ntcp2(
        identity,
        host.to_string(),
        port,
        i2p_core::i2p_base64::encode(keys.x25519_public.to_bytes()),
        i2p_core::i2p_base64::encode(keys.ntcp2_iv),
        false,
    );
    // `with_ntcp2` refuses to publish a loopback or private host, since peers on a
    // real network would banish a router that advertised one; the test therefore
    // forces the address into publication, because it connects over loopback on
    // purpose.
    ri.addresses[0].cost = 1;
    ri.addresses[0]
        .options
        .insert("host".into(), host.to_string());
    ri.addresses[0]
        .options
        .insert("port".into(), port.to_string());
    ri.addresses[0]
        .options
        .insert("i".into(), i2p_core::i2p_base64::encode(keys.ntcp2_iv));
    let canon = ri.canonical_bytes_without_sig();
    ri.signature = sign::sign_bytes(&keys.ed25519_signing, &canon);
    ri
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connect_using_routerinfo_from_netdb() {
    let cfg = Config {
        ntcp2_bind_host: "127.0.0.1".into(),
        ntcp2_bind_port: 29180,
        ..Default::default()
    };

    let responder = RouterKeys::generate();
    let ri = make_signed_ri(&responder, &cfg.ntcp2_bind_host, cfg.ntcp2_bind_port);

    let netdb = NetDb::new();
    netdb
        .insert(ri.clone().verify_seal().expect("fixture signature verifies"))
        .await;

    let cfg_server = cfg.clone();
    let server_keys = responder.clone();
    let _server = tokio::spawn(async move {
        Ntcp2Transport::run_with_keys(&cfg_server, server_keys)
            .await
            .unwrap();
    });
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let initiator = RouterKeys::generate();
    let local_ri = make_signed_ri(&initiator, "127.0.0.1", 0);
    // The lookup is simulated here, as though the database had offered the entry
    // of its own accord.
    let ri_got = netdb
        .find_by_ntcp2_host_port(&cfg.ntcp2_bind_host, cfg.ntcp2_bind_port)
        .await
        .unwrap();
    connect_via_router_info(&initiator, &ri_got, &local_ri.serialize())
        .await
        .unwrap();
}
