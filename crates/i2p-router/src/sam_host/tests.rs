use super::*;
use i2p_client::datagram::{build_datagram1, encode_envelope, DatagramVersion};
use i2p_client::sam::{SamBackend, SamSessionType};
use std::time::{Duration, Instant};

fn host() -> (SamHost, DestinationRegistry) {
    use i2p_core::identity::IdentityEx;
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
    let ctx = RouterContext::new(identity, keys, i2p_config::ConfigBuilder::default().build());
    let registry = DestinationRegistry::new();
    let host = SamHost::new(
        registry.clone(),
        ctx,
        NetDb::new(),
        TunnelManager::new(),
        TunnelPoolManager::default(),
        SamSessionTable::default(),
        ListenerActivity::default(),
    );
    (host, registry)
}

/// The SAM options `inbound.length`, `outbound.length`, `inbound.quantity` and
/// `outbound.quantity` travel all the way down to the session's destination pool,
/// where a quantity of `0` is quietly raised to `1` so that the pool never closes
/// the door on itself.
#[tokio::test]
async fn sam_tunnel_options_configure_destination_pool() {
    let (host, _registry) = host();
    let mut opts = HashMap::new();
    opts.insert("inbound.length".to_string(), "2".to_string());
    opts.insert("outbound.length".to_string(), "4".to_string());
    opts.insert("inbound.quantity".to_string(), "0".to_string());
    opts.insert("outbound.quantity".to_string(), "3".to_string());

    let created = host
        .create_session_with_options("sam-opts", None, SamSessionType::Stream, None, true, &opts)
        .expect("SAM session created");
    let hash = *created.destination.ident_hash();
    let pool = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let Some(p) = host.pools.pool_of(&hash).await {
                break p;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("SAM destination pool registered");
    let cfg = pool.config().await;
    assert_eq!(cfg.inbound_length, Some(2));
    assert_eq!(cfg.outbound_length, Some(4));
    assert_eq!(cfg.inbound_count, Some(1), "quantity=0 must clamp to 1");
    assert_eq!(cfg.outbound_count, Some(3));
}

/// The SAM receiver keeps to a bounded `try_send`, so a client that has stopped
/// reading its session socket loses its datagrams instead of stalling the inbound
/// path, and the receiver now runs outside the datagram service lock as well.
#[tokio::test]
async fn a_full_datagram_queue_drops_instead_of_blocking_delivery() {
    let (host, registry) = host();
    let (tx, mut rx) = tokio::sync::mpsc::channel(1);
    let created = host
        .create_session("dg", None, SamSessionType::Datagram, Some(tx), false)
        .expect("DATAGRAM session");
    let hash = *created.destination.ident_hash();
    let entry = registry.get(&hash).expect("registered destination");
    let service = entry.datagram.clone().expect("datagram service");
    let sender = LocalDestination::generate();
    let inner =
        build_datagram1(&sender.identity, &sender.signing_key, b"hi").expect("build v1");
    let envelope = encode_envelope(DatagramVersion::V1, 1, 0, &inner).expect("envelope");

    assert!(
        crate::datagram::feed_incoming(&service, &entry.ctx, &envelope, None, None).await,
        "the datagram protocol is claimed"
    );
    let started = Instant::now();
    assert!(
        crate::datagram::feed_incoming(&service, &entry.ctx, &envelope, None, None).await,
        "the datagram protocol is claimed"
    );
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "a full queue must not block the inbound path"
    );

    let queued = rx.try_recv().expect("the first datagram is queued");
    assert_eq!(queued.payload, b"hi");
    assert!(
        rx.try_recv().is_err(),
        "the overflow datagram was dropped, not queued"
    );
}

#[tokio::test]
async fn sam_host_resolve_destination_handles_hosted_netdb_and_missing() {
    use i2p_client::destination::DestinationContext;
    use i2p_client::DestinationResolve;
    use i2p_core::ls2::{Lease2, NETDB_STORE_TYPE_STANDARD_LEASESET2};

    let (host, _registry) = host();

    // Unpublished locally hosted destination still resolves via registry identity.
    let created = host
        .create_session("sam-unpub", None, SamSessionType::Stream, None, false)
        .expect("SAM session");
    let hosted_hash = *created.destination.ident_hash();
    match host.resolve_destination(&hosted_hash, None, false) {
        DestinationResolve::Found(id) => assert_eq!(id.ident_hash(), &hosted_hash),
        other => panic!("expected Found for hosted dest, got {other:?}"),
    }

    // Remote destination cached as LS2 in NetDB resolves to its full IdentityEx.
    let now = crate::dest::now_secs();
    let mut remote = DestinationContext::new(LocalDestination::generate());
    let remote_hash = *remote.ident_hash();
    assert!(remote.update_our_leases(&[Lease2::new([0x42u8; 32], 1, (now + 600) as u32)], now));
    let ls2_bytes = remote.publish_lease_set(now).unwrap().unwrap();
    host.netdb
        .try_store_leaseset(remote_hash, NETDB_STORE_TYPE_STANDARD_LEASESET2, ls2_bytes)
        .expect("LS2 stored in netdb");

    match host.resolve_destination(&remote_hash, None, false) {
        DestinationResolve::Found(id) => assert_eq!(id.ident_hash(), &remote_hash),
        other => panic!("expected Found for NetDB LS2, got {other:?}"),
    }

    // Unknown hash with network_lookup=false returns NotFound immediately.
    let unknown = [0xEEu8; 32];
    assert!(matches!(
        host.resolve_destination(&unknown, None, false),
        DestinationResolve::NotFound
    ));
}
