use super::*;
use crate::dest::DestinationRegistry;
use crate::dest::HostedDestination;
use std::time::Instant;

/// This destination has never been resolved by the test and holds neither a
/// lease set nor tunnels.
const REMOTE: [u8; 32] = [0x99u8; 32];

struct Harness {
    ctx: RouterContext,
    tunnels: TunnelManager,
    netdb: NetDb,
    registry: DestinationRegistry,
    hash: [u8; 32],
    dcx: SharedDestination,
}

fn harness() -> Harness {
    use i2p_core::identity::IdentityEx;
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
    let ctx = RouterContext::new(
        identity,
        keys,
        i2p_config::ConfigBuilder::default().build(),
    );
    let registry = DestinationRegistry::new();
    let local = i2p_core::destination::LocalDestination::generate();
    let hash = *local.ident_hash();
    let dcx: SharedDestination = Arc::new(Mutex::new(
        i2p_client::destination::DestinationContext::new_external(local),
    ));
    registry.add(
        hash,
        HostedDestination {
            name: None,
            ctx: dcx.clone(),
            streaming: None,
            app: None,
            datagram: None,
            i2cp_out: None,
            publish_leaseset: true,
        },
    );
    Harness {
        ctx,
        tunnels: TunnelManager::new(),
        netdb: NetDb::new(),
        registry,
        hash,
        dcx,
    }
}

async fn wait_until(mut check: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(5);
    while !check() {
        assert!(Instant::now() < deadline, "condition did not settle");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// `feed_incoming` parses and authenticates the body **before** it takes the
/// service lock, claims every datagram protocol, so that a dropped datagram cannot
/// fall through to the app inbox, and leaves streaming bodies to their own
/// consumers.
#[tokio::test]
async fn feed_incoming_claims_datagrams_and_skips_streaming() {
    use i2p_client::datagram::{
        build_datagram1, build_datagram2, encode_envelope, encode_raw_envelope,
    };
    let h = harness();
    let service = new_shared();
    let events = Arc::new(std::sync::Mutex::new(Vec::new()));
    {
        let sink = events.clone();
        let mut svc = service.lock().await;
        svc.set_receiver(
            5,
            Arc::new(move |ev| sink.lock().expect("capture").push(ev)),
        );
    }
    let local = i2p_core::destination::LocalDestination::generate();

    // A genuine datagram1 passes authentication and reaches the receiver.
    let inner = build_datagram1(&local.identity, &local.signing_key, b"hello").expect("build v1");
    let envelope = encode_envelope(DatagramVersion::V1, 1, 5, &inner).expect("envelope");
    assert!(feed_incoming(&service, &h.dcx, &envelope, None, None).await);
    assert_eq!(events.lock().expect("capture").len(), 1);
    assert_eq!(
        service
            .lock()
            .await
            .peer_version(local.identity.ident_hash()),
        Some(DatagramVersion::V1),
        "the version is fixed under the same short lock as the receiver"
    );

    // A forged datagram2 is dropped, yet it is still claimed and never falls
    // through to another consumer.
    let mut forged = build_datagram2(
        &local.identity,
        &local.signing_key,
        &h.hash,
        b"forged",
        None,
    )
    .expect("build v2");
    let last = forged.len() - 1;
    forged[last] ^= 0xFF;
    let envelope = encode_envelope(DatagramVersion::V2, 1, 5, &forged).expect("envelope");
    assert!(feed_incoming(&service, &h.dcx, &envelope, None, None).await);
    assert_eq!(events.lock().expect("capture").len(), 1);

    // A raw datagram finds only the raw receivers, and no one else.
    let envelope = encode_raw_envelope(1, 5, b"raw").expect("envelope");
    assert!(feed_incoming(&service, &h.dcx, &envelope, None, None).await);
    assert_eq!(events.lock().expect("capture").len(), 1);

    // Streaming traffic, protocol 6, is left untouched for the streaming
    // consumer.
    let stream = i2p_i2np::i2cp::encode_i2cp_payload(&[0u8; 4], 0, 0, 6).expect("envelope");
    assert!(!feed_incoming(&service, &h.dcx, &stream, None, None).await);
}

/// `feed_incoming` must not hold the service lock while the receiver runs, since an
/// outbound send reads the peer's version under that lock and a SOCKS association
/// registers its receiver under it as well; a slow receiver must not stall either
/// of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn feed_incoming_does_not_hold_the_service_lock_during_delivery() {
    use i2p_client::datagram::{build_datagram1, encode_envelope};
    let h = harness();
    let service = new_shared();
    let entered = Arc::new(std::sync::Mutex::new(false));
    let gate = Arc::new((std::sync::Mutex::new(false), std::sync::Condvar::new()));
    {
        let entered = entered.clone();
        let gate = gate.clone();
        let mut svc = service.lock().await;
        svc.set_receiver(
            5,
            Arc::new(move |_ev| {
                *entered.lock().expect("entered") = true;
                // The wait is bounded, so a panicking test can never leave a worker blocked
                // at runtime shutdown.
                let deadline = Instant::now() + Duration::from_secs(10);
                let (lock, cv) = &*gate;
                let mut open = lock.lock().expect("gate");
                while !*open {
                    let now = Instant::now();
                    if now >= deadline {
                        break;
                    }
                    open = cv.wait_timeout(open, deadline - now).expect("gate").0;
                }
            }),
        );
    }
    let local = i2p_core::destination::LocalDestination::generate();
    let inner = build_datagram1(&local.identity, &local.signing_key, b"slow").expect("build v1");
    let envelope = encode_envelope(DatagramVersion::V1, 1, 5, &inner).expect("envelope");
    let svc = service.clone();
    let dcx = h.dcx.clone();
    let feed =
        tokio::spawn(async move { feed_incoming(&svc, &dcx, &envelope, None, None).await });

    let deadline = Instant::now() + Duration::from_secs(5);
    while !*entered.lock().expect("entered") {
        assert!(Instant::now() < deadline, "the receiver never ran");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    // With the receiver blocked, the lock is free and the version is already
    // recorded for the next outbound send to read.
    let version = tokio::time::timeout(Duration::from_secs(2), service.lock())
        .await
        .expect("the service lock is not held during delivery")
        .peer_version(local.identity.ident_hash());
    assert_eq!(version, Some(DatagramVersion::V1));

    {
        let (lock, cv) = &*gate;
        *lock.lock().expect("gate") = true;
        cv.notify_all();
    }
    assert!(feed.await.expect("feed task"), "the datagram is claimed");
}

/// A burst of datagrams for a destination whose send is blocked at the
/// destination-context lock, one of the queueing points names, once allocated one
/// task and one payload per message; admission must now cap both the task count and
/// the payload bytes.
#[tokio::test]
async fn a_burst_for_a_blocked_destination_is_bounded_by_the_send_budget() {
    let h = harness();
    let sends = h.registry.datagram_sends(&h.hash).expect("admission");
    let payload_len = 1024;
    // The context is held, so every send task stops at its first lock.
    let guard = h.dcx.lock().await;
    let mut admitted = 0usize;
    let mut refused = 0usize;
    for _ in 0..32 {
        match spawn_send(
            &h.ctx,
            &h.tunnels,
            &h.netdb,
            &h.registry,
            &h.hash,
            REMOTE,
            1,
            2,
            vec![0xABu8; payload_len],
            DatagramVersion::V1,
            false,
            None,
        ) {
            Ok(()) => admitted += 1,
            Err(_) => refused += 1,
        }
    }
    assert_eq!(
        admitted, DATAGRAM_MAX_CONCURRENT_SENDS,
        "the task budget bounds the burst"
    );
    assert_eq!(refused, 32 - DATAGRAM_MAX_CONCURRENT_SENDS);
    assert_eq!(sends.in_flight(), DATAGRAM_MAX_CONCURRENT_SENDS);
    assert_eq!(
        sends.queued_bytes(),
        DATAGRAM_MAX_CONCURRENT_SENDS * payload_len,
        "every admitted payload stays accounted for"
    );
    assert_eq!(sends.rejected() as usize, refused);
    // The router budget has seen the same sends and nothing besides them.
    assert!(h.registry.router_datagram_sends().in_flight() >= admitted);

    // Releasing the block lets the tasks finish and hand back their
    // reservations.
    drop(guard);
    wait_until(|| sends.in_flight() == 0).await;
    assert_eq!(sends.queued_bytes(), 0, "no reservation leaks");
}

/// Closing the session cancels the sends still waiting for their turn and frees
/// their payloads, and afterwards nothing new is admitted for that destination.
#[tokio::test]
async fn closing_the_session_drops_its_queued_datagrams() {
    let h = harness();
    let sends = h.registry.datagram_sends(&h.hash).expect("admission");
    let guard = h.dcx.lock().await;
    for _ in 0..4 {
        spawn_send(
            &h.ctx,
            &h.tunnels,
            &h.netdb,
            &h.registry,
            &h.hash,
            REMOTE,
            1,
            2,
            vec![7u8; 2048],
            DatagramVersion::V1,
            false,
            None,
        )
        .expect("within the budget");
    }
    assert_eq!(sends.in_flight(), 4);
    assert_eq!(sends.queued_bytes(), 4 * 2048);

    // The SAM socket closes, so the registry drops the destination along with
    // its send admission.
    h.registry.remove(&h.hash);
    assert!(sends.is_cancelled(), "the session's budget is cancelled");
    drop(guard);
    wait_until(|| sends.in_flight() == 0).await;
    assert_eq!(sends.queued_bytes(), 0, "the payloads are freed");

    // Nothing new is admitted for a session that is gone.
    assert!(
        spawn_send(
            &h.ctx,
            &h.tunnels,
            &h.netdb,
            &h.registry,
            &h.hash,
            REMOTE,
            1,
            2,
            vec![1u8; 16],
            DatagramVersion::V1,
            false,
            None,
        )
        .is_err(),
        "a closed session starts no new send"
    );
}

/// The cancellation of a SOCKS association is honoured by its send task
/// even while the session itself stays alive, as when two associations share
/// a single SOCKS destination.
#[tokio::test]
async fn a_closed_association_cancels_only_its_own_sends() {
    let h = harness();
    let sends = h.registry.datagram_sends(&h.hash).expect("admission");
    let association = SendCancel::new();
    let guard = h.dcx.lock().await;
    spawn_send(
        &h.ctx,
        &h.tunnels,
        &h.netdb,
        &h.registry,
        &h.hash,
        REMOTE,
        1,
        2,
        vec![3u8; 512],
        DatagramVersion::V1,
        false,
        Some(association.clone()),
    )
    .expect("admitted");
    assert_eq!(sends.in_flight(), 1);
    association.cancel();
    drop(guard);
    wait_until(|| sends.in_flight() == 0).await;
    assert!(
        !sends.is_cancelled(),
        "the hosted destination keeps accepting new sends"
    );
}

/// A datagram for an unresolved destination is **held** for its lease set and never
/// runs the blocking walk that a stream's SYN performs when it awaits the lookup.
#[tokio::test]
async fn an_unresolved_destination_is_held_without_blocking() {
    let h = harness();
    let cancel = SendCancel::new();
    let started = Instant::now();
    send(
        &h.ctx,
        &h.tunnels,
        &h.netdb,
        &h.dcx,
        &REMOTE,
        1,
        2,
        b"payload",
        i2p_client::datagram::DatagramVersion::V1,
        false,
        &h.hash,
        &cancel,
    )
    .await
    .expect("an unresolved destination holds the datagram");
    assert!(
        started.elapsed() < Duration::from_secs(2),
        "the datagram path must not wait for the lookup"
    );
    assert_eq!(
        h.dcx.lock().await.pending_datagram_count(),
        1,
        "the first datagram waits for the lease set"
    );
    let stats = h.dcx.lock().await.lookup_admission_stats();
    assert_eq!(stats.started, 1, "the walk was admitted");
}

/// While a walk is admitted for the same `(context, pool, target)`, further
/// datagrams coalesce onto it instead of starting their own, and they are held for
/// it.
#[tokio::test]
async fn datagrams_join_the_lookup_already_in_flight() {
    let h = harness();
    let cancel = SendCancel::new();
    // A walk that has reached a floodfill is emulated here; its admission stays
    // until the store arrives or the window expires.
    {
        let mut dcx = h.dcx.lock().await;
        assert!(dcx.begin_background_lookup(
            &REMOTE,
            &h.hash,
            i2p_metrics::now_ms(),
            crate::context::LS_REQUEST_MAX_AGE_MS,
        ));
    }
    for _ in 0..3 {
        send(
            &h.ctx,
            &h.tunnels,
            &h.netdb,
            &h.dcx,
            &REMOTE,
            1,
            2,
            b"payload",
            i2p_client::datagram::DatagramVersion::V1,
            false,
            &h.hash,
            &cancel,
        )
        .await
        .expect("still unresolved: the datagram is held");
    }
    let stats = h.dcx.lock().await.lookup_admission_stats();
    assert_eq!(stats.started, 1, "no new walk was started");
    assert_eq!(stats.coalesced, 3);
    assert_eq!(
        h.dcx.lock().await.pending_datagram_count(),
        3,
        "all three coalesced datagrams are held"
    );
    assert!(
        h.dcx.lock().await.background_lookup_pending(
            &REMOTE,
            &h.hash,
            i2p_metrics::now_ms(),
            crate::context::LS_REQUEST_MAX_AGE_MS,
        ),
        "the walk is still admitted for this context and pool"
    );
}

/// The first datagram to an unresolved destination leaves as soon as the lease set
/// arrives, and it is never sent twice.
#[tokio::test]
async fn the_first_datagram_leaves_when_the_lease_set_arrives() {
    use i2p_core::destination::LocalDestination;
    use i2p_core::ls2::Lease2;

    let h = harness();
    let remote = LocalDestination::generate();
    let target = *remote.ident_hash();
    // An in-flight walk is emulated so that `send` only holds the datagram and
    // starts no task, which would race this test's flush.
    {
        let mut dcx = h.dcx.lock().await;
        assert!(dcx.begin_background_lookup(
            &target,
            &h.hash,
            i2p_metrics::now_ms(),
            crate::context::LS_REQUEST_MAX_AGE_MS,
        ));
    }
    let cancel = SendCancel::new();
    send(
        &h.ctx,
        &h.tunnels,
        &h.netdb,
        &h.dcx,
        &target,
        1,
        2,
        b"ping",
        i2p_client::datagram::DatagramVersion::V1,
        false,
        &h.hash,
        &cancel,
    )
    .await
    .expect("held while the lookup runs");
    assert_eq!(h.dcx.lock().await.pending_datagram_count(), 1);

    // The DatabaseStore arrives and is adopted in its turn.
    let now = crate::dest::now_secs();
    let lease = Lease2::new([0x77u8; 32], 7, (now + 600) as u32);
    let ls2 = remote.build_ls2(&[lease], now as u32, 600).unwrap();
    h.dcx
        .lock()
        .await
        .update_remote_leaseset(&ls2, now)
        .expect("adopt the remote set");

    let attempted =
        crate::dest::flush_pending_datagrams(&h.ctx, &h.tunnels, &h.netdb, &h.dcx, &target)
            .await;
    assert_eq!(attempted, 1, "the held datagram is sent on resolution");
    assert_eq!(h.dcx.lock().await.pending_datagram_count(), 0);
    assert_eq!(
        crate::dest::flush_pending_datagrams(&h.ctx, &h.tunnels, &h.netdb, &h.dcx, &target)
            .await,
        0,
        "nothing is left to send twice"
    );
}
