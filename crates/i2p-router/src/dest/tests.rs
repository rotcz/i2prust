use super::*;
use i2p_i2np::garlic::wrap_ratchet_message;

/// The inbound dispatcher no longer awaits a flush and merely rings the streaming
/// loop. A notification that arrives before the loop starts waiting must not be
/// lost, since tokio stores one permit, or a burst landing while the loop is inside
/// a pass would wait until the next tick.
#[tokio::test]
async fn outbox_notify_wakes_the_flush_loop() {
    let registry = DestinationRegistry::new();
    registry.notify_outbox();
    let notify = registry.outbox_notify();
    tokio::time::timeout(std::time::Duration::from_secs(1), notify.notified())
        .await
        .expect("a notification sent before the waiter exists is not lost");

    // The already-waiting flush loop is then woken by the next notification.
    let waiter = tokio::spawn(async move { notify.notified().await });
    tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    registry.notify_outbox();
    tokio::time::timeout(std::time::Duration::from_secs(1), waiter)
        .await
        .expect("the flush loop is woken")
        .expect("waiter task");
}

// The shared inbound dispatcher only routes, as prepared.

const SLOW: [u8; 32] = [0x51u8; 32];
const FAST: [u8; 32] = [0x52u8; 32];

/// This helper builds a hosted destination with only the services a test needs, its
/// context existing solely to satisfy the registry.
fn p08_hosted(
    streaming: Option<crate::streaming::SharedStreaming>,
    app: Option<AppInbox>,
) -> HostedDestination {
    use i2p_client::destination::DestinationContext;
    use i2p_core::destination::LocalDestination;
    HostedDestination {
        name: None,
        ctx: Arc::new(Mutex::new(DestinationContext::new(
            LocalDestination::generate(),
        ))),
        streaming,
        app,
        datagram: None,
        i2cp_out: None,
        publish_leaseset: true,
    }
}

fn p08_endpoint() -> crate::streaming::SharedStreaming {
    Arc::new(Mutex::new(i2p_streaming::StreamingDestination::new()))
}

/// These helpers construct the synthetic inbound traffic: a streaming SYN in the
/// I2CP envelope, exactly the frame a flush scheduler sends for a new connection,
/// and a deterministic peer identity for it whose FROM option must carry the
/// authenticated sender's identity.
fn syn_peer(seed: u8) -> i2p_core::IdentityEx {
    i2p_core::IdentityEx::new_ed25519_x25519(&[seed; 32], &[seed.wrapping_add(1); 32])
}

fn syn_envelope(peer_seed: u8) -> Vec<u8> {
    let identity = syn_peer(peer_seed);
    let packet = i2p_streaming::Packet::new_header(
        0,
        rand::random::<u32>() | 1,
        0,
        0,
        &[],
        i2p_streaming::PACKET_FLAG_SYNCHRONIZE
            | i2p_streaming::PACKET_FLAG_FROM_INCLUDED,
        0,
        &identity.to_bytes(),
    );
    i2p_i2np::i2cp::encode_i2cp_payload(
        &packet.buf,
        0,
        4242,
        i2p_i2np::i2cp::PROTOCOL_TYPE_STREAMING,
    )
    .expect("I2CP envelope")
}

fn p08_message(
    local_dest: [u8; 32],
    payload: Vec<u8>,
    peer_dest: Option<[u8; 32]>,
) -> DestinationAppMessage {
    DestinationAppMessage {
        local_dest,
        peer: Some([0x77u8; 32]),
        peer_dest,
        msg_type: I2npMessageType::DataMessage as u8,
        msg_id: 1,
        payload,
        enqueued_ms: i2p_metrics::now_ms(),
        enqueued_epoch: DestinationAppMessage::current_diag_epoch(),
    }
}

/// This helper waits until `endpoint` has an accepted incoming stream.
async fn wait_for_stream(endpoint: &crate::streaming::SharedStreaming) -> bool {
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while std::time::Instant::now() < deadline {
        if let Ok(mut endpoint) = endpoint.try_lock() {
            if endpoint.accept_incoming().is_some() {
                return true;
            }
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    false
}

/// A `DataMessage` that no consumer claims is dropped and counted. The primary
/// destination once answered every unclaimed payload with an `echo: ...` reply from
/// its single worker, which made it a reflector and liveness oracle for anyone
/// holding the service's public lease set and allowed junk to stall that
/// destination's ACKs.
#[tokio::test]
async fn an_unclaimed_data_message_is_dropped_not_echoed() {
    let registry = DestinationRegistry::new();
    // With no streaming endpoint, no datagram service, and no session inbox, the
    // message has no consumer at all.
    registry.add(SLOW, p08_hosted(None, None));
    let (tx, rx) = tokio::sync::mpsc::channel(APP_INBOX_DEPTH);
    let dispatcher = AppDispatcher::new(registry.clone());
    let task = tokio::spawn(dispatcher.run(rx));

    let before = i2p_metrics::METRICS.app_rx_dropped.get();
    tx.send(p08_message(SLOW, b"ping".to_vec(), Some([0x33u8; 32])))
        .await
        .expect("message queued");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
    while i2p_metrics::METRICS.app_rx_dropped.get() == before
        && std::time::Instant::now() < deadline
    {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(
        i2p_metrics::METRICS.app_rx_dropped.get() > before,
        "the unclaimed message is counted as dropped"
    );
    drop(tx);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), task).await;
}

/// One destination holding its streaming endpoint must not delay another
/// destination's inbound packet, so the shared inbox only routes and each owner
/// drains its own queue.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stuck_destination_does_not_delay_another_destinations_inbound() {
    let slow = p08_endpoint();
    let fast = p08_endpoint();
    let registry = DestinationRegistry::new();
    registry.add(SLOW, p08_hosted(Some(slow.clone()), None));
    registry.add(FAST, p08_hosted(Some(fast.clone()), None));
    let (tx, rx) = tokio::sync::mpsc::channel(APP_INBOX_DEPTH);
    let dispatcher = AppDispatcher::new(registry.clone());
    let task = tokio::spawn(dispatcher.run(rx));

    // SLOW's endpoint is held, leaving its worker waiting inside the streaming state
    // machine, which is where the old shared loop used to stop.
    let held = slow.lock().await;
    tx.send(p08_message(SLOW, syn_envelope(0x11), Some(*syn_peer(0x11).ident_hash())))
        .await
        .expect("slow message queued");
    tx.send(p08_message(FAST, syn_envelope(0x22), Some(*syn_peer(0x22).ident_hash())))
        .await
        .expect("fast message queued");

    assert!(
        wait_for_stream(&fast).await,
        "the second destination must get its inbound SYN while the first is stuck"
    );
    let queued = fast.lock().await.drain_outbound();
    assert!(
        !queued.is_empty(),
        "the second destination queued its SYN-ACK reply"
    );
    drop(held);
    drop(tx);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), task).await;
}

/// The shared loop serialized one destination's messages, and the per-destination
/// worker must preserve that order, so the SYN, DATA, ACK, and CLOSE of one stream
/// never overtake one another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn per_destination_inbound_work_keeps_arrival_order() {
    let registry = DestinationRegistry::new();
    let (app_tx, mut app_rx) = tokio::sync::mpsc::channel(APP_INBOX_DEPTH);
    registry.add(SLOW, p08_hosted(None, Some(app_tx)));
    let (tx, rx) = tokio::sync::mpsc::channel(APP_INBOX_DEPTH);
    let dispatcher = AppDispatcher::new(registry.clone());
    let task = tokio::spawn(dispatcher.run(rx));
    for seq in 0..8u8 {
        tx.send(p08_message(SLOW, vec![seq], None))
            .await
            .expect("message queued");
    }
    for seq in 0..8u8 {
        let m = tokio::time::timeout(std::time::Duration::from_secs(5), app_rx.recv())
            .await
            .expect("message delivered")
            .expect("session inbox open");
        assert_eq!(m.payload, vec![seq], "message {seq} arrived out of order");
    }
    drop(tx);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), task).await;
}

/// The queue's head stamp has to follow the element that is actually waiting. The
/// dispatcher peeks at the successor before routing the current message and reports
/// that arrival time, so a continuously non-empty inbox ages from the second
/// element instead of growing from the first one forever.
#[tokio::test]
async fn the_inbox_head_stamp_follows_the_next_message() {
    let (tx, mut rx) = tokio::sync::mpsc::channel(APP_INBOX_DEPTH);
    let mut first = p08_message(SLOW, vec![1u8], None);
    first.enqueued_ms = 1_000_000;
    let mut second = p08_message(SLOW, vec![2u8], None);
    second.enqueued_ms = 1_060_000;
    tx.send(first).await.expect("first queued");
    tx.send(second).await.expect("second queued");

    // Two elements with different arrival times keep the queue from ever becoming
    // empty, as the consumer holds the first and peeks at the second.
    let first_taken = rx.recv().await.expect("first");
    assert_eq!(first_taken.payload, vec![1u8]);
    let mut pending = None;
    assert_eq!(
        peek_next_head(&mut rx, &mut pending),
        Some(1_060_000),
        "the head after the first pop is the second element"
    );
    assert_eq!(pending.as_ref().map(|m| m.payload.clone()), Some(vec![2u8]));

    // The queue is empty now, so there is nothing left to report, and the peeked
    // message remains pending instead of being lost.
    assert_eq!(peek_next_head(&mut rx, &mut pending), None);
    assert_eq!(
        pending.as_ref().map(|m| m.payload.clone()),
        Some(vec![2u8])
    );
}

/// An exhausted owner queue refuses a message before any per-destination work
/// begins and is counted separately from a drop that happens afterward, while the
/// shared loop continues routing other destinations.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_owner_queue_overflow_is_refused_before_processing() {
    let slow = p08_endpoint();
    let registry = DestinationRegistry::new();
    registry.add(SLOW, p08_hosted(Some(slow.clone()), None));
    let (fast_tx, mut fast_rx) = tokio::sync::mpsc::channel(APP_INBOX_DEPTH);
    registry.add(FAST, p08_hosted(None, Some(fast_tx)));
    let (tx, rx) = tokio::sync::mpsc::channel(APP_INBOX_DEPTH);
    let dispatcher = AppDispatcher::new(registry.clone())
    .with_limits(AppLimits {
        owner_items: 2,
        owner_bytes: usize::MAX,
        router_items: 4096,
        router_bytes: usize::MAX,
        owner_router_items: 4096,
        control_items: 0,
        control_max_bytes: 0,
    });
    let task = tokio::spawn(dispatcher.run(rx));

    let overflow_before = i2p_metrics::METRICS.app_rx_overflow.get();
    let held = slow.lock().await;
    // One message is held by the worker while it waits on the endpoint, two more fit in
    // its queue, and the remaining nine are refused.
    for _ in 0..12 {
        tx.send(p08_message(SLOW, syn_envelope(0x11), Some(*syn_peer(0x11).ident_hash())))
            .await
            .expect("message queued");
    }
    // The shared inbox is FIFO, so the marker is routed after all twelve messages.
    tx.send(p08_message(FAST, b"marker".to_vec(), None))
        .await
        .expect("marker queued");
    let marker = tokio::time::timeout(std::time::Duration::from_secs(5), fast_rx.recv())
        .await
        .expect("the dispatcher kept routing")
        .expect("FAST inbox open");
    assert_eq!(marker.payload, b"marker");
    assert!(
        i2p_metrics::METRICS.app_rx_overflow.get() >= overflow_before + 9,
        "refusals before processing are counted in `app_rx_overflow`"
    );
    drop(held);
    drop(tx);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), task).await;
}

/// Removing a hosted destination cancels only its own pending inbound work, and a
/// new registration under the same hash never sees its predecessor's messages.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn removal_cancels_only_that_destinations_pending_work() {
    let slow = p08_endpoint();
    let fast = p08_endpoint();
    let registry = DestinationRegistry::new();
    registry.add(SLOW, p08_hosted(Some(slow.clone()), None));
    registry.add(FAST, p08_hosted(Some(fast.clone()), None));
    let (tx, rx) = tokio::sync::mpsc::channel(APP_INBOX_DEPTH);
    let dispatcher = AppDispatcher::new(registry.clone());
    let task = tokio::spawn(dispatcher.run(rx));

    let held = slow.lock().await;
    for _ in 0..3 {
        tx.send(p08_message(SLOW, syn_envelope(0x11), Some(*syn_peer(0x11).ident_hash())))
            .await
            .expect("slow message queued");
    }
    // A different destination proves that the three messages have already been routed.
    tx.send(p08_message(FAST, syn_envelope(0x22), Some(*syn_peer(0x22).ident_hash())))
        .await
        .expect("fast message queued");
    assert!(
        wait_for_stream(&fast).await,
        "the other destination is served"
    );

    // Under the same hash a new session begins with an empty queue of its own.
    assert!(registry.remove(&SLOW).is_some(), "destination removed");
    let (new_tx, mut new_rx) = tokio::sync::mpsc::channel(APP_INBOX_DEPTH);
    registry.add(SLOW, p08_hosted(None, Some(new_tx)));
    tx.send(p08_message(SLOW, b"for the new owner".to_vec(), None))
        .await
        .expect("message for the new generation");
    let m = tokio::time::timeout(std::time::Duration::from_secs(5), new_rx.recv())
        .await
        .expect("the new generation is served")
        .expect("its inbox is open");
    assert_eq!(m.payload, b"for the new owner");

    // The worker finishes the message it already holds and then drops the rest of the
    // removed generation's queue.
    drop(held);
    let mut endpoint = slow.lock().await;
    let mut streams = 0;
    while endpoint.accept_incoming().is_some() {
        streams += 1;
    }
    assert!(
        streams <= 1,
        "only the in-flight message may be processed after removal, got {streams}"
    );
    drop(tx);
    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), task).await;
}

/// A second `SESSION CREATE` with the same keys is refused, and the refusal leaves
/// the live destination exactly as it was, with the same generation, context, and
/// datagram admission.
#[tokio::test]
async fn a_duplicate_registration_leaves_the_live_destination_untouched() {
    const LIVE: [u8; 32] = [0x71u8; 32];
    let registry = DestinationRegistry::new();
    let mut live = p08_hosted(Some(p08_endpoint()), None);
    live.name = Some("first".to_string());
    let live_ctx = Arc::clone(&live.ctx);
    registry
        .try_insert_new(LIVE, live)
        .expect("the hash was free");
    let (_, generation) = registry
        .get_with_generation(&LIVE)
        .expect("live destination");
    let admission = registry.datagram_sends(&LIVE).expect("admission");

    let mut duplicate = p08_hosted(None, None);
    duplicate.name = Some("second".to_string());
    assert_eq!(
        registry.try_insert_new(LIVE, duplicate),
        Err(DuplicateDest),
        "a hosted hash cannot be registered twice"
    );

    let (kept, kept_generation) = registry
        .get_with_generation(&LIVE)
        .expect("the live destination survives");
    assert_eq!(kept_generation, generation, "no new generation was handed out");
    assert_eq!(kept.name.as_deref(), Some("first"), "not replaced");
    assert!(Arc::ptr_eq(&kept.ctx, &live_ctx), "the same context");
    assert!(
        Arc::ptr_eq(
            &registry.datagram_sends(&LIVE).expect("admission"),
            &admission
        ),
        "the live admission was not replaced, so its pending sends keep running"
    );
    assert!(
        registry.take_app_removed().is_empty(),
        "nothing was removed or replaced"
    );
}

/// Affinity end to end: a destination that already has a good tunnel keeps it across
/// sends and loses it only when the tunnel stops being usable or when the pinned tunnel
/// is the one a retry specifically avoids.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn the_pinned_tunnel_is_reused_until_it_stops_being_usable() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Builds,
    );
    use crate::tunnel::{HopMeta, OutboundTunnel};

    fn established(id: u32, first_hop: [u8; 32], pool: PoolId) -> OutboundTunnel {
        let now = i2p_i2np::msg::now_ms();
        OutboundTunnel {
            id,
            pool,
            statuses: Vec::new(),
            created_ms: now,
            promoted_ms: Some(now),
            generation: crate::tunnel::next_tunnel_generation(),
            sent_msgs: 0,
            send_failed: 0,
            hop_onions: Vec::new(),
            record_hop_of: Vec::new(),
            hop_meta: vec![HopMeta {
                tunnel_id: 0x10,
                next_tunnel_id: 0,
                peer_key: first_hop,
                layer_key: [0u8; 32],
                layer_iv_key: [0u8; 32],
                version: "0.9.68".into(),
            }],
            layer_keys: Default::default(),
            short_keys: None,
        }
    }

    const POOL: PoolId = [0x77u8; 32];
    let ctx = {
        use i2p_core::identity::IdentityEx;
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pk, sk) = keys.router_identity();
        let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
        RouterContext::new(identity, keys, i2p_config::ConfigBuilder::default().build())
    };
    let tunnels = TunnelManager::new();
    tunnels
        .insert_established_outbound(established(10, [0xAAu8; 32], POOL))
        .await;
    tunnels
        .insert_established_outbound(established(20, [0xBBu8; 32], POOL))
        .await;

    // Nothing is pinned yet, so the first choice comes from a fresh round-robin pick.
    let (first, _) = pick_outbound_pinned(&ctx, &tunnels, &POOL, &[], None)
        .await
        .expect("a tunnel");
    // The caller pins that tunnel, and every later send reuses it without picking
    // again.
    for _ in 0..4 {
        let (again, _) = pick_outbound_pinned(&ctx, &tunnels, &POOL, &[], Some(first))
            .await
            .expect("the pinned tunnel");
        assert_eq!(again, first, "the pin must survive normal sends");
    }
    // A retry excluding the pinned tunnel is forced to choose another one.
    let (other, _) = pick_outbound_pinned(&ctx, &tunnels, &POOL, &[first], Some(first))
        .await
        .expect("another tunnel");
    assert_ne!(other, first, "a retry never returns to the failed tunnel");

    // The tunnel disappears, having expired or been removed, so the pin is useless and
    // a fresh pick takes over instead of failing the send.
    let pinned = first;
    {
        // The manager is rebuilt with only the other tunnel, so the pinned one is gone.
        let fresh = TunnelManager::new();
        fresh
            .insert_established_outbound(established(other, [0xBBu8; 32], POOL))
            .await;
        let (after, _) = pick_outbound_pinned(&ctx, &fresh, &POOL, &[], Some(pinned))
            .await
            .expect("a fresh pick replaces the dead pin");
        assert_eq!(after, other);
    }

    // The counters must reflect what happened: four reuses and one count for each
    // re-selection.
    let loss = tunnels.loss_snapshot().await;
    assert_eq!(loss.out_pin_reuse, 4, "four sends reused the pin");
    assert_eq!(
        loss.out_pin_reselect, 2,
        "the first pick, the excluded retry and the dead-pin pick all re-selected"
    );
}

/// A peer whose **SSU2 send queue** is backed up counts as backlogged even though
/// its session channel is empty, because the pump moved everything into that queue;
/// the tunnel behind it is passed over, the pin is dropped, and a fresh pick never
/// hands it back.
#[tokio::test]
async fn a_full_ssu2_send_queue_backlogs_the_peer_and_moves_the_pick() {
    use crate::tunnel::{HopMeta, OutboundTunnel};

    fn established(id: u32, first_hop: [u8; 32], pool: PoolId) -> OutboundTunnel {
        let now = i2p_i2np::msg::now_ms();
        OutboundTunnel {
            id,
            pool,
            statuses: Vec::new(),
            created_ms: now,
            promoted_ms: Some(now),
            generation: crate::tunnel::next_tunnel_generation(),
            sent_msgs: 0,
            send_failed: 0,
            hop_onions: Vec::new(),
            record_hop_of: Vec::new(),
            hop_meta: vec![HopMeta {
                tunnel_id: 0x10,
                next_tunnel_id: 0,
                peer_key: first_hop,
                layer_key: [0u8; 32],
                layer_iv_key: [0u8; 32],
                version: "0.9.68".into(),
            }],
            layer_keys: Default::default(),
            short_keys: None,
        }
    }

    const POOL: PoolId = [0x55u8; 32];
    const SLOW: [u8; 32] = [0xAAu8; 32];
    const FAST: [u8; 32] = [0xBBu8; 32];
    let ctx = {
        use i2p_core::identity::IdentityEx;
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pk, sk) = keys.router_identity();
        let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
        RouterContext::new(identity, keys, i2p_config::ConfigBuilder::default().build())
    };
    let tunnels = TunnelManager::new();
    tunnels.insert_established_outbound(established(10, SLOW, POOL)).await;
    tunnels.insert_established_outbound(established(20, FAST, POOL)).await;

    // Both first hops have an SSU2 session whose channel is empty.
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    sock.set_nonblocking(true).expect("nonblocking");
    let (spec, _events) = i2p_transport_ssu2::transport::SpecUdp::new(
        std::sync::Arc::new(tokio::net::UdpSocket::from_std(sock).expect("tokio socket")),
        x25519_dalek::StaticSecret::from([7u8; 32]),
        [8u8; 32],
        [9u8; 32],
        Vec::new(),
    );
    let mut channels = Vec::new();
    for (peer, conn) in [(SLOW, 0x51u64), (FAST, 0x52u64)] {
        let (tx, rx) = tokio::sync::mpsc::channel::<I2npOutbound>(64);
        channels.push(rx);
        ctx.register_session(peer, tx.clone()).await;
        ctx.set_backlog_probe(peer, &tx, spec.send_backlog(conn).await);
    }
    assert!(!ctx.is_backlogged(&SLOW).await);

    // SLOW stops acknowledging, so its SSU2 queue fills behind the empty channel.
    spec.inject_send_queue(0x51, 200, 1024).await;
    assert!(ctx.is_backlogged(&SLOW).await, "the SSU2 queue is visible");
    assert!(!ctx.is_backlogged(&FAST).await);

    // The pinned tunnel through SLOW is re-selected and never handed back.
    for _ in 0..4 {
        let (id, first) = pick_outbound_pinned(&ctx, &tunnels, &POOL, &[], Some(10))
            .await
            .expect("a tunnel");
        assert_eq!((id, first), (20, FAST), "the backlogged pin must be passed over");
    }
    // A fresh pick skips SLOW as well, whichever way the round robin points.
    for _ in 0..4 {
        let (id, _) = pick_outbound(&ctx, &tunnels, &POOL, &[])
            .await
            .expect("a tunnel");
        assert_eq!(id, 20);
    }
    // With everything backlogged, the caller still receives a tunnel rather than none.
    spec.inject_send_queue(0x52, 200, 1024).await;
    assert!(pick_outbound(&ctx, &tunnels, &POOL, &[]).await.is_some());

    // When a replacement session for SLOW appears, the old probe no longer speaks for
    // it, so the peer is judged by the new session alone.
    let (tx, _rx) = tokio::sync::mpsc::channel::<I2npOutbound>(64);
    ctx.register_session(SLOW, tx).await;
    assert!(!ctx.is_backlogged(&SLOW).await, "a stale probe is ignored");
    drop(channels);
}

/// Selection must carry **every** id already tried, not only the last one. With
/// three tunnels measured at 100, 500, and 1000 ms and the first two overloaded,
/// the old walk went 10 to 20 and back to 10, mistook the repeat for the end of the
/// pool, and returned the backlogged 10 as its reserve before the free 30 was ever
/// checked.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn pick_outbound_walks_past_every_overloaded_first_hop() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Builds,
    );
    use crate::tunnel::{HopMeta, OutboundTunnel};

    fn established(id: u32, first_hop: [u8; 32], pool: PoolId) -> OutboundTunnel {
        let now = i2p_i2np::msg::now_ms();
        OutboundTunnel {
            id,
            pool,
            statuses: Vec::new(),
            created_ms: now,
            promoted_ms: Some(now),
            generation: crate::tunnel::next_tunnel_generation(),
            sent_msgs: 0,
            send_failed: 0,
            hop_onions: Vec::new(),
            record_hop_of: Vec::new(),
            hop_meta: vec![HopMeta {
                tunnel_id: 0x10,
                next_tunnel_id: 0,
                peer_key: first_hop,
                layer_key: [0u8; 32],
                layer_iv_key: [0u8; 32],
                version: "0.9.68".into(),
            }],
            layer_keys: Default::default(),
            short_keys: None,
        }
    }

    const POOL: PoolId = [0x44u8; 32];
    const FAST: [u8; 32] = [0xAAu8; 32];
    const MID: [u8; 32] = [0xBBu8; 32];
    const FREE: [u8; 32] = [0xCCu8; 32];
    let ctx = {
        use i2p_core::identity::IdentityEx;
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pk, sk) = keys.router_identity();
        let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
        RouterContext::new(identity, keys, i2p_config::ConfigBuilder::default().build())
    };
    let tunnels = TunnelManager::new();
    for (id, peer, rtt_us) in [(10, FAST, 100_000), (20, MID, 500_000), (30, FREE, 1_000_000)]
    {
        tunnels
            .insert_established_outbound(established(id, peer, POOL))
            .await;
        tunnels.insert_test_quality(id, rtt_us).await;
    }

    // The two fast leaders hold an SSU2 session with an empty channel and a send queue
    // that stopped draining, while the third is idle.
    let sock = std::net::UdpSocket::bind("127.0.0.1:0").expect("bind");
    sock.set_nonblocking(true).expect("nonblocking");
    let (spec, _events) = i2p_transport_ssu2::transport::SpecUdp::new(
        std::sync::Arc::new(tokio::net::UdpSocket::from_std(sock).expect("tokio socket")),
        x25519_dalek::StaticSecret::from([7u8; 32]),
        [8u8; 32],
        [9u8; 32],
        Vec::new(),
    );
    let mut channels = Vec::new();
    for (peer, conn) in [(FAST, 0x61u64), (MID, 0x62u64), (FREE, 0x63u64)] {
        let (tx, rx) = tokio::sync::mpsc::channel::<I2npOutbound>(64);
        channels.push(rx);
        ctx.register_session(peer, tx.clone()).await;
        ctx.set_backlog_probe(peer, &tx, spec.send_backlog(conn).await);
    }
    spec.inject_send_queue(0x61, 200, 1024).await;
    spec.inject_send_queue(0x62, 200, 1024).await;
    assert!(ctx.is_backlogged(&FAST).await);
    assert!(ctx.is_backlogged(&MID).await);
    assert!(!ctx.is_backlogged(&FREE).await);

    // Ten fresh selections and ten more with the pin on the overloaded leader must all
    // reach the free tunnel.
    for _ in 0..10 {
        assert_eq!(
            pick_outbound(&ctx, &tunnels, &POOL, &[])
                .await
                .map(|(id, _)| id),
            Some(30),
            "an overloaded leader must not repeat before the free tunnel is checked"
        );
    }
    for _ in 0..10 {
        assert_eq!(
            pick_outbound_pinned(&ctx, &tunnels, &POOL, &[], Some(10))
                .await
                .map(|(id, _)| id),
            Some(30),
            "a backlogged pin is re-selected to the free tunnel"
        );
    }
    let loss = tunnels.loss_snapshot().await;
    assert_eq!(loss.out_pin_reuse, 0, "a backlogged pin is never a reuse");
    assert_eq!(
        loss.out_pin_reselect, 10,
        "each pinned selection that moved on is counted once"
    );

    // When every first hop is overloaded, the reserve is the first tunnel tried rather
    // than `None`, since a slow path beats no path.
    spec.inject_send_queue(0x63, 200, 1024).await;
    assert!(ctx.is_backlogged(&FREE).await);
    assert_eq!(
        pick_outbound(&ctx, &tunnels, &POOL, &[])
            .await
            .map(|(id, _)| id),
        Some(10),
        "the first checked tunnel is the fallback"
    );
    drop(channels);
}

/// A pin must belong to the destination's pool. `outbound_ready` used to look up
/// the id alone, so a stale or foreign binding was returned and the destination's
/// data could have ridden another pool's path.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn pick_outbound_pinned_rejects_a_foreign_pool_pin() {
    use crate::tunnel::{HopMeta, OutboundTunnel};

    fn established(id: u32, first_hop: [u8; 32], pool: PoolId) -> OutboundTunnel {
        let now = i2p_i2np::msg::now_ms();
        OutboundTunnel {
            id,
            pool,
            statuses: Vec::new(),
            created_ms: now,
            promoted_ms: Some(now),
            generation: crate::tunnel::next_tunnel_generation(),
            sent_msgs: 0,
            send_failed: 0,
            hop_onions: Vec::new(),
            record_hop_of: Vec::new(),
            hop_meta: vec![HopMeta {
                tunnel_id: 0x10,
                next_tunnel_id: 0,
                peer_key: first_hop,
                layer_key: [0u8; 32],
                layer_iv_key: [0u8; 32],
                version: "0.9.68".into(),
            }],
            layer_keys: Default::default(),
            short_keys: None,
        }
    }

    const POOL: PoolId = [0x71u8; 32];
    const OTHER: PoolId = [0x72u8; 32];
    const OWN_HOP: [u8; 32] = [0xAAu8; 32];
    const FOREIGN_HOP: [u8; 32] = [0xBBu8; 32];
    let ctx = {
        use i2p_core::identity::IdentityEx;
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pk, sk) = keys.router_identity();
        let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
        RouterContext::new(identity, keys, i2p_config::ConfigBuilder::default().build())
    };
    let tunnels = TunnelManager::new();
    tunnels
        .insert_established_outbound(established(10, OWN_HOP, POOL))
        .await;
    tunnels
        .insert_established_outbound(established(99, FOREIGN_HOP, OTHER))
        .await;
    // The foreign tunnel is the faster one, so only the pool check keeps it out of the
    // result.
    tunnels.insert_test_quality(10, 900_000).await;
    tunnels.insert_test_quality(99, 100_000).await;

    assert_eq!(
        tunnels.outbound_ready(99, &POOL).await,
        None,
        "a tunnel of another pool is not a valid pin"
    );
    assert_eq!(
        tunnels.outbound_ready(99, &OTHER).await,
        Some(FOREIGN_HOP),
        "its own pool still accepts it"
    );
    for _ in 0..4 {
        assert_eq!(
            pick_outbound_pinned(&ctx, &tunnels, &POOL, &[], Some(99))
                .await
                .map(|(id, _)| id),
            Some(10),
            "the foreign pin is rejected and the pool's own tunnel is picked"
        );
    }
}

/// Because a client lookup is privacy-sensitive, the `DatabaseLookup` it sends must
/// ask for its answer through **an inbound tunnel of its own pool**:
/// `DATABASE_LOOKUP_FLAG_REPLY_TUNNEL` is set, `reply_ident` is the tunnel gateway
/// and never the router hash, and a one-time ECIES reply key and tag travel in the
/// trailer.
#[test]
fn lookup_message_requests_an_encrypted_reply_through_our_tunnel() {
    use i2p_i2np::msg::{ReplyEncryption, DATABASE_LOOKUP_FLAG_ECIES_REPLY};

    let dest = [0x11u8; 32];
    let gateway = [0x22u8; 32];
    let own_hash = [0x44u8; 32];
    let excluded = vec![[0x33u8; 32]];
    let key = [0x55u8; 32];
    let tag = [0x66u8; 8];
    let msg = lease_set_lookup_message_with_reply_encrypted(
        &dest, &gateway, 0xDEAD_BEEF, &excluded, &key, &tag,
    );
    assert_eq!(msg.msg_type, I2npMessageType::DatabaseLookup);
    let dl = i2p_i2np::msg::DatabaseLookup::decode(&msg.payload).expect("decode lookup");
    assert_eq!(dl.key, dest);
    assert_eq!(dl.reply_ident, gateway, "reply goes to the tunnel gateway");
    assert_ne!(
        dl.reply_ident, own_hash,
        "DST-01: the router hash must never be the reply target"
    );
    assert_ne!(
        dl.flags & i2p_i2np::msg::DATABASE_LOOKUP_FLAG_REPLY_TUNNEL,
        0,
        "reply-tunnel flag must be set"
    );
    assert_ne!(dl.flags & DATABASE_LOOKUP_FLAG_ECIES_REPLY, 0);
    assert_eq!(
        dl.flags & 0x0C,
        0x04,
        "lookup type stays LEASESET (bits 2-3)"
    );
    assert_eq!(dl.reply_tunnel_id, 0xDEAD_BEEF);
    assert_eq!(dl.excluded_peers, excluded);
    assert_eq!(
        dl.reply,
        Some(ReplyEncryption::Ecies {
            key,
            tags: vec![tag]
        }),
        "the responder encrypts the answer with the one-time key"
    );
}

/// A lookup without an available inbound tunnel falls back to the plain direct-reply
/// form, because the router must still resolve names before its first tunnel exists.
#[test]
fn lookup_message_without_tunnel_asks_for_a_direct_reply() {
    let dest = [0x44u8; 32];
    let msg = lease_set_lookup_message(&dest, &[0x55u8; 32], &[]);
    let dl = i2p_i2np::msg::DatabaseLookup::decode(&msg.payload).expect("decode lookup");
    assert_eq!(dl.flags & i2p_i2np::msg::DATABASE_LOOKUP_FLAG_REPLY_TUNNEL, 0);
    assert_eq!(dl.key, dest);
}

/// A lease-set lookup that asks for a tunneled reply is ECIES-wrapped for an ECIES
/// floodfill, so the OBEP of our outbound tunnel sees neither the requested `.i2p`
/// hash nor the reply target, and the garlic unwraps to the same `DatabaseLookup`.
#[test]
fn lookup_request_is_garlic_wrapped_for_an_ecies_floodfill() {
    use i2p_i2np::msg::DATABASE_LOOKUP_FLAG_REPLY_TUNNEL;

    let (ff, ff_secret) = ecies_floodfill();
    let wrap_key = ecies_wrap_key(&ff).expect("an ECIES router is wrappable");
    let dest = [0x11u8; 32];
    let gateway = [0x22u8; 32];
    let lookup = lease_set_lookup_message_with_reply_encrypted(
        &dest,
        &gateway,
        0xDEAD_BEEF,
        &[],
        &[0x77u8; 32],
        &[0x88u8; 8],
    );
    assert!(lookup_asks_for_reply_tunnel(&lookup));
    assert!(
        !lookup_asks_for_reply_tunnel(&lease_set_lookup_message(&dest, &[0x55u8; 32], &[])),
        "a direct-reply lookup is not wrapped: the floodfill could not answer"
    );

    let frame = wrap_router_garlic_frame(&wrap_key, &lookup, 0x77);
    assert_eq!(frame.msg_type, I2npMessageType::Garlic);

    let cloves = i2p_i2np::garlic::unwrap_router_garlic_all(&ff_secret, &frame.payload);
    let clove = cloves
        .into_iter()
        .find(|c| c.msg_type == I2npMessageType::DatabaseLookup as u8)
        .expect("the DatabaseLookup clove is inside the garlic");
    let decoded = DatabaseLookup::decode(&clove.payload).expect("lookup decodes");
    assert_eq!(decoded.key, dest);
    assert_eq!(decoded.reply_ident, gateway);
    assert_eq!(decoded.reply_tunnel_id, 0xDEAD_BEEF);
    assert_ne!(
        decoded.flags & DATABASE_LOOKUP_FLAG_REPLY_TUNNEL,
        0,
        "the reply-tunnel flag survives the wrap"
    );
}

/// A client lookup without **both** pool tunnels is deferred, never answered
/// directly and never sent over the transport. Without an inbound tunnel there is
/// nowhere to receive the answer, and without an outbound one the request would
/// have to leave from the router's own identity.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn a_client_lookup_is_deferred_without_both_pool_tunnels() {
    use crate::tunnel::InboundTunnelState;

    let (ff, _ff_secret) = ecies_floodfill();
    let ff_key = *ff.identity.ident_hash();
    let netdb = NetDb::new();
    netdb.insert(crate::test_support::seal(ff)).await;
    let ctx = {
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pk, sk) = keys.router_identity();
        let identity = i2p_core::IdentityEx::new_ed25519_x25519(&pk, &sk);
        RouterContext::new(identity, keys, i2p_config::ConfigBuilder::default().build())
    };
    // Any direct send would land here, and nothing may do so.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<I2npOutbound>(8);
    ctx.register_session(ff_key, tx).await;
    let pool: PoolId = [0x66u8; 32];

    // With only an outbound tunnel, the answer has nowhere to arrive.
    let tunnels = TunnelManager::new();
    tunnels
        .insert_established_outbound(plain_tunnel(11, pool, [0xA1u8; 32]))
        .await;
    assert_eq!(
        request_lease_set_now(&ctx, &tunnels, &netdb, &[0x11u8; 32], Some(&pool)).await,
        0,
        "no inbound tunnel of the pool: the step is deferred"
    );

    // With only an inbound tunnel, the request would have to leave from this
    // router's own identity, which is exactly what forbids.
    let tunnels = TunnelManager::new();
    let now_ms = i2p_i2np::msg::now_ms();
    tunnels
        .insert_established_inbound(InboundTunnelState {
            build_id: 21,
            pool,
            gateway_ident: [0xA2u8; 32],
            gateway_tunnel_id: 0x0021,
            endpoint_tunnel_id: 0x8021,
            hops: Vec::new(),
            layer_keys: Default::default(),
            created_ms: now_ms,
            promoted_ms: Some(now_ms),
            generation: crate::tunnel::next_tunnel_generation(),
            received_bytes: 0,
            received_msgs: 0,
            delivered_msgs: 0,
        })
        .await;
    assert_eq!(
        request_lease_set_now(&ctx, &tunnels, &netdb, &[0x12u8; 32], Some(&pool)).await,
        0,
        "no outbound tunnel of the pool: the request is not sent at all"
    );
    assert!(
        rx.try_recv().is_err(),
        "a deferred client lookup must not reach the floodfill directly"
    );
}

/// Even with both tunnels present, the private send refuses a floodfill that has no
/// ECIES key, since the request could only be made in the clear, and refuses a pool
/// without a usable outbound tunnel, since no fallback exists.
#[tokio::test]
async fn a_client_lookup_refuses_to_leave_without_its_own_tunnel() {
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = i2p_core::IdentityEx::new_ed25519_x25519(&pk, &sk);
    let ctx = RouterContext::new(identity, keys, i2p_config::ConfigBuilder::default().build());
    let tunnels = TunnelManager::new();
    let pool: PoolId = [0x22u8; 32];
    let lookup = lease_set_lookup_message_with_reply_encrypted(
        &[0x11u8; 32],
        &[0x33u8; 32],
        7,
        &[],
        &[0x44u8; 32],
        &[0x55u8; 8],
    );
    assert!(
        send_private_leaseset_lookup(&ctx, &tunnels, &pool, &[0x66u8; 32], None, &lookup)
            .await
            .is_err(),
        "a floodfill without an ECIES key cannot receive a private lookup"
    );
    assert!(
        send_private_leaseset_lookup(
            &ctx,
            &tunnels,
            &pool,
            &[0x66u8; 32],
            Some([0x77u8; 32]),
            &lookup,
        )
        .await
        .is_err(),
        "a pool without an outbound tunnel defers the lookup"
    );
}

/// Lease end dates are anchored to the tunnel's **creation** time, one minute
/// before the tunnel itself expires, so a live tunnel's lease stays byte-stable
/// across publications and matches the peer's own accounting.
///
/// The end-to-end link with the tunnel-side anchor and its publication filter is
/// exercised by `tunnel::tests::inbound_leases_use_the_creation_time_base`.
#[test]
fn lease_end_anchored_to_tunnel_creation_time() {
    assert_eq!(lease_end_secs(1_800_000_000), 1_800_000_600);
    // The calculation saturates instead of wrapping for absurd inputs.
    assert_eq!(lease_end_secs(0), 600);
    assert_eq!(lease_end_secs(u64::MAX), u32::MAX);
}

/// A client pool with no usable outbound tunnel returns `None` even when a healthy
/// exploratory tunnel exists, because the old fallback sent client data over the
/// router's own pool, including one-hop bootstrap tunnels, which links the
/// destination to the router.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn pick_outbound_any_never_uses_the_exploratory_tunnel() {
    use crate::tunnel::{HopMeta, OutboundTunnel};

    const OWN: PoolId = [0x77u8; 32];
    const OTHER: PoolId = [0x88u8; 32];

    fn tunnel(id: u32, pool: PoolId, created_ms: u64, first_hop: [u8; 32]) -> OutboundTunnel {
        OutboundTunnel {
            id,
            pool,
            statuses: Vec::new(),
            created_ms,
            promoted_ms: Some(created_ms),
            generation: crate::tunnel::next_tunnel_generation(),
            sent_msgs: 0,
            send_failed: 0,
            hop_onions: Vec::new(),
            record_hop_of: Vec::new(),
            hop_meta: vec![HopMeta {
                tunnel_id: 1,
                next_tunnel_id: 2,
                peer_key: first_hop,
                layer_key: [0u8; 32],
                layer_iv_key: [0u8; 32],
                version: "0.9.68".into(),
            }],
            layer_keys: Default::default(),
            short_keys: None,
        }
    }

    let now = i2p_i2np::msg::now_ms();
    // Once creation plus 600 s has passed, the tunnel sits in `eTunnelStateExpiring`
    // and is never used for new traffic, even though its record remains listed.
    let expiring = now.saturating_sub(620_000);
    let tunnels = TunnelManager::new();
    tunnels
        .insert_established_outbound(tunnel(10, OWN, expiring, [0xAAu8; 32]))
        .await;
    tunnels
        .insert_established_outbound(tunnel(20, OWN, expiring, [0xBBu8; 32]))
        .await;
    tunnels
        .insert_established_outbound(tunnel(30, OTHER, now, [0xCCu8; 32]))
        .await;

    assert_eq!(
        tunnels.established_counts(Some(&OWN)).await.0,
        2,
        "the raw count still sees two records"
    );
    assert_eq!(
        tunnels.usable_counts(Some(&OWN)).await.0,
        0,
        "neither of them can carry a message"
    );
    assert!(
        pick_outbound_any(&tunnels, &OWN, &[]).await.is_none(),
        "the healthy exploratory tunnel (30) must not serve client data"
    );
}

/// A client pool with no usable outbound tunnel must borrow neither from a sibling
/// client pool, since two unrelated destinations behind one OBEP are trivially
/// linkable, nor from the router's exploratory pool, which carries the router
/// identity.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn pick_outbound_never_borrows_another_client_pools_tunnel() {
    use crate::tunnel::{HopMeta, OutboundTunnel};

    const POOL_A: PoolId = [0x51u8; 32];
    const POOL_B: PoolId = [0x52u8; 32];

    fn tunnel(id: u32, pool: PoolId, first_hop: [u8; 32]) -> OutboundTunnel {
        let now = i2p_i2np::msg::now_ms();
        OutboundTunnel {
            id,
            pool,
            statuses: Vec::new(),
            created_ms: now,
            promoted_ms: Some(now),
            generation: crate::tunnel::next_tunnel_generation(),
            sent_msgs: 0,
            send_failed: 0,
            hop_onions: Vec::new(),
            record_hop_of: Vec::new(),
            hop_meta: vec![HopMeta {
                tunnel_id: 1,
                next_tunnel_id: 2,
                peer_key: first_hop,
                layer_key: [0u8; 32],
                layer_iv_key: [0u8; 32],
                version: "0.9.68".into(),
            }],
            layer_keys: Default::default(),
            short_keys: None,
        }
    }

    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = i2p_core::IdentityEx::new_ed25519_x25519(&pk, &sk);
    let ctx = RouterContext::new(identity, keys, i2p_config::ConfigBuilder::default().build());
    // The router pool is derived from the context identity, as `pick_outbound` does.
    let router_pool: PoolId = *ctx.identity().ident_hash();
    let tunnels = TunnelManager::new();
    tunnels
        .insert_established_outbound(tunnel(10, POOL_B, [0xBBu8; 32]))
        .await;
    tunnels
        .insert_established_outbound(tunnel(11, POOL_B, [0xBCu8; 32]))
        .await;

    assert_eq!(
        pick_outbound(&ctx, &tunnels, &POOL_A, &[]).await,
        None,
        "pool_b's tunnels are not a reserve for pool_a"
    );

    tunnels
        .insert_established_outbound(tunnel(20, router_pool, [0xCCu8; 32]))
        .await;
    assert_eq!(
        pick_outbound(&ctx, &tunnels, &POOL_A, &[]).await,
        None,
        "the exploratory pool is not a reserve for client data either (TUN-03)"
    );
}

/// While the destination's pool has at least one healthy outbound tunnel, that
/// tunnel is used every time, and the old even coin flip against a foreign tunnel
/// is gone.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn own_pool_tunnel_always_wins_over_the_exploratory_pool() {
    use crate::tunnel::{HopMeta, OutboundTunnel};
    use i2p_core::identity::IdentityEx;

    const OWN: PoolId = [0x61u8; 32];
    const ROUTER_POOL: PoolId = [0x62u8; 32];

    fn tunnel(id: u32, pool: PoolId, first_hop: [u8; 32]) -> OutboundTunnel {
        let now = i2p_i2np::msg::now_ms();
        OutboundTunnel {
            id,
            pool,
            statuses: Vec::new(),
            created_ms: now,
            promoted_ms: Some(now),
            generation: crate::tunnel::next_tunnel_generation(),
            sent_msgs: 0,
            send_failed: 0,
            hop_onions: Vec::new(),
            record_hop_of: Vec::new(),
            hop_meta: vec![HopMeta {
                tunnel_id: 1,
                next_tunnel_id: 2,
                peer_key: first_hop,
                layer_key: [0u8; 32],
                layer_iv_key: [0u8; 32],
                version: "0.9.68".into(),
            }],
            layer_keys: Default::default(),
            short_keys: None,
        }
    }

    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
    let ctx = RouterContext::new(identity, keys, i2p_config::ConfigBuilder::default().build());
    let tunnels = TunnelManager::new();
    tunnels
        .insert_established_outbound(tunnel(10, OWN, [0xAAu8; 32]))
        .await;
    tunnels
        .insert_established_outbound(tunnel(20, ROUTER_POOL, [0xBBu8; 32]))
        .await;
    tunnels
        .insert_established_outbound(tunnel(21, ROUTER_POOL, [0xBCu8; 32]))
        .await;

    for _ in 0..10 {
        assert_eq!(
            pick_outbound(&ctx, &tunnels, &OWN, &[])
                .await
                .map(|(id, _)| id),
            Some(10),
            "the pool's own tunnel must always take precedence"
        );
    }
}

/// This helper builds an ECIES floodfill `RouterInfo` together with the static secret
/// that decrypts router garlic addressed to it.
fn ecies_floodfill() -> (
    i2p_core::router_info::RouterInfo,
    x25519_dalek::StaticSecret,
) {
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let mut ri = i2p_core::router_info::RouterInfo::with_ntcp2_version(
        identity,
        "198.51.100.7".into(),
        12345,
        i2p_core::i2p_base64::encode([1u8; 32]),
        i2p_core::i2p_base64::encode([2u8; 32]),
        2,
    );
    ri.properties.insert("caps".into(), "fL".into());
    // Because `with_ntcp2_version` does not publish a TEST-NET host, the fixture
    // forces one directly, making it a directly dialable floodfill.
    ri.addresses[0]
        .options
        .insert("host".into(), "198.51.100.7".into());
    ri.addresses[0]
        .options
        .insert("port".into(), "12345".into());
    crate::test_support::sign(&mut ri, &keys.ed25519_signing);
    (ri, keys.x25519_secret)
}

/// A pool with an inbound reply tunnel but **no** outbound tunnel must defer
/// publication: nothing may travel over a direct transport session to the
/// floodfill, since that would reveal this router's IP and `RouterIdentity` behind
/// the destination.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn publication_defers_without_a_pool_outbound_tunnel() {
    use crate::tunnel::InboundTunnelState;
    use i2p_client::destination::DestinationContext;
    use i2p_core::destination::LocalDestination;
    use i2p_core::identity::IdentityEx;
    use i2p_core::ls2::Lease2;

    let (ff, _ff_secret) = ecies_floodfill();
    let ff_key = *ff.identity.ident_hash();
    let netdb = NetDb::new();
    netdb.insert(crate::test_support::seal(ff)).await;

    let router_ctx = {
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pk, sk) = keys.router_identity();
        let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
        RouterContext::new(identity, keys, i2p_config::ConfigBuilder::default().build())
    };
    // A live session channel to the floodfill is open, and a direct publication would
    // land here.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<I2npOutbound>(8);
    router_ctx.register_session(ff_key, tx).await;

    let now = now_secs();
    let mut dcx = DestinationContext::new(LocalDestination::generate());
    let dest_hash = *dcx.ident_hash();
    assert!(dcx.update_our_live_leases(
        &[Lease2::new([0x77u8; 32], 7, (now + 600) as u32)],
        now
    ));
    let destination: SharedDestination = Arc::new(Mutex::new(dcx));

    let tunnels = TunnelManager::new();
    let now_ms = i2p_i2np::msg::now_ms();
    tunnels
        .insert_established_inbound(InboundTunnelState {
            build_id: 30,
            pool: dest_hash,
            gateway_ident: [0x33u8; 32],
            gateway_tunnel_id: 0x0030,
            endpoint_tunnel_id: 0x8030,
            hops: Vec::new(),
            layer_keys: Default::default(),
            created_ms: now_ms,
            promoted_ms: Some(now_ms),
            generation: crate::tunnel::next_tunnel_generation(),
            received_bytes: 0,
            received_msgs: 0,
            delivered_msgs: 0,
        })
        .await;

    let published =
        update_and_publish_leases(&router_ctx, &netdb, &tunnels, &destination, &dest_hash, None, true)
            .await
            .expect("publication runs");
    assert!(!published, "publication must be deferred");
    assert_eq!(
        destination.lock().await.leases.published_secs(),
        None,
        "a deferred publication resets the record so the next tick retries"
    );
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), rx.recv())
            .await
            .is_err(),
        "nothing may be sent over a direct session to the floodfill"
    );
}

/// The published store is wrapped in a one-time router garlic for an ECIES
/// floodfill, and the inner `DatabaseStore` confirms through the pool's own inbound
/// gateway rather than through our router hash.
#[tokio::test]
async fn publication_store_is_garlic_wrapped_and_replies_through_the_pool() {
    let (ff, ff_secret) = ecies_floodfill();
    let dest_hash = [0x11u8; 32];
    let gw_hash = [0x44u8; 32];
    let gw_tid = 0xABCD_1234u32;
    let token = 0x0BAD_F00Du32;
    let store = lease_set_store_message_with_reply(dest_hash, vec![0xAAu8; 500], gw_hash, gw_tid, token);

    let frame = leaseset_store_frame(&ff, &store, 0x55);
    assert_eq!(
        frame.msg_type,
        I2npMessageType::Garlic,
        "an ECIES floodfill receives the store as router garlic"
    );

    let cloves = i2p_i2np::garlic::unwrap_router_garlic_all(&ff_secret, &frame.payload);
    let clove = cloves
        .into_iter()
        .find(|c| c.msg_type == I2npMessageType::DatabaseStore as u8)
        .expect("the DatabaseStore clove is inside the garlic");
    let decoded = DatabaseStore::decode(&clove.payload).expect("store decodes");
    assert_eq!(decoded.key, dest_hash);
    assert_eq!(decoded.reply_tunnel_id, gw_tid);
    assert_ne!(decoded.reply_tunnel_id, 0);
    assert_eq!(decoded.reply_ident, gw_hash);
    assert_eq!(decoded.reply_token, token);
}

/// A non-publishing destination, marked by `dontPublishLeaseSet` as the ephemeral
/// browser-proxy identity is, refreshes its live set in memory but never sends a
/// store to any floodfill.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn non_publishing_destination_refreshes_locally_only() {
    use crate::tunnel::InboundTunnelState;
    use i2p_client::destination::DestinationContext;
    use i2p_core::destination::LocalDestination;
    use i2p_core::identity::IdentityEx;
    use i2p_core::ls2::Lease2;

    let (ff, _ff_secret) = ecies_floodfill();
    let ff_key = *ff.identity.ident_hash();
    let netdb = NetDb::new();
    netdb.insert(crate::test_support::seal(ff)).await;

    let router_ctx = {
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pk, sk) = keys.router_identity();
        let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
        RouterContext::new(identity, keys, i2p_config::ConfigBuilder::default().build())
    };
    let (tx, mut rx) = tokio::sync::mpsc::channel::<I2npOutbound>(8);
    router_ctx.register_session(ff_key, tx).await;

    let now = now_secs();
    let mut dcx = DestinationContext::new(LocalDestination::generate());
    let dest_hash = *dcx.ident_hash();
    // A stale lease from a tunnel that no longer exists must be replaced by the
    // maintenance pass with the pool's live one.
    assert!(dcx.update_our_live_leases(
        &[Lease2::new([0x77u8; 32], 7, (now + 600) as u32)],
        now
    ));
    let destination: SharedDestination = Arc::new(Mutex::new(dcx));

    let tunnels = TunnelManager::new();
    let now_ms = i2p_i2np::msg::now_ms();
    tunnels
        .insert_established_inbound(InboundTunnelState {
            build_id: 30,
            pool: dest_hash,
            gateway_ident: [0x33u8; 32],
            gateway_tunnel_id: 0x0030,
            endpoint_tunnel_id: 0x8030,
            hops: Vec::new(),
            layer_keys: Default::default(),
            created_ms: now_ms,
            promoted_ms: Some(now_ms),
            generation: crate::tunnel::next_tunnel_generation(),
            received_bytes: 0,
            received_msgs: 0,
            delivered_msgs: 0,
        })
        .await;
    let published = update_and_publish_leases(
        &router_ctx,
        &netdb,
        &tunnels,
        &destination,
        &dest_hash,
        None,
        false,
    )
    .await
    .expect("local refresh runs");
    assert!(!published, "nothing is published anywhere");
    {
        let dcx = destination.lock().await;
        assert_eq!(
            dcx.leases.published_secs(),
            None,
            "no publication was recorded"
        );
        let current = dcx
            .current_lease_set()
            .expect("the attachable set is built in memory");
        let parsed = LeaseSet2::parse_and_verify(current).expect("signed and valid");
        assert_eq!(
            parsed.leases.len(),
            1,
            "the stale lease is replaced by the live one"
        );
        assert_eq!(parsed.leases[0].gateway, [0x33u8; 32]);
        assert_eq!(parsed.leases[0].tunnel_id, 0x0030);
    }
    // The local rendezvous still works, since a second hosted destination can resolve
    // this one from the NetDB.
    let stored = netdb.get_leaseset(&dest_hash).await;
    assert!(stored.is_some(), "the set is registered for local routing");
    assert!(
        tokio::time::timeout(std::time::Duration::from_millis(50), rx.recv())
            .await
            .is_err(),
        "no store may leave the router"
    );
}

/// The reply-tunnel choice for the responder-to-gateway leg favors a floodfill
/// gateway, because every router can route a `TunnelGateway` to it; absent one, the
/// newest tunnel is used, and a zero tunnel id is never picked because it cannot be
/// addressed.
#[test]
fn reply_lease_prefers_a_floodfill_gateway() {
    let plain_old = ([0xA1u8; 32], 11u32, 100u64);
    let plain_new = ([0xA2u8; 32], 22u32, 300u64);
    let ff_older = ([0xB1u8; 32], 33u32, 200u64);
    let ff_newest = ([0xB2u8; 32], 44u32, 400u64);

    // A floodfill wins even when an older or newer plain tunnel exists.
    assert_eq!(
        pick_reply_lease(
            vec![plain_old, plain_new, ff_older, ff_newest],
            |g| g == &[0xB1u8; 32] || g == &[0xB2u8; 32],
        ),
        Some(([0xB2u8; 32], 44)),
        "newest floodfill gateway"
    );

    // With no floodfill at all, the newest tunnel is used.
    assert_eq!(
        pick_reply_lease(vec![plain_old, plain_new], |_| false),
        Some(([0xA2u8; 32], 22))
    );

    // A tunnel with id zero is never advertised as a reply target.
    assert_eq!(
        pick_reply_lease(vec![([0xC1u8; 32], 0u32, 999u64), plain_old], |_| false),
        Some(([0xA1u8; 32], 11))
    );
    assert_eq!(pick_reply_lease(vec![], |_| true), None);
}

#[test]
fn classification() {
    // A framed ratchet message of NS size is classified as destination garlic.
    assert!(is_destination_garlic(&wrap_ratchet_message(&[0u8; 96])));
    // The minimum size is an Existing Session message, a tag plus an empty ciphertext.
    assert!(is_destination_garlic(&wrap_ratchet_message(&[0u8; 24])));
    // A message of 23 bytes is too short for any ratchet message.
    assert!(!is_destination_garlic(&wrap_ratchet_message(&[0u8; 23])));
    // A payload that is not framed at all, such as a router Noise-N garlic beginning
    // with `[len][epk]` without strict framing, must not classify as destination
    // garlic.
    assert!(!is_destination_garlic(&[]));
    assert!(!is_destination_garlic(&[0xAB; 200]));
    // Framing followed by trailing garbage is not a valid ratchet message.
    let mut bad = wrap_ratchet_message(&[0u8; 96]);
    bad.push(0);
    assert!(!is_destination_garlic(&bad));
}

/// The dynamic registry tracks additions and removals, since SAM sessions register at
/// runtime and must be visible to every registry-driven service.
#[tokio::test]
async fn destination_registry_add_get_remove() {
    use i2p_client::destination::DestinationContext;
    use i2p_core::destination::LocalDestination;

    let reg = DestinationRegistry::new();
    let local = LocalDestination::generate();
    let hash = *local.ident_hash();
    let ctx = Arc::new(Mutex::new(DestinationContext::new(local)));
    assert!(reg.get(&hash).is_none());
    assert_eq!(reg.entries().len(), 0);

    reg.add(
        hash,
        HostedDestination {
            name: Some("test".to_string()),
            ctx: ctx.clone(),
            streaming: None,
            app: None,
            datagram: None,
            i2cp_out: None,
            publish_leaseset: true,
        },
    );
    assert_eq!(reg.entries().len(), 1);
    assert!(reg.get(&hash).is_some());
    assert_eq!(reg.contexts().len(), 1);

    let removed = reg.remove(&hash).expect("entry removed");
    assert!(removed.streaming.is_none());
    assert_eq!(reg.entries().len(), 0);
    assert!(reg.get(&hash).is_none());
}

/// This test follows the full inbound path, where a `DataMessage` clove from a real
/// ECIES session reaches the app inbox and its attached lease set is stored in the
/// NetDB.
#[tokio::test]
async fn data_message_clove_routes_to_app_inbox_and_stores_ls() {
    use i2p_client::destination::DestinationContext;
    use i2p_core::destination::LocalDestination;
    use i2p_core::ls2::Lease2;
    use i2p_crypto::ratchet_manager::IncomingKind;
    use i2p_i2np::garlic::{build_ecies_clove_body, EciesDelivery};

    // The real clock is used because the NetDB rejects lease sets published from the
    // future, so a fixed far-future timestamp would not be stored.
    let now = crate::dest::now_secs();
    let netdb = NetDb::new();

    // Bob hosts a destination and Alice dials him.
    let bob_local = LocalDestination::generate();
    let bob_hash = *bob_local.ident_hash();
    let mut bob = DestinationContext::new(bob_local);
    assert!(bob.update_our_leases(&[Lease2::new([0x99u8; 32], 1, (now + 600) as u32)], now));
    let bob_ls2 = bob.publish_lease_set(now).unwrap().unwrap();
    let bob = Arc::new(Mutex::new(bob));

    let mut alice = DestinationContext::new(LocalDestination::generate());
    let alice_hash = *alice.ident_hash();
    assert!(alice.update_our_leases(&[Lease2::new([0x66u8; 32], 2, (now + 600) as u32)], now));
    let alice_ls2 = alice.publish_lease_set(now).unwrap().unwrap();
    assert!(
        !alice_ls2.is_empty(),
        "our lease set is attached to the New Session for replies"
    );
    alice.update_remote_leaseset(&bob_ls2, now).unwrap();

    // Alice sends Bob a New Session carrying a `DataMessage` clove, and her lease set
    // is attached automatically.
    let clove = PayloadBlock::GarlicClove(build_ecies_clove_body(
        &EciesDelivery::Local,
        I2npMessageType::DataMessage as u8,
        42,
        (now + 60) as u32,
        b"payload",
    ));
    let plan = alice.plan_outgoing(&bob_hash, &[clove], now).unwrap();

    let (tx, mut rx) = tokio::sync::mpsc::channel(APP_INBOX_DEPTH);
    let incoming = handle_inbound_garlic(&netdb, &bob, &plan.garlic_payload, Some(&tx))
        .await
        .unwrap()
        .expect("destination garlic");
    assert_eq!(incoming.kind, IncomingKind::NewSession);

    // The `DataMessage` clove reaches the app inbox addressed to the peer's destination
    // hash through the reverse index from her lease set.
    let message = rx.recv().await.expect("app message");
    assert_eq!(message.msg_type, I2npMessageType::DataMessage as u8);
    assert_eq!(message.msg_id, 42);
    assert_eq!(message.payload, b"payload");
    assert_eq!(message.peer, Some(alice.local.encryption_public()));
    assert_eq!(message.peer_dest, Some(alice_hash));

    // Alice's attached lease set has been stored in the NetDB.
    let stored = netdb.get_leaseset(&alice_hash).await;
    let (store_type, value) = stored.expect("lease set stored");
    assert_eq!(store_type, STORE_TYPE_STANDARD_LEASESET2);
    let parsed = i2p_core::ls2::LeaseSet2::parse_and_verify(&value).unwrap();
    assert_eq!(parsed.destination.ident_hash(), &alice_hash);

    // Payloads that are not destination garlic still fall through to router handling.
    assert!(handle_inbound_garlic(&netdb, &bob, &[0u8; 50], Some(&tx))
        .await
        .unwrap()
        .is_none());
}

/// A hosted destination's lease set must be resolvable from inside the router:
/// registration puts it into the local NetDB and a second hosted destination adopts it
/// from there. This is the SOCKS or HTTP proxy path to a built-in server, which used to
/// fail with `lease set unknown` forever because the `DatabaseStore` we publish never
/// comes back to us.
#[tokio::test]
async fn hosted_lease_set_is_registered_in_local_netdb() {
    use i2p_client::destination::DestinationContext;
    use i2p_core::destination::LocalDestination;
    use i2p_core::ls2::Lease2;

    let now = crate::dest::now_secs();
    let netdb = NetDb::new();

    // On the server side a hosted destination holds one live lease.
    let mut server = DestinationContext::new(LocalDestination::generate());
    let server_hash = *server.ident_hash();
    assert!(server.update_our_leases(&[Lease2::new([0x77u8; 32], 7, (now + 600) as u32)], now));
    let server_ls2 = server.publish_lease_set(now).unwrap().unwrap();

    // Before registration nothing routes a peer hash to a local destination, which is
    // the state every local stream used to hit.
    assert!(netdb.get_leaseset(&server_hash).await.is_none());

    register_local_lease_set(&netdb, &server_hash, &server_ls2, true).await;

    let (store_type, value) = netdb
        .get_leaseset(&server_hash)
        .await
        .expect("hosted lease set registered locally");
    assert_eq!(store_type, STORE_TYPE_STANDARD_LEASESET2);

    // The proxy side resolves the lease set from the NetDB and receives a usable lease.
    let mut client = DestinationContext::new(LocalDestination::generate());
    client
        .update_remote_leaseset(&value, now)
        .expect("peer lease set verifies");
    let remote = client
        .remote_leaseset(&server_hash)
        .expect("resolved from the local NetDB");
    assert!(has_valid_lease(remote, now));
}

#[test]
fn lease_set_messages_have_expected_wire_format() {
    let dest_hash = [0x11u8; 32];
    let own_hash = [0x22u8; 32];
    let ls2 = vec![0xAAu8; 500];

    let store = lease_set_store_message_with_reply(dest_hash, ls2.clone(), own_hash, 0x0102, 77);
    assert_eq!(store.msg_type, I2npMessageType::DatabaseStore);
    let decoded = DatabaseStore::decode(&store.payload).unwrap();
    assert_eq!(decoded.key, dest_hash);
    assert_eq!(decoded.store_type, STORE_TYPE_STANDARD_LEASESET2);
    assert_eq!(decoded.value, ls2);
    assert_eq!(decoded.reply_ident, own_hash, "reply target is the gateway");
    assert_eq!(decoded.reply_tunnel_id, 0x0102);
    assert_eq!(decoded.reply_token, 77);

    let lookup = lease_set_lookup_message(&dest_hash, &own_hash, &[]);
    assert_eq!(lookup.msg_type, I2npMessageType::DatabaseLookup);
    let decoded = DatabaseLookup::decode(&lookup.payload).unwrap();
    assert_eq!(decoded.key, dest_hash);
    assert_eq!(decoded.reply_ident, own_hash);
    assert_eq!(decoded.flags, 0x04);
}

/// This test drives a publication-time ELS2 build and client-side resolution round
/// trip, checking that the store hash matches, the inner destination is the real one,
/// and the lease survives.
#[tokio::test]
async fn encrypted_lease_set_build_and_resolve_round_trip() {
    use i2p_core::destination::LocalDestination;

    let dcx = DestinationContext::new(LocalDestination::generate());
    // The fixed publication date of 2027-01-01 keeps the blinding stable across the
    // test.
    let now = 1_798_761_600u64;
    let leases = [Lease2::new([0x77u8; 32], 9, (now + 400) as u32)];
    let inner = dcx.local.build_ls2(&leases, now as u32, 600).unwrap();
    let (store_hash, els2) = build_els2(&dcx, &inner, 600, &Els2AuthKeys::None, now).unwrap();

    let key = BlindedPublicKey::from_identity(&dcx.local.identity, false).unwrap();
    assert_eq!(store_hash, key.store_hash(&date_string(now)).unwrap());
    match crate::b33::decrypt_els2_value(&key, &els2, now + 10, None).expect("resolves") {
        crate::b33::DecryptedEls2::Standard(hash, resolved) => {
            assert_eq!(hash, *dcx.local.ident_hash());
            let ls2 = i2p_core::ls2::LeaseSet2::parse_and_verify_at(&resolved, now).unwrap();
            assert_eq!(ls2.leases.len(), 1);
            assert_eq!(ls2.leases[0].tunnel_id, 9);
        }
        other => panic!("expected a standard inner, got {other:?}"),
    }
}

/// Authorized publications using DH or PSK resolve only when the right key is supplied.
#[tokio::test]
async fn encrypted_lease_set_client_auth_round_trip() {
    use i2p_core::destination::LocalDestination;

    let dcx = DestinationContext::new(LocalDestination::generate());
    let now = 1_798_761_600u64;
    let inner = dcx
        .local
        .build_ls2(
            &[Lease2::new([0x78u8; 32], 3, (now + 400) as u32)],
            now as u32,
            600,
        )
        .unwrap();

    // For DH authorization, the authorized client's private key decrypts while other
    // keys do not.
    let client = x25519_dalek::StaticSecret::random();
    let client_pub = x25519_dalek::PublicKey::from(&client).to_bytes();
    let auth = Els2AuthKeys::Dh(vec![client_pub]);
    assert!(auth.needs_auth());
    let (_, els2) = build_els2(&dcx, &inner, 600, &auth, now).unwrap();
    let key = BlindedPublicKey::from_identity(&dcx.local.identity, true).unwrap();
    assert!(crate::b33::decrypt_els2_value(&key, &els2, now + 10, None).is_err());
    let secret = client.to_bytes();
    assert!(matches!(
        crate::b33::decrypt_els2_value(&key, &els2, now + 10, Some(&secret)).unwrap(),
        crate::b33::DecryptedEls2::Standard(..)
    ));
    let stranger = x25519_dalek::StaticSecret::random();
    assert!(
        crate::b33::decrypt_els2_value(&key, &els2, now + 10, Some(&stranger.to_bytes()))
            .is_err()
    );

    // The same check follows for PSK authorization.
    let psk = [0x11u8; 32];
    let auth = Els2AuthKeys::Psk(psk);
    let (_, els2) = build_els2(&dcx, &inner, 600, &auth, now).unwrap();
    assert!(crate::b33::decrypt_els2_value(&key, &els2, now + 10, Some(&psk)).is_ok());
    assert!(crate::b33::decrypt_els2_value(&key, &els2, now + 10, Some(&[0u8; 32])).is_err());
}

/// This test covers configuration parsing for the three authorization modes, including
/// the numeric aliases and the Diffie-Hellman client-key list.
#[test]
fn els2_auth_config_parsing() {
    use i2p_config::ConfigBuilder;

    let cfg = ConfigBuilder::default().build();
    assert!(!Els2AuthKeys::from_config(&cfg).unwrap().needs_auth());

    let psk = i2p_core::i2p_base64::encode([5u8; 32]);
    let cfg = ConfigBuilder::default()
        .els2_enabled(true)
        .els2_auth("psk")
        .els2_psk(psk)
        .build();
    match Els2AuthKeys::from_config(&cfg).unwrap() {
        Els2AuthKeys::Psk(key) => assert_eq!(key, [5u8; 32]),
        _ => panic!("expected PSK"),
    }

    let client = i2p_core::i2p_base64::encode([6u8; 32]);
    let cfg = ConfigBuilder::default()
        .els2_enabled(true)
        .els2_auth("1") // The numeric alias 1 selects Diffie-Hellman authorization.
        .els2_client_keys(format!("{client}, {client}"))
        .build();
    match Els2AuthKeys::from_config(&cfg).unwrap() {
        Els2AuthKeys::Dh(keys) => assert_eq!(keys, vec![[6u8; 32], [6u8; 32]]),
        _ => panic!("expected DH keys"),
    }

    let cfg = ConfigBuilder::default().els2_auth("nonsense").build();
    assert!(Els2AuthKeys::from_config(&cfg).is_err());
    let cfg = ConfigBuilder::default().els2_auth("dh").build();
    assert!(Els2AuthKeys::from_config(&cfg).is_err());
}

/// A plain meta lease set of store type 7 carries the entries and is published under
/// the destination's own hash.
#[tokio::test]
async fn plain_meta_lease_set_round_trip() {
    use i2p_core::destination::LocalDestination;
    use i2p_core::ls2::MetaLeaseSet2;

    let dcx = DestinationContext::new(LocalDestination::generate());
    let now = 1_798_761_600u64;
    let entries = meta_entries(&[[0xABu8; 32], [0xCDu8; 32]], now, 600);
    assert_eq!(entries[0].cost, 30);
    assert_eq!(entries[0].expires_secs, (now + 600) as u32);

    let meta = build_plain_meta_ls2(&dcx, &entries, 600, now).unwrap();
    let parsed = MetaLeaseSet2::parse_and_verify_at(&meta, now).unwrap();
    assert_eq!(parsed.destination.ident_hash(), dcx.local.ident_hash());
    assert_eq!(parsed.entries, entries);
    // When costs are equal, the lowest hash wins.
    assert_eq!(parsed.pick_target(now + 10), Some([0xABu8; 32]));

    let store = meta_lease_set_store_message_with_reply(
        *dcx.local.ident_hash(),
        meta.clone(),
        [0x42u8; 32],
        7,
        9,
    );
    let decoded = i2p_i2np::msg::DatabaseStore::decode(&store.payload).unwrap();
    assert_eq!(decoded.key, *dcx.local.ident_hash());
    assert_eq!(decoded.store_type, STORE_TYPE_META_LEASESET2);
    assert_eq!(decoded.value, meta);
}

/// After following a meta lease set, the outgoing clove must name the concrete
/// destination rather than the meta hash, which the meta destination would drop.
#[test]
fn a_meta_addressed_clove_is_retargeted_to_the_picked_destination() {
    use i2p_i2np::garlic::{build_ecies_clove_body, parse_ecies_clove, EciesDelivery};

    let meta = [0x11u8; 32];
    let target = [0x22u8; 32];
    let block = PayloadBlock::GarlicClove(build_ecies_clove_body(
        &EciesDelivery::Destination(meta),
        20,
        7,
        1_800_000_060,
        b"payload",
    ));
    let out = retarget_cloves(std::slice::from_ref(&block), &meta, &target);
    let PayloadBlock::GarlicClove(body) = &out[0] else {
        panic!("still a clove");
    };
    let clove = parse_ecies_clove(body).expect("clove parses");
    assert_eq!(clove.delivery, EciesDelivery::Destination(target));
    assert_eq!(clove.msg_id, 7);
    assert_eq!(clove.payload, b"payload");

    // A clove addressed to a different destination is left alone.
    let other = PayloadBlock::GarlicClove(build_ecies_clove_body(
        &EciesDelivery::Destination([0x33u8; 32]),
        20,
        8,
        1_800_000_060,
        b"x",
    ));
    let out = retarget_cloves(std::slice::from_ref(&other), &meta, &target);
    assert_eq!(out, vec![other]);
}

/// This test verifies that the ELS2-wrapped meta resolves through the b33 decrypt path
/// to the chosen sub-destination.
#[tokio::test]
async fn encrypted_meta_lease_set_resolves_to_sub_destination() {
    use i2p_core::destination::LocalDestination;

    let dcx = DestinationContext::new(LocalDestination::generate());
    let now = 1_798_761_600u64;
    let entries = meta_entries(&[[0xABu8; 32]], now, 600);
    let (store_hash, els2) =
        build_els2_meta(&dcx, &entries, 600, &Els2AuthKeys::None, now).unwrap();

    let key = BlindedPublicKey::from_identity(&dcx.local.identity, false).unwrap();
    assert_eq!(store_hash, key.store_hash(&date_string(now)).unwrap());
    assert_eq!(
        crate::b33::decrypt_els2_value(&key, &els2, now + 10, None).unwrap(),
        crate::b33::DecryptedEls2::MetaSub([0xABu8; 32])
    );
}

/// The decoder accepts every documented address form for meta targets.
#[test]
fn meta_target_decoding() {
    let dcx = DestinationContext::new(i2p_core::destination::LocalDestination::generate());
    let hash = *dcx.local.ident_hash();

    // A full identity is accepted when encoded in I2P base64.
    let b64 = i2p_core::i2p_base64::encode(dcx.local.identity.to_bytes());
    assert_eq!(decode_destination_target(&b64), Some(hash));
    // A bare 32-byte hash is accepted in either I2P or standard base64.
    let i2p_hash = i2p_core::i2p_base64::encode(hash);
    assert_eq!(decode_destination_target(&i2p_hash), Some(hash));
    use base64::Engine;
    let std_hash = base64::engine::general_purpose::STANDARD.encode(hash);
    assert_eq!(decode_destination_target(&std_hash), Some(hash));
    // A plain `.b32.i2p` name is accepted as well.
    let b32 = format!(
        "{}.b32.i2p",
        i2p_core::blinding::base32_encode(&hash).to_ascii_lowercase()
    );
    assert_eq!(decode_destination_target(&b32), Some(hash));
    // Malformed text is rejected.
    assert_eq!(decode_destination_target("not-an-address"), None);
    assert_eq!(decode_destination_target(""), None);

    // Configured targets decode, while bad entries are skipped.
    let cfg = i2p_config::ConfigBuilder::default()
        .meta_ls2_enabled(true)
        .meta_ls2_targets(format!("{b32}, {i2p_hash}, junk"))
        .build();
    assert_eq!(configured_meta_targets(&cfg), vec![hash, hash]);
    let cfg = i2p_config::ConfigBuilder::default().build();
    assert!(configured_meta_targets(&cfg).is_empty());

    // A list of targets that contains only the destination itself yields no targets
    // after filtering.
    assert_eq!(
        meta_targets_without_self(&[hash], &hash),
        Vec::<[u8; 32]>::new()
    );
    assert_eq!(
        meta_targets_without_self(&[hash, [7u8; 32]], &hash),
        vec![[7u8; 32]]
    );
}

/// This helper returns a remote destination whose cached set is verified, carries a
/// valid lease, and sits inside the refresh margin ([`LEASESET_REFRESH_MARGIN_SECS`]),
/// the exact state on which the send path used to block.
fn near_expiry_remote() -> ([u8; 32], SharedDestination) {
    use i2p_client::destination::DestinationContext;
    use i2p_core::destination::LocalDestination;

    let now = now_secs();
    let peer = LocalDestination::generate();
    let peer_hash = *peer.ident_hash();
    // The set was published 30 s ago with a 120 s lifetime, so the set itself expires
    // within the 90 s refresh margin while its only lease still has 60 s of life left.
    let set = peer
        .build_ls2(
            &[Lease2::new([0x99u8; 32], 5, (now + 60) as u32)],
            (now - 30) as u32,
            120,
        )
        .expect("the set signs");
    let mut dcx = DestinationContext::new(LocalDestination::generate());
    dcx.update_remote_leaseset(&set, now)
        .expect("the copy verifies");
    (peer_hash, Arc::new(Mutex::new(dcx)))
}

/// This helper builds a first hop with no encryption layers, leaving the tunnel cells
/// readable for the assertions below.
#[cfg(feature = "spec-tunnels")]
fn plain_tunnel(id: u32, pool: PoolId, first_hop: [u8; 32]) -> crate::tunnel::OutboundTunnel {
    use crate::tunnel::HopMeta;
    let now = i2p_i2np::msg::now_ms();
    crate::tunnel::OutboundTunnel {
        id,
        pool,
        statuses: Vec::new(),
        created_ms: now,
        promoted_ms: Some(now),
        generation: crate::tunnel::next_tunnel_generation(),
        sent_msgs: 0,
        send_failed: 0,
        hop_onions: Vec::new(),
        record_hop_of: Vec::new(),
        hop_meta: vec![HopMeta {
            tunnel_id: 0x20,
            next_tunnel_id: 0,
            peer_key: first_hop,
            layer_key: [0u8; 32],
            layer_iv_key: [0u8; 32],
            version: "0.9.68".into(),
        }],
        layer_keys: Default::default(),
        short_keys: None,
    }
}

/// This helper returns the payload bytes of one outbound I2NP message, which is a
/// tunnel cell here.
#[cfg(feature = "spec-tunnels")]
fn outbound_bytes(out: &I2npOutbound) -> &[u8] {
    match out {
        I2npOutbound::Auto(msg) | I2npOutbound::Forced { msg, .. } => &msg.payload,
    }
}

/// The user's garlic leaves before the refresh its own expiry triggers, and no
/// lookup is even started while the data is being sent.
///
/// The earlier send awaited `request_lease_set_now` inline, so floodfill requests
/// went out first and blocked on the first hop's session sink when it had a single
/// slot; now the data goes first and the refresh runs in its own task, while the
/// sink collects both messages so the test observes their order instead of racing
/// the backpressure check.
#[cfg(feature = "spec-tunnels")]
#[tokio::test]
async fn a_blocked_refresh_does_not_delay_the_first_user_garlic() {
    use crate::tunnel::InboundTunnelState;
    use i2p_core::identity::IdentityEx;

    const POOL: PoolId = [0x66u8; 32];
    const HOP: [u8; 32] = [0xA1u8; 32];

    let (ff, _ff_secret) = ecies_floodfill();
    let netdb = NetDb::new();
    netdb.insert(crate::test_support::seal(ff)).await;
    let ctx = {
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pk, sk) = keys.router_identity();
        let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
        RouterContext::new(identity, keys, i2p_config::ConfigBuilder::default().build())
    };
    // Both messages fit and nobody drains while the send runs, so the order in which
    // they were handed to the hop is what the test measures.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<I2npOutbound>(4);
    ctx.register_session(HOP, tx).await;
    let tunnels = TunnelManager::new();
    tunnels
        .insert_established_outbound(plain_tunnel(11, POOL, HOP))
        .await;
    // The answer must return through an inbound tunnel of the same pool; otherwise
    // the step is deferred and nothing is sent.
    let now_ms = i2p_i2np::msg::now_ms();
    tunnels
        .insert_established_inbound(InboundTunnelState {
            build_id: 12,
            pool: POOL,
            gateway_ident: [0xA2u8; 32],
            gateway_tunnel_id: 0x00C0,
            endpoint_tunnel_id: 0x80C0,
            hops: Vec::new(),
            layer_keys: Default::default(),
            created_ms: now_ms,
            promoted_ms: Some(now_ms),
            generation: crate::tunnel::next_tunnel_generation(),
            received_bytes: 0,
            received_msgs: 0,
            delivered_msgs: 0,
        })
        .await;

    let (peer_hash, destination) = near_expiry_remote();
    let blocks = [data_message_block(&peer_hash, b"P10 user garlic", now_secs())];
    let sent = tokio::time::timeout(
        std::time::Duration::from_secs(3),
        send_blocks_to_destination(
            &ctx,
            &tunnels,
            &netdb,
            &destination,
            &peer_hash,
            &blocks,
            &POOL,
            &LookupPolicy::Blocking,
        ),
    )
    .await
    .expect("the send must not wait for the refresh");
    assert!(sent.is_ok(), "the user's garlic is delivered: {sent:?}");
    assert!(
        ctx.router_request_kind(&peer_hash).is_none(),
        "no lookup may even be started before the data is out"
    );

    // The one message the sink took is the garlic itself, because a lookup would carry
    // the destination hash in the clear whereas the garlic is encrypted.
    let first = rx.try_recv().expect("the garlic reached the first hop");
    assert!(
        !outbound_bytes(&first)
            .windows(32)
            .any(|w| w == peer_hash),
        "no floodfill request may precede the user's data"
    );

    // The refresh was admitted and continues off the data path, so its request follows
    // the user's data into the same first hop.
    assert_eq!(
        ctx.refresh_job_stats().started,
        1,
        "the blocked refresh is a background job"
    );
    let second = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
        .await
        .expect("the background refresh sends its lookup")
        .expect("the session sink is alive");
    // The lookup leaves as a one-time router garlic, so the first hop sees neither
    // the destination hash nor the router hash, unlike the plain `DatabaseLookup`
    // that used to cross it.
    assert!(
        !outbound_bytes(&second).windows(32).any(|w| w == peer_hash),
        "the looked-up destination hash must not cross the first hop in the clear"
    );
}

/// Off-lock `New Session` decryption delivers a genuine message without holding
/// `destination.lock()` across X25519 and Noise crypto, and post-lock `recent_ns`
/// anti-replay is enforced even against concurrent duplicate deliveries.
#[tokio::test]
async fn stage9_off_lock_new_session_decrypt_enforces_concurrent_anti_replay() {
    let now = now_secs();
    let netdb = NetDb::new();
    let alice_local = i2p_core::destination::LocalDestination::generate();
    let bob_local = i2p_core::destination::LocalDestination::generate();
    let bob_hash = *bob_local.ident_hash();

    let mut alice = i2p_client::destination::DestinationContext::new(alice_local);
    let mut bob = i2p_client::destination::DestinationContext::new(bob_local);
    let bob_lease = i2p_core::ls2::Lease2::new([0x99u8; 32], 7, (now + 600) as u32);
    bob.update_our_live_leases(&[bob_lease], now);
    let bob_ls2 = bob.publish_lease_set(now).unwrap().expect("bob ls2");
    alice.update_remote_leaseset(&bob_ls2, now).unwrap();

    let block = data_message_block(&bob_hash, b"stage9-ns-payload", now);
    let plan = alice
        .plan_outgoing(&bob_hash, &[block], now)
        .expect("alice NS plan");

    let bob_shared = Arc::new(tokio::sync::Mutex::new(bob));
    let (app_tx, mut app_rx) = tokio::sync::mpsc::channel(8);

    // Two concurrent copies of the identical New Session frame decrypt off-lock, but
    // post-lock `recent_ns` anti-replay ensures that the payload is delivered to the
    // application inbox exactly once.
    let (r1, r2) = tokio::join!(
        handle_inbound_garlic(&netdb, &bob_shared, &plan.garlic_payload, Some(&app_tx)),
        handle_inbound_garlic(&netdb, &bob_shared, &plan.garlic_payload, Some(&app_tx)),
    );
    assert!(r1.is_ok() && r2.is_ok(), "both calls complete cleanly: {r1:?} {r2:?}");
    let msg = app_rx.try_recv().expect("exactly one app delivery");
    assert_eq!(msg.payload, b"stage9-ns-payload");
    assert!(
        app_rx.try_recv().is_err(),
        "post-lock recent_ns anti-replay must prevent duplicate delivery"
    );
}

/// A burst of sends to one destination admits **one** refresh job, and later sends
/// only coalesce onto it.
#[tokio::test]
async fn a_second_send_joins_the_refresh_already_in_flight() {
    let (peer_hash, destination) = near_expiry_remote();
    let pool = [0x66u8; 32];
    let mut dcx = destination.lock().await;
    // The send path's admission is tested here: the first send takes it, and the second
    // is counted as coalesced instead of starting another walk.
    assert!(dcx.begin_background_lookup(
        &peer_hash,
        &pool,
        i2p_metrics::now_ms(),
        BACKGROUND_LOOKUP_WINDOW_MS,
    ));
    assert!(!dcx.begin_background_lookup(
        &peer_hash,
        &pool,
        i2p_metrics::now_ms(),
        BACKGROUND_LOOKUP_WINDOW_MS,
    ));
    let stats = dcx.lookup_admission_stats();
    assert_eq!(stats.started, 1);
    assert_eq!(stats.coalesced, 1);
}

/// Regression test: when a fresher verified LeaseSet2 for a destination already cached
/// by a hosted proxy arrives in the NetDB, `notify_leaseset_arrived_with_bytes` adopts
/// it immediately, before the old leases expire, while unrelated floodfill stores are
/// ignored so remote tables cannot be inflated.
#[tokio::test]
async fn notify_leaseset_stored_updates_tracked_remote_before_expiry() {
    use i2p_client::destination::DestinationContext;
    use i2p_core::destination::LocalDestination;

    let now = now_secs();
    let registry = DestinationRegistry::new();
    let proxy_local = LocalDestination::generate();
    let proxy_hash = *proxy_local.ident_hash();
    let proxy_ctx = Arc::new(Mutex::new(DestinationContext::new(proxy_local)));
    registry.add(
        proxy_hash,
        HostedDestination {
            name: Some("http-proxy".into()),
            ctx: proxy_ctx.clone(),
            streaming: None,
            app: None,
            datagram: None,
            i2cp_out: None,
            publish_leaseset: false,
        },
    );

    let server = LocalDestination::generate();
    let server_hash = *server.ident_hash();
    let ls_old = server
        .build_ls2(
            &[Lease2::new([0x11u8; 32], 101, (now + 120) as u32)],
            (now - 60) as u32,
            600,
        )
        .expect("old ls2");
    let ls_new = server
        .build_ls2(
            &[Lease2::new([0x22u8; 32], 202, (now + 580) as u32)],
            now as u32,
            600,
        )
        .expect("new ls2");
    proxy_ctx
        .lock()
        .await
        .update_remote_leaseset(&ls_old, now)
        .expect("cache old");

    // An unrelated destination store must not enter the proxy's remote cache.
    let stranger = LocalDestination::generate();
    let stranger_hash = *stranger.ident_hash();
    let ls_stranger = stranger
        .build_ls2(
            &[Lease2::new([0x33u8; 32], 303, (now + 500) as u32)],
            now as u32,
            600,
        )
        .expect("stranger ls2");
    registry.notify_leaseset_arrived_with_bytes(&stranger_hash, Some(&ls_stranger));
    assert!(
        proxy_ctx
            .lock()
            .await
            .remote_leaseset(&stranger_hash)
            .is_none(),
        "untracked floodfill stores must not inflate proxy remote cache"
    );

    // A fresher store for the tracked `server_hash` replaces `ls_old` immediately, even
    // though lease 101 still had 120 s of life left.
    registry.notify_leaseset_arrived_with_bytes(&server_hash, Some(&ls_new));
    let updated = proxy_ctx
        .lock()
        .await
        .remote_leaseset(&server_hash)
        .expect("still cached")
        .clone();
    assert_eq!(updated.leases[0].tunnel_id, 202);
}
