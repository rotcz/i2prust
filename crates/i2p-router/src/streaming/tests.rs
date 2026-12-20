use super::*;
use i2p_i2np::i2cp;

/// A hosted destination whose context only satisfies the registry; the backlog
/// this test observes comes entirely from the streaming endpoint.
fn hosted_with(streaming: SharedStreaming) -> crate::dest::HostedDestination {
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pk, &sk);
    let secret = x25519_dalek::StaticSecret::random();
    let local =
        i2p_core::destination::LocalDestination::from_identity_external(identity, secret);
    crate::dest::HostedDestination {
        name: None,
        ctx: Arc::new(Mutex::new(
            i2p_client::destination::DestinationContext::new_external(local),
        )),
        streaming: Some(streaming),
        app: None,
        datagram: None,
        i2cp_out: None,
        publish_leaseset: true,
    }
}

/// The stream gauges are process-wide, so the flush loop must publish the sum of
/// every hosted destination's backlog and the worst age among them. A `set` per
/// destination showed only whichever one the registry happened to yield last.
#[tokio::test]
async fn streaming_metrics_aggregate_across_multiple_destinations() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Streaming,
    );
    const OLDER: [u8; 32] = [0xA1u8; 32];
    const FRESHER: [u8; 32] = [0xB2u8; 32];
    let mut older = StreamingDestination::new();
    let mut fresher = StreamingDestination::new();
    let older_stream = older.create_outgoing_stream([0x11u8; 32], 8080);
    let fresher_stream = fresher.create_outgoing_stream([0x22u8; 32], 8080);
    // The destinations hold different backlog sizes, and after the pause the
    // first has a clearly older head, so a last-writer-wins publish would report the
    // fresher destination's numbers.
    older_stream.lock().unwrap().send(&vec![1u8; 64 * 1024]);
    tokio::time::sleep(Duration::from_millis(50)).await;
    fresher_stream.lock().unwrap().send(&vec![2u8; 32 * 1024]);

    let registry = crate::dest::DestinationRegistry::new();
    registry.add(OLDER, hosted_with(Arc::new(Mutex::new(older))));
    registry.add(FRESHER, hosted_with(Arc::new(Mutex::new(fresher))));

    // One pass of the flush loop ticks every destination, folds the snapshots and
    // publishes the result.
    let mut totals = StreamBacklogTotals::default();
    let mut snaps = std::collections::HashMap::new();
    for (hash, entry) in registry.entries() {
        let Some(streaming) = entry.streaming else {
            continue;
        };
        let report = streaming.lock().await.tick_and_collect();
        totals.add(report.backlog);
        snaps.insert(hash, report.backlog);
    }
    totals.publish();

    let a = snaps[&OLDER];
    let b = snaps[&FRESHER];
    assert!(a.send_oldest_ms >= 10, "the older head aged: {a:?}");
    assert!(
        a.send_oldest_ms > b.send_oldest_ms,
        "the two ages differ: {a:?} vs {b:?}"
    );

    let m = &i2p_metrics::METRICS;
    assert_eq!(m.streams_live.get(), a.live_streams + b.live_streams);
    assert_eq!(m.streams_live.get(), 2, "both streams are counted");
    assert_eq!(
        m.stream_send_pending_items.get(),
        a.send_items + b.send_items
    );
    assert_eq!(m.stream_send_pending_bytes.get(), a.send_bytes + b.send_bytes);
    assert_eq!(
        m.stream_send_pending_oldest_ms.get(),
        a.send_oldest_ms.max(b.send_oldest_ms)
    );
    assert_eq!(
        m.stream_send_pending_oldest_ms.get(),
        a.send_oldest_ms,
        "the oldest age wins, not the last destination ticked"
    );
}

/// Recommendation 4: one stream receives its SYN-ACK while a second stream to
/// the same destination loses its handshake in the same pass. Booking that
/// failure after the success would re-block a site that has just answered, with a
/// 5 to 300 s backoff, so the pass must leave `blocked_secs` at `None`.
#[tokio::test]
async fn parallel_connect_success_wins_over_a_single_failure() {
    use i2p_core::ls2::Lease2;

    let now = i2p_client::destination::current_time_secs();
    let remote = i2p_core::destination::LocalDestination::generate();
    let lease = Lease2::new([0x5Au8; 32], 0x1234, (now + 300) as u32);
    let ls2 = remote
        .build_ls2(&[lease], now as u32, 600)
        .expect("remote lease set");

    // The context must know the remote's leases, because `note_connect_failure`
    // is a no-op for an unknown destination and the test would otherwise prove
    // nothing.
    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pk, &sk);
    let secret = x25519_dalek::StaticSecret::random();
    let local =
        i2p_core::destination::LocalDestination::from_identity_external(identity, secret);
    let mut dcx = i2p_client::destination::DestinationContext::new_external(local);
    let dest = dcx
        .update_remote_leaseset(&ls2, now)
        .expect("adopt remote lease set");
    // As a sanity check, a failure alone would block, so a `None` below means the
    // success won rather than the fixture being unable to block at all.
    dcx.note_connect_failure(&dest);
    assert!(
        dcx.blocked_secs(&dest).is_some(),
        "a lone failure must block the destination"
    );
    dcx.note_connect_success(&dest);
    assert_eq!(dcx.blocked_secs(&dest), None);

    // One endpoint holds two outgoing streams to the same site: one retains its
    // send id after a SYN-ACK returns, while the other ends without one because the
    // network failed its handshake.
    let mut endpoint = i2p_streaming::StreamingDestination::new();
    let established = endpoint.create_outgoing_stream(dest, 8080);
    let lost = endpoint.create_outgoing_stream(dest, 8080);
    {
        let mut st = established.lock().expect("established stream");
        st.send_stream_id = 0x1111;
        st.status = i2p_streaming::StreamStatus::Open;
    }
    {
        let mut st = lost.lock().expect("lost stream");
        st.handshake_failed_by_network = true;
        st.status = i2p_streaming::StreamStatus::Reset;
    }

    let registry = crate::dest::DestinationRegistry::new();
    registry.add(
        [0x9Du8; 32],
        crate::dest::HostedDestination {
            name: None,
            ctx: Arc::new(Mutex::new(dcx)),
            streaming: Some(Arc::new(Mutex::new(endpoint))),
            app: None,
            datagram: None,
            i2cp_out: None,
            publish_leaseset: true,
        },
    );
    let (_, entry) = registry.entries().into_iter().next().expect("hosted");
    let streaming = Arc::clone(entry.streaming.as_ref().expect("streaming endpoint"));
    let (failed, connected) = {
        let mut ep = streaming.lock().await;
        let report = ep.tick_and_collect();
        (report.failed, report.connected)
    };
    assert_eq!(connected, vec![dest], "the SYN-ACK stream reports success");
    assert_eq!(failed, vec![dest], "the lost SYN reports failure");

    // The pass applies successes first, then the failures that survived the
    // parallel-success filter.
    let mut dcx = entry.ctx.lock().await;
    for dest in &connected {
        dcx.note_connect_success(dest);
    }
    for dest in actionable_connect_failures(failed, &connected) {
        dcx.note_connect_failure(&dest);
    }
    assert_eq!(
        dcx.blocked_secs(&dest),
        None,
        "a parallel success must keep the site unblocked"
    );
}

/// A duplicate or RTO report on an open stream rotates both the remote lease and
/// our own outbound pin, and the tunnel that carried the lost packets takes a
/// strike. Previously only the remote lease rotated, so retransmissions kept
/// leaving through the tunnel that was dropping them.
#[tokio::test]
async fn stream_loss_rotates_both_pins_and_strikes_the_tunnel() {
    use i2p_core::ls2::Lease2;

    let now = i2p_client::destination::current_time_secs();
    let remote = i2p_core::destination::LocalDestination::generate();
    let lease = Lease2::new([0x5Au8; 32], 0x1234, (now + 300) as u32);
    let ls2 = remote
        .build_ls2(&[lease], now as u32, 600)
        .expect("remote lease set");

    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pk, &sk);
    let secret = x25519_dalek::StaticSecret::random();
    let local =
        i2p_core::destination::LocalDestination::from_identity_external(identity, secret);
    let mut dcx = i2p_client::destination::DestinationContext::new_external(local);
    let dest = dcx
        .update_remote_leaseset(&ls2, now)
        .expect("adopt remote lease set");
    dcx.plan_outgoing(&dest, &[], now)
        .expect("the first send picks and pins a lease");
    assert_eq!(dcx.pinned_remote_lease(&dest), Some(0x1234));
    dcx.pin_out_tunnel(&dest, 77);
    assert_eq!(dcx.pinned_out_tunnel(&dest), Some(77));

    let tunnels = TunnelManager::new();
    tunnels.insert_test_outbound(77, [0x77u8; 32]).await;

    let effects = apply_stream_events(&mut dcx, Vec::new(), Vec::new(), vec![dest]);
    for bid in effects.confirmed_out {
        tunnels.note_outbound_confirmed(bid).await;
    }
    for bid in effects.struck_out {
        tunnels.note_stream_loss(bid).await;
    }

    assert_eq!(dcx.pinned_remote_lease(&dest), None, "remote lease rotated");
    assert_eq!(dcx.pinned_out_tunnel(&dest), None, "outbound pin dropped");
    let q = tunnels.quality_row(77).await.expect("quality row");
    assert_eq!(q.stream_loss_strikes, 1, "the tunnel took a strike");
}

/// The framing gate on which in-router streaming interoperability rests:
/// outbound packets ride in the I2CP envelope under protocol 6 and
/// `feed_incoming` accepts exactly that form, while the old raw framing is
/// rejected instead of being misparsed.
#[tokio::test]
async fn envelope_gate_accepts_wrapped_syn_and_rejects_raw() {
    // A SYN is queued the way a client stream would queue it, with port 4242 as the
    // remote port. Both sides carry real identities, since an incoming SYN must
    // name its authenticated sender in.
    let client = i2p_core::destination::LocalDestination::generate();
    let server = i2p_core::destination::LocalDestination::generate();
    let mut source = StreamingDestination::new();
    source.set_local_identity(
        client.identity.to_bytes(),
        client.signing_key.to_bytes().to_vec(),
    );
    let stream = source.create_outgoing_stream(*server.ident_hash(), 4242);
    stream.lock().expect("client stream").send(b"");
    let outbox = source.outbox();
    let packet = {
        let mut q = outbox.lock().expect("outbox");
        q.pop_front().expect("SYN queued")
    };
    assert_eq!(packet.port, 4242, "outbound packet carries its port");

    // The packet is wrapped as the flush scheduler wraps it, with protocol 6 and
    // the port in the gzip header, then fed back through the inbound gate.
    let env =
        i2cp::encode_i2cp_payload(&packet.bytes, 0, packet.port, i2cp::PROTOCOL_TYPE_STREAMING)
            .expect("envelope");
    let shared = Arc::new(Mutex::new(StreamingDestination::new()));
    shared.lock().await.set_local_identity(
        server.identity.to_bytes(),
        server.signing_key.to_bytes().to_vec(),
    );
    let peer = *client.ident_hash();
    assert!(
        feed_incoming(&shared, &env, &peer).await,
        "enveloped SYN must be accepted"
    );
    {
        let mut ep = shared.lock().await;
        assert!(
            ep.accept_incoming().is_some(),
            "the SYN created an incoming stream"
        );
    }

    // Raw packet bytes from the previous framing and packets of other protocols
    // are not streaming traffic.
    assert!(!feed_incoming(&shared, &packet.bytes, &peer).await);
    let datagram =
        i2cp::encode_i2cp_payload(&packet.bytes, 0, packet.port, i2cp::PROTOCOL_TYPE_DATAGRAM3)
            .expect("envelope");
    assert!(!feed_incoming(&shared, &datagram, &peer).await);
}

/// The demo echo must follow a burst rather than emit one 4096-byte chunk per 250
/// ms tick: 96 KiB goes out and returns well inside the 5 s the old cadence needed
/// for the reads alone.
#[tokio::test]
async fn echo_server_drains_a_burst_instead_of_one_chunk_per_tick() {
    // Both ends carry real identities: the SYN's FROM authenticates the client and
    // the SYN-ACK's FROM authenticates the server.
    let client_id = i2p_core::destination::LocalDestination::generate();
    let server_id = i2p_core::destination::LocalDestination::generate();
    let mut client_dest = StreamingDestination::new();
    client_dest.set_local_identity(
        client_id.identity.to_bytes(),
        client_id.signing_key.to_bytes().to_vec(),
    );
    let mut server_dest = StreamingDestination::new();
    server_dest.set_local_identity(
        server_id.identity.to_bytes(),
        server_id.signing_key.to_bytes().to_vec(),
    );
    let client_hash = *client_id.ident_hash();
    let server_hash = *server_id.ident_hash();
    let payload: Vec<u8> = (0..96 * 1024).map(|i| (i % 251) as u8).collect();

    let client = client_dest.create_outgoing_stream(server_hash, 4242);
    client
        .lock()
        .expect("client stream")
        .send(&payload);

    // Two destinations are wired by hand so whatever one queues is what the other
    // receives, which is what the tunnels accomplish in a live router.
    let started = std::time::Instant::now();
    let mut server_stream: Option<Arc<std::sync::Mutex<i2p_streaming::Stream>>> = None;
    let mut received = vec![0u8; payload.len()];
    let mut got = 0usize;
    let mut buf = vec![0u8; 16 * 1024];
    while got < payload.len() {
        assert!(
            started.elapsed() < Duration::from_secs(5),
            "echo stalled at {got}/{} bytes",
            payload.len()
        );
        for p in client_dest.drain_outbound() {
            server_dest.handle_data_message_payload(&p.bytes, &client_hash);
        }
        if server_stream.is_none() {
            server_stream = server_dest.accept_incoming();
            if let Some(ref s) = server_stream {
                tokio::spawn(run_echo_server(Arc::clone(s)));
            }
        }
        for p in server_dest.drain_outbound() {
            client_dest.handle_data_message_payload(&p.bytes, &server_hash);
        }
        // The router's streaming loop runs the same timers; without them no ACK is
        // ever scheduled and the window never opens.
        client_dest.tick();
        server_dest.tick();
        let n = client.lock().expect("client stream").read_some(&mut buf);
        received[got..got + n].copy_from_slice(&buf[..n]);
        got += n;
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
    assert_eq!(received, payload, "echoed bytes must match the payload");
}

/// Four parallel streams to one site time out in the same tick, and the destination
/// must be booked once rather than four times, for the old count jumped from 0 to 4
/// and straight into a 40 to 300 s block.
#[test]
fn actionable_connect_failures_deduplicates_by_destination() {
    let d = [0x5Du8; 32];
    let other = [0x77u8; 32];
    assert_eq!(actionable_connect_failures(vec![d, d, d, d], &[]), vec![d]);
    assert_eq!(
        actionable_connect_failures(vec![other, d, other, d], &[d]),
        vec![other],
        "dedupe keeps the first occurrence and still drops the connected destination"
    );
}

/// A `DatabaseStore` that answers a pending lease-set lookup must release the
/// parked SYN immediately, not wait for the requeue backoff of up to 8 s to run out
/// first.
#[tokio::test]
async fn lease_set_arrival_lifts_the_requeue_pause() {
    const PEER: [u8; 32] = [0xC3u8; 32];
    let mut endpoint = StreamingDestination::new();
    let stream = endpoint.create_outgoing_stream(PEER, 80);
    stream
        .lock()
        .expect("stream")
        .send(b"GET / HTTP/1.0\r\n\r\n");
    let queued = endpoint.drain_outbound();
    assert_eq!(queued.len(), 1, "the SYN is queued");
    assert_eq!(endpoint.requeue_outbound(queued), 1);
    assert!(endpoint.requeue.contains_key(&PEER), "destination paused");

    let registry = crate::dest::DestinationRegistry::new();
    registry.add([0x9Eu8; 32], hosted_with(Arc::new(Mutex::new(endpoint))));
    registry.notify_leaseset_arrived(&PEER);

    let (_, entry) = registry.entries().into_iter().next().expect("hosted");
    let streaming = entry.streaming.expect("streaming");
    let mut endpoint = streaming.lock().await;
    assert!(
        !endpoint.requeue.contains_key(&PEER),
        "the lease-set store lifts the pause"
    );
    assert_eq!(
        endpoint.drain_outbound().len(),
        1,
        "the parked SYN is due immediately"
    );
}

/// The flush glue releases exactly the delivered packets' reservations, once each,
/// keeps the failed tail in its original order, and returns the whole router budget
/// after the retry.
#[tokio::test]
async fn flush_results_release_delivered_and_requeue_the_tail_in_order() {
    const PEER: [u8; 32] = [0x5Bu8; 32];
    const MTU: usize = 300;
    let router = Arc::new(i2p_streaming::RouterOutboxBudget::new(
        i2p_streaming::OutboxLimits::new(64, 64 * 1024),
    ));
    let mut endpoint = StreamingDestination::with_router_budget(Arc::clone(&router));
    let stream = endpoint.create_outgoing_stream(PEER, 80);
    {
        let mut st = stream.lock().expect("stream");
        st.min_rtt = 0.0;
        st.slow_rtt = 0.0;
        st.pacing_time = 0;
        st.pacing_time_rem = 0;
        st.set_mtu(MTU);
        st.send_stream_id = 0x7272;
        st.status = i2p_streaming::StreamStatus::Open;
        st.window_size = 6.0;
        st.max_window_size = 6.0;
    }
    stream
        .lock()
        .expect("stream")
        .send(&vec![0x77u8; 6 * (MTU - 22)]);

    let shared = Arc::new(Mutex::new(endpoint));
    let queued = shared.lock().await.drain_outbound();
    assert_eq!(queued.len(), 6, "six data packets left the stream");
    let all_seqns: Vec<u32> = queued
        .iter()
        .map(|p| i2p_streaming::Packet::from_bytes(&p.bytes).expect("packet").seqn())
        .collect();

    // The first batch is accepted and the rest fails mid-sequence.
    let (sent, failed): (Vec<_>, Vec<_>) =
        queued.into_iter().enumerate().partition(|(i, _)| *i < 2);
    let sent: Vec<_> = sent.into_iter().map(|(_, p)| p).collect();
    let failed: Vec<_> = failed.into_iter().map(|(_, p)| p).collect();
    apply_flush_results(
        &shared,
        vec![FlushResult {
            target: PEER,
            sent,
            unsent: failed,
            dropped_packets: 0,
            dropped_bytes: 0,
        }],
    )
    .await;

    {
        let endpoint = shared.lock().await;
        let stats = endpoint.outbox_stats();
        assert_eq!(stats.reserved_packets, 4, "the tail keeps its reservation");
        assert_eq!(stats.queued_packets, 4);
        assert_eq!(stats.inflight_packets, 0);
    }
    assert_eq!(router.stats().reserved_packets, 4);

    // The retry drains the tail in its own order and delivers it, and the router
    // budget must return to zero exactly once.
    shared.lock().await.note_leaseset_arrived(&PEER);
    let tail = shared.lock().await.drain_outbound();
    assert_eq!(tail.len(), 4);
    let tail_seqns: Vec<u32> = tail
        .iter()
        .map(|p| i2p_streaming::Packet::from_bytes(&p.bytes).expect("packet").seqn())
        .collect();
    assert_eq!(tail_seqns, all_seqns[2..].to_vec(), "the tail kept its order");
    apply_flush_results(
        &shared,
        vec![FlushResult {
            target: PEER,
            sent: tail,
            unsent: Vec::new(),
            dropped_packets: 0,
            dropped_bytes: 0,
        }],
    )
    .await;

    let stats = shared.lock().await.outbox_stats();
    assert_eq!(stats.reserved_packets, 0);
    assert_eq!(stats.reserved_bytes, 0);
    assert_eq!(router.stats().reserved_packets, 0);
    assert_eq!(router.stats().reserved_bytes, 0);
}

// Sends leave the periodic loop.

/// Test transport for the flush scheduler.
///
/// A peer listed in `gates` holds its batch until the test adds a permit, a peer
/// listed in `failing` returns an error, every other batch completes at once, and
/// each accepted batch reports `(target, block count)` to the channel.
struct TestTransport {
    send: BatchSender,
    sent: tokio::sync::mpsc::UnboundedReceiver<([u8; 32], usize)>,
    gates: Arc<std::sync::Mutex<std::collections::HashMap<[u8; 32], Arc<tokio::sync::Semaphore>>>>,
    failing: Arc<std::sync::Mutex<std::collections::HashSet<[u8; 32]>>>,
}

fn test_transport() -> TestTransport {
    let gates: Arc<
        std::sync::Mutex<std::collections::HashMap<[u8; 32], Arc<tokio::sync::Semaphore>>>,
    > = Arc::default();
    let failing: Arc<std::sync::Mutex<std::collections::HashSet<[u8; 32]>>> = Arc::default();
    let (tx, rx) = tokio::sync::mpsc::unbounded_channel();
    let send: BatchSender = {
        let gates = Arc::clone(&gates);
        let failing = Arc::clone(&failing);
        Arc::new(move |batch: SendBatch| {
            let gate = gates.lock().ok().and_then(|g| g.get(&batch.target).cloned());
            let fail = failing
                .lock()
                .map(|f| f.contains(&batch.target))
                .unwrap_or(false);
            let target = batch.target;
            let blocks = batch.blocks.len();
            let tx = tx.clone();
            Box::pin(async move {
                if let Some(gate) = gate {
                    let _ = gate.acquire().await;
                }
                if fail {
                    anyhow::bail!("test transport refused the batch");
                }
                let _ = tx.send((target, blocks));
                Ok(())
            })
        })
    };
    TestTransport {
        send,
        sent: rx,
        gates,
        failing,
    }
}

fn test_flush(send: BatchSender, max_inflight: usize) -> (StreamFlush, Arc<tokio::sync::Notify>) {
    let notify = Arc::new(tokio::sync::Notify::new());
    (
        StreamFlush::with_sender(
            crate::tunnel_pool::TunnelPoolManager::with_deficit_notify(
                Arc::new(tokio::sync::Notify::new()),
            ),
            Arc::clone(&notify),
            send,
            max_inflight,
        ),
        notify,
    )
}

/// A destination context that only has to satisfy the scheduler, since the
/// test transport never looks at it.
fn flush_context() -> SharedDestination {
    hosted_with(Arc::new(Mutex::new(StreamingDestination::new()))).ctx
}

/// Queues `n` outbound packets towards `target` directly into the outbox,
/// because the scheduler only looks at the queue.
fn queue_packets(endpoint: &mut StreamingDestination, target: [u8; 32], n: usize) {
    let outbox = endpoint.outbox();
    let mut q = outbox.lock().expect("outbox");
    for seq in 0..n {
        q.push_back(i2p_streaming::OutboundPacket {
            dest: target,
            port: 8080,
            bytes: vec![seq as u8; 64].into(),
            enqueued_ms: 0,
            enqueued_epoch: None,
            switch_outbound_tunnel: false,
        });
    }
}

/// The drain gives the free worker slots to the first destination of a pass, so
/// every pass must begin elsewhere in turn.
#[test]
fn scheduler_passes_rotate_the_starting_destination() {
    let order = [0x10u8, 0x20, 0x30];
    let mut cursor = 0usize;
    for expected in [0x10u8, 0x20, 0x30, 0x10] {
        let mut entries = order;
        rotate_destination_start(&mut entries, &mut cursor);
        assert_eq!(entries[0], expected, "pass starts at {expected:#x}");
        assert_eq!(
            entries.to_vec().len(),
            order.len(),
            "no destination is lost"
        );
    }
    let mut empty: [u8; 0] = [];
    rotate_destination_start(&mut empty, &mut cursor);
    assert_eq!(empty.len(), 0);
}

/// A send that panics before reporting must not leak the outbox reservations of the
/// packets it owned; every such panic used to lose up to 64 packets or 64 KiB of
/// the in-flight budget forever.
#[tokio::test]
async fn a_panicking_send_returns_its_outbox_reservation() {
    const PEER: [u8; 32] = [0xC7u8; 32];
    // The transport panics when polled, exactly where a bug in the encoder or in
    // the tunnel path would.
    let panicking: BatchSender = Arc::new(|_batch: SendBatch| {
        Box::pin(async move { panic!("test transport panic") })
    });
    let (flush, _notify) = test_flush(panicking, 8);
    let ctx = flush_context();
    let endpoint = Arc::new(Mutex::new(StreamingDestination::new()));
    {
        let mut ep = endpoint.lock().await;
        let stream = ep.create_outgoing_stream(PEER, 8080);
        let mut st = stream.lock().expect("stream");
        st.status = i2p_streaming::stream::StreamStatus::Open;
        st.send_stream_id = 10;
        st.recv_stream_id = 11;
        st.last_received_seqn = 0;
        st.send(b"payload");
    }
    let before = endpoint.lock().await.outbox_stats();
    assert_eq!(before.reserved_packets, 1, "the packet is reserved");
    assert_eq!(before.inflight_packets, 0);

    assert!(flush_pass(&flush, &endpoint, &ctx).await, "the send starts");
    tokio::time::timeout(Duration::from_secs(2), async {
        while flush.inflight() > 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("the panicking send returns its slot");

    let after = endpoint.lock().await.outbox_stats();
    assert_eq!(after.reserved_packets, 0, "the reservation is not leaked");
    assert_eq!(after.inflight_packets, 0);
    assert_eq!(after.dropped_packets, 1, "released as dropped");
    assert_eq!(
        endpoint.lock().await.sending_targets(),
        0,
        "the claim is released too"
    );
}

/// A send that reported its outcome must not release its claim again when the
/// ticket is dropped. While the endpoint was busy, that drop used to spawn a late
/// cleanup removing the claim of the next batch to the same peer, so a third batch
/// could leave while the second was still in flight.
#[tokio::test]
async fn a_committed_ticket_never_releases_the_next_batches_claim() {
    const PEER: [u8; 32] = [0xE1u8; 32];
    let shared = Arc::new(Mutex::new(StreamingDestination::new()));
    queue_packets(&mut *shared.lock().await, PEER, 1);
    let first = shared.lock().await.drain_outbound_claimed(8);
    assert_eq!(first.len(), 1, "the first batch is claimed");
    assert!(shared.lock().await.is_sending(&PEER));

    let inflight = Arc::new(std::sync::atomic::AtomicUsize::new(1));
    let mut ticket = SendTicket {
        endpoint: Arc::clone(&shared),
        target: PEER,
        inflight: Arc::clone(&inflight),
        reserved_packets: 1,
        reserved_bytes: 64,
        committed: false,
    };

    // The first send reports, so its results are applied and the task commits
    // the ticket.
    let _ = apply_flush_results(
        &shared,
        vec![FlushResult {
            target: PEER,
            sent: first,
            unsent: Vec::new(),
            dropped_packets: 0,
            dropped_bytes: 0,
        }],
    )
    .await;
    ticket.commit();
    assert!(
        !shared.lock().await.is_sending(&PEER),
        "the first claim is gone"
    );

    // The following batch for that peer is then drained and claimed.
    queue_packets(&mut *shared.lock().await, PEER, 1);
    let second = shared.lock().await.drain_outbound_claimed(8);
    assert_eq!(second.len(), 1, "the next batch is claimed");
    assert!(shared.lock().await.is_sending(&PEER));

    // The old ticket is dropped while the periodic loop still holds the endpoint.
    {
        let guard = shared.lock().await;
        drop(ticket);
        // A deferred cleanup, if one exists, queues on the busy endpoint here.
        tokio::task::yield_now().await;
        drop(guard);
    }
    tokio::time::sleep(Duration::from_millis(20)).await;
    assert_eq!(
        inflight.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "the drop still returns the worker slot"
    );
    assert!(
        shared.lock().await.is_sending(&PEER),
        "the second batch keeps its claim"
    );

    // A third packet remains waiting until the second batch reports.
    queue_packets(&mut *shared.lock().await, PEER, 1);
    assert!(
        shared.lock().await.drain_outbound_claimed(8).is_empty(),
        "the third batch cannot overtake the second"
    );
}

/// A ticket from a send that never reported, such as one panicking in the encoder
/// or tunnel path, releases the claim and the outbox reservation of every packet it
/// owned.
#[tokio::test]
async fn an_uncommitted_ticket_releases_its_claim_and_reservation() {
    const PEER: [u8; 32] = [0xE2u8; 32];
    let shared = Arc::new(Mutex::new(StreamingDestination::new()));
    {
        let mut ep = shared.lock().await;
        let stream = ep.create_outgoing_stream(PEER, 8080);
        let mut st = stream.lock().expect("stream");
        st.status = i2p_streaming::stream::StreamStatus::Open;
        st.send_stream_id = 10;
        st.recv_stream_id = 11;
        st.last_received_seqn = 0;
        st.send(b"payload");
    }
    let drained = shared.lock().await.drain_outbound_claimed(8);
    assert_eq!(drained.len(), 1, "the batch is claimed");
    let bytes: usize = drained.iter().map(|p| p.bytes.len()).sum();
    assert!(shared.lock().await.is_sending(&PEER));
    assert_eq!(shared.lock().await.outbox_stats().inflight_packets, 1);

    let inflight = Arc::new(std::sync::atomic::AtomicUsize::new(1));
    drop(SendTicket {
        endpoint: Arc::clone(&shared),
        target: PEER,
        inflight: Arc::clone(&inflight),
        reserved_packets: drained.len(),
        reserved_bytes: bytes,
        committed: false,
    });

    assert_eq!(
        inflight.load(std::sync::atomic::Ordering::Relaxed),
        0,
        "the worker slot is returned"
    );
    let stats = shared.lock().await.outbox_stats();
    assert_eq!(stats.reserved_packets, 0, "the reservation is released");
    assert_eq!(stats.inflight_packets, 0);
    assert_eq!(stats.dropped_packets, 1, "released as dropped");
    assert_eq!(
        shared.lock().await.sending_targets(),
        0,
        "and the claim is gone"
    );
}

/// A single scheduler pass in the precise form the periodic loop runs it: the
/// due packets are drained under the endpoint lock and the batches are then
/// handed to their tasks.
async fn flush_pass(
    flush: &StreamFlush,
    endpoint: &SharedStreaming,
    destination: &SharedDestination,
) -> bool {
    let queued = endpoint
        .lock()
        .await
        .drain_outbound_claimed(flush.capacity());
    flush.start([0x77u8; 32], destination, endpoint, queued)
}

/// A's first batch is already waiting for the transport when B's packets arrive. B
/// must leave at once because the loop does not await, and A's next packet must
/// wait for A's own send so its order survives.
#[tokio::test]
async fn a_slow_peer_does_not_hold_back_another_peers_next_batch() {
    const A: [u8; 32] = [0xA9u8; 32];
    const B: [u8; 32] = [0xB9u8; 32];
    let mut transport = test_transport();
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    transport
        .gates
        .lock()
        .expect("gates")
        .insert(A, Arc::clone(&gate));
    let (flush, notify) = test_flush(transport.send, 8);
    let ctx = flush_context();
    let shared = Arc::new(Mutex::new(StreamingDestination::new()));
    queue_packets(&mut *shared.lock().await, A, 1);

    // A's batch is in flight and held in the transport.
    assert!(flush_pass(&flush, &shared, &ctx).await, "A's batch starts");
    assert_eq!(flush.inflight(), 1);
    assert!(
        transport.sent.try_recv().is_err(),
        "A has not reached the peer yet"
    );

    // B's first packet arrives now, and it must not wait for A.
    queue_packets(&mut *shared.lock().await, B, 1);
    let started = std::time::Instant::now();
    assert!(flush_pass(&flush, &shared, &ctx).await, "B's batch starts");
    let (target, blocks) = tokio::time::timeout(Duration::from_secs(1), transport.sent.recv())
        .await
        .expect("B is served while A waits")
        .expect("reporter open");
    assert_eq!((target, blocks), (B, 1));
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "B did not wait for A's send"
    );
    // No send holds the endpoint, so the loop's timers run meanwhile.
    assert!(
        shared.try_lock().is_ok(),
        "the scheduler never holds the endpoint across a send"
    );
    assert!(
        flush.inflight() >= 1,
        "A's send is still in flight (B's may have finished already)"
    );

    // A's next packet waits for A's own send, preserving order within a peer.
    queue_packets(&mut *shared.lock().await, A, 1);
    assert!(
        !flush_pass(&flush, &shared, &ctx).await,
        "A's tail waits for A's send"
    );
    tokio::time::timeout(Duration::from_secs(1), async {
        while flush.inflight() > 1 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("B's send finished");
    {
        let endpoint = shared.lock().await;
        assert!(endpoint.is_sending(&A), "A is still claimed");
        assert!(!endpoint.is_sending(&B), "B's claim is gone");
    }

    // Releasing the transport finishes A's batch, and that completion wakes the
    // scheduler instead of letting A's tail sit until the idle tick.
    gate.add_permits(1);
    let (target, _) = tokio::time::timeout(Duration::from_secs(1), transport.sent.recv())
        .await
        .expect("A reaches the peer after the release")
        .expect("reporter open");
    assert_eq!(target, A);
    tokio::time::timeout(Duration::from_secs(1), notify.notified())
        .await
        .expect("the completion wakes the flush scheduler");
    assert!(
        flush_pass(&flush, &shared, &ctx).await,
        "A's tail is due now that its send finished"
    );
    gate.add_permits(1);
    let (target, _) = tokio::time::timeout(Duration::from_secs(1), transport.sent.recv())
        .await
        .expect("A's tail is served in its turn")
        .expect("reporter open");
    assert_eq!(target, A);
}

/// The periodic pass merely schedules sends. Even with A's batch stuck in the
/// transport the pass returns, so the next pass runs the timers and serves B; that
/// is the whole point of taking sends out of the loop.
#[tokio::test]
async fn the_periodic_pass_does_not_wait_for_a_slow_send() {
    const A: [u8; 32] = [0xABu8; 32];
    const B: [u8; 32] = [0xBCu8; 32];
    let mut transport = test_transport();
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    transport
        .gates
        .lock()
        .expect("gates")
        .insert(A, Arc::clone(&gate));
    let (flush, _notify) = test_flush(transport.send, 8);
    let registry = crate::dest::DestinationRegistry::new();
    let endpoint = Arc::new(Mutex::new(StreamingDestination::new()));
    queue_packets(&mut *endpoint.lock().await, A, 1);
    registry.add([0x9Au8; 32], hosted_with(Arc::clone(&endpoint)));
    let pools = crate::tunnel_pool::TunnelPoolManager::with_deficit_notify(Arc::new(
        tokio::sync::Notify::new(),
    ));
    let tunnels = TunnelManager::new();

    let started = std::time::Instant::now();
    let pass = tokio::time::timeout(
        Duration::from_secs(2),
        streaming_pass(&flush, &registry, &pools, &tunnels, false, &mut 0usize),
    )
    .await
    .expect("the pass must not wait for a send");
    assert!(pass, "A's send started");
    assert!(
        started.elapsed() < Duration::from_millis(500),
        "the pass returned while A's batch is still in the transport"
    );
    assert!(
        transport.sent.try_recv().is_err(),
        "A has not reached the peer yet"
    );

    // B's data arrives while A waits, and the very next pass serves it.
    queue_packets(&mut *endpoint.lock().await, B, 1);
    assert!(streaming_pass(&flush, &registry, &pools, &tunnels, false, &mut 0usize).await);
    let (target, _) = tokio::time::timeout(Duration::from_secs(1), transport.sent.recv())
        .await
        .expect("B is served while A waits")
        .expect("reporter open");
    assert_eq!(target, B);
    assert!(endpoint.lock().await.is_sending(&A), "A is still in flight");

    // The timer pass runs too, since the ACK and RTO walk is not behind a send.
    let timer_pass = std::time::Instant::now();
    streaming_pass(&flush, &registry, &pools, &tunnels, true, &mut 0usize).await;
    assert!(
        timer_pass.elapsed() < Duration::from_millis(500),
        "the timer pass ran while A's send is in flight"
    );
}

/// The router-wide budget bounds the pairs in flight. A pass with no free slot
/// takes nothing, leaving the packets in their queue position with their
/// reservation intact, and the next free slot serves the waiting peer.
#[tokio::test]
async fn the_flush_budget_bounds_the_pairs_in_flight() {
    const A: [u8; 32] = [0xAAu8; 32];
    const B: [u8; 32] = [0xBBu8; 32];
    let mut transport = test_transport();
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    transport
        .gates
        .lock()
        .expect("gates")
        .insert(A, Arc::clone(&gate));
    let (flush, _notify) = test_flush(transport.send, 1);
    let ctx = flush_context();
    let shared = Arc::new(Mutex::new(StreamingDestination::new()));
    queue_packets(&mut *shared.lock().await, A, 1);
    queue_packets(&mut *shared.lock().await, B, 1);

    assert!(flush_pass(&flush, &shared, &ctx).await, "A fills the slot");
    assert_eq!(flush.inflight(), 1);
    assert_eq!(flush.capacity(), 0);
    assert!(
        !flush_pass(&flush, &shared, &ctx).await,
        "no slot: B is not drained"
    );
    assert_eq!(shared.lock().await.sending_targets(), 1);
    assert_eq!(
        shared.lock().await.outbox().lock().expect("outbox").len(),
        1,
        "B's packet stays queued"
    );

    gate.add_permits(1);
    let (first, _) = tokio::time::timeout(Duration::from_secs(1), transport.sent.recv())
        .await
        .expect("A reaches the peer")
        .expect("reporter open");
    assert_eq!(first, A);
    tokio::time::timeout(Duration::from_secs(1), async {
        while flush.inflight() > 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("A's send returns its slot");
    assert_eq!(flush.capacity(), 1);
    assert!(
        flush_pass(&flush, &shared, &ctx).await,
        "B is served once a slot frees up"
    );
    let (target, _) = tokio::time::timeout(Duration::from_secs(1), transport.sent.recv())
        .await
        .expect("B is served")
        .expect("reporter open");
    assert_eq!(target, B);
}

/// A send that returns late applies its outcome to the endpoint generation that
/// drained it. A session replaced under the same hash must not inherit the old
/// owner's requeued packets.
#[tokio::test]
async fn a_late_failure_requeues_into_the_generation_that_drained_it() {
    const PEER: [u8; 32] = [0xC9u8; 32];
    const HASH: [u8; 32] = [0x9Fu8; 32];
    let transport = test_transport();
    transport
        .failing
        .lock()
        .expect("failing")
        .insert(PEER);
    let (flush, _notify) = test_flush(transport.send, 8);
    let ctx = flush_context();

    let first = Arc::new(Mutex::new(StreamingDestination::new()));
    queue_packets(&mut *first.lock().await, PEER, 1);
    let registry = crate::dest::DestinationRegistry::new();
    registry.add(HASH, hosted_with(Arc::clone(&first)));
    assert!(flush_pass(&flush, &first, &ctx).await, "the send starts");

    // The session is replaced while its send is still out, and the new
    // generation has its own endpoint and its own queue.
    let second = Arc::new(Mutex::new(StreamingDestination::new()));
    registry.add(HASH, hosted_with(Arc::clone(&second)));
    assert!(second.lock().await.outbox().lock().expect("outbox").is_empty());

    // The old owner's send fails and returns its report.
    tokio::time::timeout(Duration::from_secs(2), async {
        while first.lock().await.sending_targets() > 0 {
            tokio::time::sleep(Duration::from_millis(2)).await;
        }
    })
    .await
    .expect("the failed send reports back");

    let old = first.lock().await;
    assert_eq!(
        old.outbox().lock().expect("outbox").len(),
        1,
        "the old generation keeps its own packet for a later attempt"
    );
    assert!(
        old.requeue.contains_key(&PEER),
        "and pauses its own peer, not the new session's"
    );
    drop(old);
    let new = second.lock().await;
    assert!(
        new.outbox().lock().expect("outbox").is_empty(),
        "the new generation did not inherit the old owner's packets"
    );
    assert_eq!(new.sending_targets(), 0, "and holds no claim for it");
    drop(new);
    let (hosted, _generation) = registry.get_with_generation(&HASH).expect("hosted");
    assert!(
        hosted
            .streaming
            .as_ref()
            .is_some_and(|s| Arc::ptr_eq(s, &second)),
        "the registration still serves the new generation"
    );
}

/// A 40 KiB incompressible packet, sent as one batch of its own so a test can
/// make the transport fail between packets of one peer.
fn noise_packet(seq: u8) -> Vec<u8> {
    let mut bytes = vec![0u8; 40 * 1024];
    bytes[0] = seq;
    rand::TryRng::try_fill_bytes(&mut rand::rngs::SysRng, &mut bytes[1..]).expect("OS CSPRNG");
    bytes
}

/// A batch the transport refuses stops the sequence, and everything after it comes
/// back for a later attempt instead of being sent out of order.
#[tokio::test]
async fn a_refused_batch_returns_the_rest_of_the_order() {
    const PEER: [u8; 32] = [0xD9u8; 32];
    let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let send: BatchSender = {
        let calls = Arc::clone(&calls);
        Arc::new(move |batch: SendBatch| {
            let n = calls.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let blocks = batch.blocks.len();
            Box::pin(async move {
                assert_eq!(blocks, 1, "one 40 KiB packet per batch");
                if n >= 1 {
                    anyhow::bail!("test transport refused the batch");
                }
                Ok(())
            })
        })
    };
    let mut endpoint = StreamingDestination::new();
    {
        let outbox = endpoint.outbox();
        let mut q = outbox.lock().expect("outbox");
        for seq in 0..3u8 {
            q.push_back(i2p_streaming::OutboundPacket {
                dest: PEER,
                port: 8080,
                bytes: noise_packet(seq).into(),
                enqueued_ms: 0,
                enqueued_epoch: None,
                switch_outbound_tunnel: false,
            });
        }
    }
    // Each pass takes one 40 KiB packet under the per-peer drain budget.
    let mut packets = Vec::new();
    loop {
        let batch = endpoint.drain_outbound();
        if batch.is_empty() {
            break;
        }
        packets.extend(batch);
    }
    assert_eq!(packets.len(), 3);

    let ctx = flush_context();
    let result = send_target_batches(&send, [0x77u8; 32], &ctx, PEER, packets).await;
    assert_eq!(result.sent.len(), 1, "the first batch went out");
    assert_eq!(result.unsent.len(), 2, "the rest waits");
    assert_eq!(
        result.unsent.iter().map(|p| p.bytes[0]).collect::<Vec<_>>(),
        vec![1, 2],
        "and keeps its order"
    );
    assert_eq!(result.dropped_packets, 0);
    assert_eq!(
        calls.load(std::sync::atomic::Ordering::Relaxed),
        2,
        "the sequence stopped at the failure"
    );
}

// Local mixed-load bench.

/// A single streaming packet as seen on the wire by the bench transport.
#[derive(Debug, Clone)]
struct BenchWirePacket {
    recv_stream_id: u32,
    seqn: u32,
    payload_len: usize,
    is_syn: bool,
}

/// A pure ACK carries no payload and none of the connection-control flags,
/// namely SYN, CLOSE, RESET and ECHO.
fn bench_is_pure_ack(p: &i2p_streaming::Packet) -> bool {
    p.payload_len() == 0 && !p.is_syn() && !p.is_close() && !p.is_reset() && !p.is_echo()
}

fn bench_endpoint(
    me: &i2p_core::destination::LocalDestination,
    ids: &i2p_streaming::stream::RemoteIdentityMap,
) -> StreamingDestination {
    let mut ep = StreamingDestination::new();
    ep.set_local_identity(me.identity.to_bytes(), me.signing_key.to_bytes().to_vec());
    ep.set_remote_identity_source(ids.clone());
    ep.set_mtu(i2p_streaming::STREAMING_MTU_RATCHETS);
    ep
}

fn bench_quantiles(samples: &[u64]) -> (u64, u64, u64, u64) {
    let mut v = samples.to_vec();
    v.sort_unstable();
    if v.is_empty() {
        return (0, 0, 0, 0);
    }
    let q = |p: f64| -> u64 {
        let rank = ((v.len() as f64) * p).ceil().max(1.0) as usize;
        v[rank.saturating_sub(1).min(v.len() - 1)]
    };
    (q(0.50), q(0.95), q(0.99), *v.last().unwrap())
}

#[derive(Debug, Default)]
struct LoadAStats {
    control_waits_ms: Vec<u64>,
    syn_waits_ms: Vec<u64>,
    ack_waits_ms: Vec<u64>,
    data_waits_ms: Vec<u64>,
    ttfb_ms: Vec<u64>,
    syn_sent: usize,
    retransmits: usize,
    upload_received: usize,
    short_ok: usize,
    short_total: usize,
    monotonic_ok: bool,
    elapsed_ms: u128,
    console_polls: usize,
}

/// A continuous long HTTP POST upload runs beside parallel short GET requests
/// through the real outbox, `StreamFlush` batching and the router's outbound
/// bandwidth limiter. `same_dest` selects whether the short requests share the long
/// transfer's remote destination, and `out_kbps = 0` selects the unlimited mode.
async fn bench_load_a(same_dest: bool, out_kbps: u32, with_console: bool) -> LoadAStats {
    use i2p_core::destination::LocalDestination;
    use i2p_crypto::ratchet_payload::PayloadBlock;
    use i2p_streaming::stream::RemoteIdentityMap;
    use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
    use std::sync::Mutex as StdMutex;

    const SHORT_COUNT: usize = 24;
    const UPLOAD_LEN: usize = 128 * 1024;

    let alice = LocalDestination::generate();
    let bob = LocalDestination::generate();
    let carol = LocalDestination::generate();
    let ids: RemoteIdentityMap = Default::default();
    {
        let mut map = ids.lock().expect("remote ids");
        for d in [&alice, &bob, &carol] {
            map.insert(*d.ident_hash(), d.identity.to_bytes());
        }
    }
    let client = Arc::new(Mutex::new(bench_endpoint(&alice, &ids)));
    let origin_a = Arc::new(Mutex::new(bench_endpoint(&bob, &ids)));
    let origin_b = Arc::new(Mutex::new(bench_endpoint(&carol, &ids)));
    let outbox_notify = Arc::new(tokio::sync::Notify::new());
    client.lock().await.set_outbox_notify(Arc::clone(&outbox_notify));
    origin_a
        .lock()
        .await
        .set_outbox_notify(Arc::clone(&outbox_notify));
    origin_b
        .lock()
        .await
        .set_outbox_notify(Arc::clone(&outbox_notify));
    let client_hash = *alice.ident_hash();
    let bob_hash = *bob.ident_hash();
    let carol_hash = *carol.ident_hash();
    let long_target = bob_hash;
    let short_target = if same_dest { bob_hash } else { carol_hash };

    let keys = i2p_crypto::keys::RouterKeys::generate();
    let (pk, sk) = keys.router_identity();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pk, &sk);
    let ctx = crate::context::RouterContext::new(
        identity,
        keys,
        i2p_config::ConfigBuilder::default().build(),
    );
    if out_kbps > 0 {
        ctx.set_bandwidth_limits_with_burst(0, 0, out_kbps, out_kbps);
        // The limiter begins with one second of burst tokens; spending them first
        // lets the measured run start inside the shaped regime.
        let burst = out_kbps as usize * 1024;
        ctx.bandwidth()
            .reserve_out(burst, crate::bandwidth::SendClass::Local)
            .await
            .commit();
    }

    let wire: Arc<StdMutex<Vec<BenchWirePacket>>> = Arc::new(StdMutex::new(Vec::new()));
    let origins: Vec<([u8; 32], Arc<Mutex<StreamingDestination>>)> = vec![
        (bob_hash, Arc::clone(&origin_a)),
        (carol_hash, Arc::clone(&origin_b)),
    ];
    let sender_ctx = ctx.clone();
    let sender_wire = Arc::clone(&wire);
    let send: BatchSender = Arc::new(move |batch: SendBatch| {
        let ctx = sender_ctx.clone();
        let wire = Arc::clone(&sender_wire);
        let origins = origins.clone();
        let target = batch.target;
        Box::pin(async move {
            // The batch is paced through the real router outbound limiter.
            let bytes: usize = batch
                .blocks
                .iter()
                .map(|b| match b {
                    PayloadBlock::GarlicClove(body) => body.len() + 3,
                    _ => 0,
                })
                .sum();
            if bytes > 0 {
                ctx.bandwidth()
                    .reserve_out(bytes, crate::bandwidth::SendClass::Local)
                    .await
                    .commit();
            }
            for block in &batch.blocks {
                let PayloadBlock::GarlicClove(body) = block else {
                    continue;
                };
                let Some(clove) = i2p_i2np::garlic::parse_ecies_clove(body) else {
                    continue;
                };
                let Some((_, _, _, packet_bytes)) =
                    i2p_i2np::i2cp::decode_i2cp_payload(&clove.payload, i2p_streaming::MAX_PACKET_SIZE)
                else {
                    continue;
                };
                if let Ok(p) = i2p_streaming::Packet::from_bytes(&packet_bytes) {
                    wire.lock().expect("wire log").push(BenchWirePacket {
                        recv_stream_id: p.recv_stream_id(),
                        seqn: p.seqn(),
                        payload_len: p.payload_len(),
                        is_syn: p.is_syn(),
                    });
                }
                if let Some((_, origin)) = origins.iter().find(|(h, _)| *h == target) {
                    origin
                        .lock()
                        .await
                        .handle_data_message_payload(&packet_bytes, &client_hash);
                }
            }
            Ok(())
        })
    });

    let (flush, _notify) = test_flush(send, 32);
    let destination = flush_context();
    let pool = [0x77u8; 32];

    let control_waits_ms: Arc<StdMutex<Vec<u64>>> = Arc::new(StdMutex::new(Vec::new()));
    let syn_waits_ms: Arc<StdMutex<Vec<u64>>> = Arc::new(StdMutex::new(Vec::new()));
    let ack_waits_ms: Arc<StdMutex<Vec<u64>>> = Arc::new(StdMutex::new(Vec::new()));
    let data_waits_ms: Arc<StdMutex<Vec<u64>>> = Arc::new(StdMutex::new(Vec::new()));
    let stop = Arc::new(AtomicBool::new(false));
    let console_polls = Arc::new(AtomicUsize::new(0));
    let console_task = if with_console {
        use crate::web_console::{WebConsole, WebConsoleConfig};
        let console = WebConsole::new(WebConsoleConfig {
            enabled: true,
            bind_address: "127.0.0.1".into(),
            port: 0,
            auth_password: String::new(),
            ..Default::default()
        });
        console.set_router_context(ctx.clone()).await;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .expect("console listener");
        let addr = listener.local_addr().expect("console addr");
        console.spawn_accept_loop(listener);
        let stop = Arc::clone(&stop);
        let console_polls = Arc::clone(&console_polls);
        Some(tokio::spawn(async move {
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            while !stop.load(Ordering::Relaxed) {
                if let Ok(mut sock) = tokio::net::TcpStream::connect(addr).await {
                    let _ = sock
                        .write_all(
                            b"GET /api/status HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n",
                        )
                        .await;
                    let mut buf = [0u8; 8192];
                    let mut got = 0usize;
                    while let Ok(n) = sock.read(&mut buf).await {
                        if n == 0 {
                            break;
                        }
                        got += n;
                    }
                    if got > 0 {
                        console_polls.fetch_add(1, Ordering::Relaxed);
                    }
                }
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }))
    } else {
        None
    };
    let (accepted_tx, mut accepted_rx) =
        tokio::sync::mpsc::unbounded_channel::<(u8, Arc<std::sync::Mutex<i2p_streaming::Stream>>)>();

    let driver = {
        let client = Arc::clone(&client);
        let origin_a = Arc::clone(&origin_a);
        let origin_b = Arc::clone(&origin_b);
        let flush = flush.clone();
        let destination = destination.clone();
        let stop = Arc::clone(&stop);
        let control_waits_ms = Arc::clone(&control_waits_ms);
        let syn_waits_ms = Arc::clone(&syn_waits_ms);
        let ack_waits_ms = Arc::clone(&ack_waits_ms);
        let data_waits_ms = Arc::clone(&data_waits_ms);
        let outbox_notify = Arc::clone(&outbox_notify);
        tokio::spawn(async move {
            let mut last_tick = std::time::Instant::now();
            while !stop.load(Ordering::Relaxed) {
                if last_tick.elapsed() >= Duration::from_millis(1) {
                    client.lock().await.tick();
                    origin_a.lock().await.tick();
                    origin_b.lock().await.tick();
                    last_tick = std::time::Instant::now();
                }
                let capacity = flush.capacity();
                let queued = client.lock().await.drain_outbound_claimed(capacity);
                let mut busy = !queued.is_empty();
                if !queued.is_empty() {
                    let now_ms = i2p_metrics::now_ms();
                    let mut cw = control_waits_ms.lock().expect("control waits");
                    let mut sw = syn_waits_ms.lock().expect("syn waits");
                    let mut aw = ack_waits_ms.lock().expect("ack waits");
                    let mut dw = data_waits_ms.lock().expect("data waits");
                    for p in &queued {
                        let wait = if p.enqueued_ms != 0 {
                            now_ms.saturating_sub(p.enqueued_ms)
                        } else {
                            0
                        };
                        match i2p_streaming::Packet::from_bytes(&p.bytes) {
                            Ok(pk) if pk.is_syn() => {
                                cw.push(wait);
                                sw.push(wait);
                            }
                            Ok(pk) if bench_is_pure_ack(&pk) => {
                                cw.push(wait);
                                aw.push(wait);
                            }
                            _ => dw.push(wait),
                        }
                    }
                    drop(cw);
                    drop(sw);
                    drop(aw);
                    drop(dw);
                    flush.start(pool, &destination, &client, queued);
                }
                for (origin, origin_hash) in
                    [(&origin_a, bob_hash), (&origin_b, carol_hash)]
                {
                    let drained = origin.lock().await.drain_outbound();
                    if !drained.is_empty() {
                        busy = true;
                        let bytes: usize = drained.iter().map(|p| p.bytes.len()).sum();
                        {
                            let mut ep = client.lock().await;
                            for p in &drained {
                                ep.handle_data_message_payload(&p.bytes, &origin_hash);
                            }
                        }
                        origin
                            .lock()
                            .await
                            .note_outbound_sent(&client_hash, drained.len(), bytes);
                    }
                    let accepted = { origin.lock().await.accept_incoming() };
                    if let Some(stream) = accepted {
                        let _ = accepted_tx.send((0, stream));
                    }
                }
                if busy || flush.inflight() > 0 {
                    tokio::task::yield_now().await;
                } else {
                    tokio::select! {
                        _ = outbox_notify.notified() => {}
                        _ = tokio::time::sleep(Duration::from_millis(1)) => {}
                    }
                }
            }
        })
    };

    let upload_received: Arc<StdMutex<Vec<u8>>> = Arc::new(StdMutex::new(Vec::new()));
    let upload_done = Arc::new(AtomicBool::new(false));
    let short_served = Arc::new(AtomicUsize::new(0));
    let server = {
        let upload_received = Arc::clone(&upload_received);
        let upload_done = Arc::clone(&upload_done);
        let short_served = Arc::clone(&short_served);
        tokio::spawn(async move {
            while let Some((_which, stream)) = accepted_rx.recv().await {
                let upload_received = Arc::clone(&upload_received);
                let upload_done = Arc::clone(&upload_done);
                let short_served = Arc::clone(&short_served);
                tokio::spawn(async move {
                    let mut pending = Vec::new();
                    let mut buf = [0u8; 8192];
                    let mut header_end = None;
                    loop {
                        let (n, terminal) = {
                            let Ok(mut st) = stream.lock() else { return };
                            let n = st.read_some(&mut buf);
                            (n, n == 0 && st.status.is_terminal())
                        };
                        if n > 0 {
                            pending.extend_from_slice(&buf[..n]);
                        }
                        if header_end.is_none() {
                            header_end = pending
                                .windows(4)
                                .position(|w| w == b"\r\n\r\n")
                                .map(|p| p + 4);
                        }
                        if let Some(end) = header_end {
                            let head = String::from_utf8_lossy(&pending[..end]).to_string();
                            if head.starts_with("GET ") {
                                if let Ok(mut st) = stream.lock() {
                                    st.send(
                                        b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\npong",
                                    );
                                    st.close();
                                }
                                short_served.fetch_add(1, Ordering::SeqCst);
                                return;
                            }
                            if head.starts_with("POST ") {
                                let content_len = head
                                    .lines()
                                    .find_map(|line| {
                                        let (k, v) = line.split_once(':')?;
                                        k.eq_ignore_ascii_case("content-length")
                                            .then(|| v.trim().parse::<usize>().ok())
                                            .flatten()
                                    })
                                    .unwrap_or(0);
                                if pending.len() >= end + content_len {
                                    upload_received
                                        .lock()
                                        .expect("upload buffer")
                                        .extend_from_slice(&pending[end..end + content_len]);
                                    upload_done.store(true, Ordering::SeqCst);
                                    if let Ok(mut st) = stream.lock() {
                                        st.send(
                                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
                                        );
                                        st.close();
                                    }
                                    return;
                                }
                            }
                        }
                        if terminal {
                            return;
                        }
                        tokio::task::yield_now().await;
                    }
                });
            }
        })
    };

    let upload_payload: Vec<u8> = (0..UPLOAD_LEN)
        .map(|i| ((i * 31 + 7) % 251) as u8)
        .collect();
    let mut upload_request = format!(
        "POST /upload HTTP/1.1\r\nHost: bench\r\nContent-Length: {UPLOAD_LEN}\r\nConnection: close\r\n\r\n"
    )
    .into_bytes();
    upload_request.extend_from_slice(&upload_payload);

    let started = std::time::Instant::now();
    let upload_stream = client.lock().await.create_outgoing_stream(long_target, 80);
    upload_stream
        .lock()
        .expect("upload stream")
        .send(&upload_request);

    let mut short_joins = Vec::with_capacity(SHORT_COUNT);
    for _ in 0..SHORT_COUNT {
        let client = Arc::clone(&client);
        short_joins.push(tokio::spawn(async move {
            let stream = client.lock().await.create_outgoing_stream(short_target, 80);
            let req = b"GET /short HTTP/1.1\r\nHost: bench\r\nConnection: close\r\n\r\n";
            let started = std::time::Instant::now();
            stream.lock().expect("short stream").send(req);
            let mut head = Vec::new();
            let mut buf = [0u8; 1024];
            let mut first = None;
            let mut ok = false;
            while started.elapsed() < Duration::from_secs(10) {
                let (n, terminal) = {
                    let Ok(mut st) = stream.lock() else { break };
                    let n = st.read_some(&mut buf);
                    (n, n == 0 && st.status.is_terminal())
                };
                if n > 0 {
                    if first.is_none() {
                        first = Some(started.elapsed().as_millis() as u64);
                    }
                    head.extend_from_slice(&buf[..n]);
                    if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
                        if head.len() >= pos + 4 + 4 {
                            ok = head.ends_with(b"pong");
                            break;
                        }
                    }
                }
                if terminal {
                    break;
                }
                tokio::task::yield_now().await;
            }
            (first.unwrap_or(10_000), ok)
        }));
    }

    let mut stats = LoadAStats::default();
    for join in short_joins {
        let (ttfb, ok) = join.await.expect("short request task");
        stats.ttfb_ms.push(ttfb);
        stats.short_total += 1;
        if ok {
            stats.short_ok += 1;
        }
    }
    while !upload_done.load(Ordering::SeqCst) && started.elapsed() < Duration::from_secs(20)
    {
        tokio::task::yield_now().await;
    }
    stats.elapsed_ms = started.elapsed().as_millis();
    stats.console_polls = console_polls.load(Ordering::Relaxed);
    stop.store(true, Ordering::SeqCst);
    let _ = driver.await;
    if let Some(task) = console_task {
        task.abort();
    }
    server.abort();

    stats.upload_received = upload_received.lock().expect("upload").len();
    assert_eq!(
        &upload_received.lock().expect("upload")[..],
        &upload_payload[..],
        "every uploaded byte must arrive intact and in order"
    );
    stats.control_waits_ms = control_waits_ms.lock().expect("control waits").clone();
    stats.syn_waits_ms = syn_waits_ms.lock().expect("syn waits").clone();
    stats.ack_waits_ms = ack_waits_ms.lock().expect("ack waits").clone();
    stats.data_waits_ms = data_waits_ms.lock().expect("data waits").clone();
    assert_eq!(
        short_served.load(Ordering::SeqCst),
        SHORT_COUNT,
        "the origin saw every short request"
    );

    let wire = wire.lock().expect("wire log");
    stats.syn_sent = wire.iter().filter(|p| p.is_syn).count();
    let mut by_stream: std::collections::HashMap<u32, Vec<u32>> =
        std::collections::HashMap::new();
    for p in wire
        .iter()
        .filter(|p| p.is_syn || p.payload_len > 0)
    {
        by_stream.entry(p.recv_stream_id).or_default().push(p.seqn);
    }
    // Retransmissions can legally repeat a sequence number after newer packets,
    // but what must stay monotonic per stream is the order in which new sequence
    // numbers first leave the outbox.
    stats.monotonic_ok = by_stream.values().all(|seqs| {
        let mut seen = std::collections::HashSet::new();
        let mut last_new = None;
        for &seqn in seqs {
            if seen.insert(seqn) {
                if let Some(prev) = last_new {
                    if seqn <= prev {
                        return false;
                    }
                }
                last_new = Some(seqn);
            }
        }
        true
    });
    stats.retransmits = by_stream
        .values()
        .map(|seqs| {
            seqs.len()
                - seqs
                    .iter()
                    .collect::<std::collections::HashSet<_>>()
                    .len()
        })
        .sum();
    if !stats.monotonic_ok {
        for (stream, seqs) in &by_stream {
            println!("non-monotonic stream {stream:#x}: {seqs:?}");
        }
    }
    assert!(stats.monotonic_ok, "new packet sequence numbers must increase per stream");
    stats
}

#[tokio::test]
async fn mixed_load_a_streaming_bench_measurements() {
    for (label, same_dest, kbps, with_console) in [
        ("same/unlimited", true, 0u32, false),
        ("different/unlimited", false, 0u32, false),
        ("same/limited-128KBps", true, 128u32, false),
        ("different/limited-128KBps", false, 128u32, false),
        ("same/limited-128KBps/console", true, 128u32, true),
    ] {
        let stats = bench_load_a(same_dest, kbps, with_console).await;
        let (c50, c95, c99, cmax) = bench_quantiles(&stats.control_waits_ms);
        let (s50, s95, s99, smax) = bench_quantiles(&stats.syn_waits_ms);
        let (a50, a95, a99, amax) = bench_quantiles(&stats.ack_waits_ms);
        let (d50, d95, d99, dmax) = bench_quantiles(&stats.data_waits_ms);
        let (t50, t95, t99, tmax) = bench_quantiles(&stats.ttfb_ms);
        println!(
            "LOAD A [{label}] elapsed={}ms upload={}B short_ok={}/{} syn={} retransmits={} console_polls={} \
             control_wait_ms(n={}) p50={c50} p95={c95} p99={c99} max={cmax} \
             syn_wait_ms(n={}) p50={s50} p95={s95} p99={s99} max={smax} \
             ack_wait_ms(n={}) p50={a50} p95={a95} p99={a99} max={amax} \
             data_wait_ms(n={}) p50={d50} p95={d95} p99={d99} max={dmax} \
             ttfb_ms(n={}) p50={t50} p95={t95} p99={t99} max={tmax}",
            stats.elapsed_ms,
            stats.upload_received,
            stats.short_ok,
            stats.short_total,
            stats.syn_sent,
            stats.retransmits,
            stats.console_polls,
            stats.control_waits_ms.len(),
            stats.syn_waits_ms.len(),
            stats.ack_waits_ms.len(),
            stats.data_waits_ms.len(),
            stats.ttfb_ms.len(),
        );
        assert_eq!(stats.short_ok, stats.short_total, "{label}: short GETs responded");
        assert_eq!(stats.upload_received, 128 * 1024, "{label}: upload complete");
        assert!(stats.monotonic_ok, "{label}: per-stream sequence order");
        assert!(stats.syn_sent > stats.short_total, "{label}: every SYN seen");
        if with_console {
            assert!(stats.console_polls > 0, "{label}: console polled status");
        }
        assert!(
            stats.ttfb_ms.iter().all(|&ms| ms < 5_000),
            "{label}: short GET TTFB must not stall"
        );
    }
}
