#[allow(unused_imports)]
use super::*;

mod core_tests {
    use super::*;
    use crate::STREAMING_MTU_RATCHETS;

    /// A synthetic peer for incoming streams: its destination hash identifies
    /// the ratchet-authenticated sender, while the full identity travels in the
    /// FROM option.
    fn peer_identity(seed: u8) -> i2p_core::IdentityEx {
        i2p_core::IdentityEx::new_ed25519_x25519(&[seed; 32], &[seed ^ 0x5A; 32])
    }

    /// An incoming SYN carrying the mandatory FROM option, as the stream protocol
    /// requires of a peer opening a connection.
    fn syn_from(identity: &i2p_core::IdentityEx, recv_id: u32) -> Packet {
        let options = identity.to_bytes();
        Packet::new_header(
            0,
            recv_id,
            0,
            0,
            &[],
            PACKET_FLAG_SYNCHRONIZE | PACKET_FLAG_FROM_INCLUDED,
            0,
            &options,
        )
    }

    /// The environment override is read once per process, so its parsing rules, the
    /// default, the clamp and the override, live in a small function of their own
    /// that can be tested directly.
    #[test]
    fn parse_initial_rto_ms_defaults_clamps_and_applies() {
        assert_eq!(parse_initial_rto_ms(None), INITIAL_SYN_RTO);
        assert_eq!(parse_initial_rto_ms(Some("")), INITIAL_SYN_RTO);
        assert_eq!(parse_initial_rto_ms(Some("nonsense")), INITIAL_SYN_RTO);
        assert_eq!(
            parse_initial_rto_ms(Some("999")),
            INITIAL_SYN_RTO,
            "a sub-second RTO is ignored: it would burn the resend budget in seconds"
        );
        assert_eq!(parse_initial_rto_ms(Some("3000")), 3000);
        assert_eq!(
            INITIAL_RTO, 9000,
            "the established-stream ceiling stays at the reference value"
        );
        assert!(
            parse_initial_rto_ms(None) < INITIAL_RTO,
            "start-up must give up a dead lease sooner than the data-path ceiling"
        );
    }

    /// The pacing comparison is driven by `I2P_STREAM_PACING=0`; every other value,
    /// and an absent variable as well, must leave pacing enabled.
    #[test]
    fn parse_pacing_disabled_only_accepts_zero() {
        assert!(!parse_pacing_disabled(None));
        assert!(!parse_pacing_disabled(Some("")));
        assert!(!parse_pacing_disabled(Some("1")));
        assert!(!parse_pacing_disabled(Some("off")));
        assert!(parse_pacing_disabled(Some("0")));
    }

    /// The age of the head of the send buffer is what reveals that the application
    /// wrote while the network did not move; depth alone cannot distinguish that
    /// stillness from an ordinary burst.
    #[test]
    fn send_buffer_reports_the_age_of_its_head() {
        let mut q = SendBufferQueue::new();
        let now = now_ms();
        assert_eq!(q.oldest_age_ms(now), 0, "an empty queue has no age");
        q.add(SendBuffer {
            data: b"first".to_vec(),
            offset: 0,
            queued_ms: now.saturating_sub(3_000),
        });
        q.add(SendBuffer::new(b"second".to_vec()));
        assert!(
            q.oldest_age_ms(now) >= 3_000,
            "the head, not the tail, sets the age: {}",
            q.oldest_age_ms(now)
        );
        assert_eq!(q.len(), 2);
        assert_eq!(q.size(), 11);
    }

    /// The client pumps wait on `read_notify` and `write_notify` rather than
    /// polling, so an arriving packet, a terminal status and a shrinking send
    /// buffer must each ring those notifications.
    #[tokio::test]
    async fn read_and_write_notifications_fire_on_the_events_the_pumps_wait_for() {
        let mut st = Stream::new_outgoing(new_outbox(), [8u8; 32], 80);
        let read = st.read_notify();
        let write = st.write_notify();

        // Nothing is readable yet, so the reader must remain parked, however long the pause.
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), read.notified())
                .await
                .is_err(),
            "an idle stream must not wake its reader"
        );

        // A data packet arrives and wakes it from that wait.
        let mut data = Packet::new_header(0, st.recv_stream_id, 0, 0, &[], 0, 0, &[]);
        data.append_payload(b"payload");
        st.handle_next_packet(data);
        tokio::time::timeout(std::time::Duration::from_millis(50), read.notified())
            .await
            .expect("delivered bytes wake the reader");
        let mut buf = [0u8; 16];
        assert_eq!(st.read_some(&mut buf), 7);

        // The `send` call hands the bytes to the SYN at once, since the first packet
        // is unpaced, which empties the buffer and wakes a writer that had paused.
        st.send(&vec![b'x'; 4096]);
        assert_eq!(st.send_buffered_bytes(), 0, "the SYN carries the chunk");
        tokio::time::timeout(std::time::Duration::from_millis(50), write.notified())
            .await
            .expect("a shrinking send buffer wakes the writer");

        // A terminal status releases a reader that has been waiting for bytes which will never come.
        st.set_status(StreamStatus::Reset);
        tokio::time::timeout(std::time::Duration::from_millis(50), read.notified())
            .await
            .expect("a terminal status wakes the reader");
    }

    /// A bridge waiting for the handshake follows the status notification, which
    /// fires on every transition, `Open` and `Closing` included, and not only on
    /// terminal states.
    #[tokio::test]
    async fn status_transitions_wake_a_waiting_bridge() {
        let mut st = Stream::new_outgoing(new_outbox(), [9u8; 32], 80);
        let status = st.status_notify();

        // Registration must come before the action, for `notify_waiters` keeps no
        // permit for a waiter that arrives afterward and the transition would be
        // lost.
        let mut woken = Box::pin(status.notified());
        woken.as_mut().enable();
        st.set_status(StreamStatus::Connecting);
        tokio::time::timeout(std::time::Duration::from_millis(50), &mut woken)
            .await
            .expect("New → Connecting wakes the waiter");

        let mut woken = Box::pin(status.notified());
        woken.as_mut().enable();
        st.set_status(StreamStatus::Open);
        tokio::time::timeout(std::time::Duration::from_millis(50), &mut woken)
            .await
            .expect("Connecting → Open wakes the waiter");

        let mut woken = Box::pin(status.notified());
        woken.as_mut().enable();
        st.set_status(StreamStatus::Open);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(20), &mut woken)
                .await
                .is_err(),
            "re-setting the current status is not a transition"
        );

        let mut woken = Box::pin(status.notified());
        woken.as_mut().enable();
        st.set_status(StreamStatus::Terminated);
        tokio::time::timeout(std::time::Duration::from_millis(50), &mut woken)
            .await
            .expect("a terminal status wakes the waiter");
    }

    /// When a local socket dies, the queued bytes must not linger alive until the
    /// reaper happens to pass.
    #[test]
    fn abort_releases_both_queues() {
        let mut st = Stream::new_outgoing(new_outbox(), [7u8; 32], 80);
        st.send(&vec![b'x'; 8192]);
        st.status = StreamStatus::Open;
        st.send(&vec![b'y'; 8192]);
        assert!(st.send_buffered_bytes() > 0);
        st.abort();
        assert_eq!(st.send_buffered_bytes(), 0);
        assert!(st.receive_queue.is_empty());
        assert_eq!(st.status, StreamStatus::Terminated);
    }

    /// The router's flush loop sleeps between passes, so an application write must
    /// wake it through the destination's notification, even on streams created
    /// after that notification was installed.
    #[tokio::test]
    async fn a_destination_endpoint_wakes_the_outbox_loop_when_a_stream_sends() {
        let notify = Arc::new(tokio::sync::Notify::new());
        let mut endpoint = StreamingDestination::new();
        endpoint.set_outbox_notify(Arc::clone(&notify));
        let first = endpoint.create_outgoing_stream([4u8; 32], 80);
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), notify.notified())
                .await
                .is_err(),
            "nothing queued yet"
        );
        first.lock().expect("lock").send(b"ping");
        tokio::time::timeout(std::time::Duration::from_millis(50), notify.notified())
            .await
            .expect("a queued packet wakes the flush loop");

        let second = endpoint.create_outgoing_stream([6u8; 32], 80);
        second.lock().expect("lock").send(b"pong");
        tokio::time::timeout(std::time::Duration::from_millis(50), notify.notified())
            .await
            .expect("streams created later adopt the notify");
    }

    /// A tick reports what is queued, both how many bytes the application wrote and
    /// how many live streams the table holds, yet it must not publish them, because
    /// the router folds every hosted destination's snapshot before writing the
    /// shared gauges.
    #[test]
    fn tick_reports_stream_backlog() {
        let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
            i2p_metrics::DiagGroup::Streaming,
        );
        let mut endpoint = StreamingDestination::new();
        let stream = endpoint.create_outgoing_stream([9u8; 32], 8080);
        {
            let mut st = stream.lock().unwrap();
            // The 64 KiB backlog is chosen so that one tick drains at most a segment of
            // it into the SYN, leaving most of the bytes still visible afterwards.
            st.send(&vec![7u8; 64 * 1024]);
        }
        let snap = endpoint.tick();

        assert_eq!(snap.live_streams, 1, "the stream is in the table");
        assert!(
            snap.send_bytes >= 4096,
            "the queued write is visible: {}",
            snap.send_bytes
        );
        assert!(snap.send_items >= 1);
    }

    /// Constructs one outbound packet for the requeue tests, with its destination and bytes chosen by the caller.
    fn out_pkt(dest: [u8; 32], bytes: impl Into<Bytes>) -> OutboundPacket {
        OutboundPacket {
            dest,
            port: 0,
            bytes: bytes.into(),
            enqueued_ms: 0,
            enqueued_epoch: None,
            switch_outbound_tunnel: false,
        }
    }

    /// A packet the transport could not send returns to the front of the outbox
    /// in its original order, so the next flush retries it before anything newer
    /// has a chance to slip ahead.
    #[test]
    fn requeue_outbound_preserves_order() {
        let mut endpoint = StreamingDestination::new();
        let outbox = endpoint.outbox();
        for seq in 0..3u8 {
            outbox
                .lock()
                .unwrap()
                .push_back(out_pkt([1u8; 32], vec![seq]));
        }
        let drained = endpoint.drain_outbound();
        assert_eq!(drained.len(), 3);
        // Nothing newer than the requeued packets may jump ahead of them when the next flush begins.
        outbox
            .lock()
            .unwrap()
            .push_back(out_pkt([1u8; 32], vec![9]));
        let kept = endpoint.requeue_outbound(drained);
        assert_eq!(kept, 3);
        // Retries are paced, so an unresolvable peer does not provoke a lookup on every flush tick.
        assert!(endpoint.drain_outbound().is_empty());
        let after = endpoint.drain_outbound_at(now_ms() + MAX_REQUEUE_BACKOFF_MS);
        let order: Vec<Vec<u8>> = after.iter().map(|p| p.bytes.to_vec()).collect();
        assert_eq!(order, vec![vec![0], vec![1], vec![2], vec![9]]);
    }

    /// A send failure toward B pauses B alone; A's data and its quick ACK keep
    /// draining immediately, and B's queued packet does not spin the flush loop at
    /// its short cadence.
    #[test]
    fn requeue_pauses_only_the_failing_destination() {
        const A: [u8; 32] = [0xAA; 32];
        const B: [u8; 32] = [0xBB; 32];
        let mut endpoint = StreamingDestination::new();
        let outbox = endpoint.outbox();
        outbox.lock().unwrap().push_back(out_pkt(A, vec![0]));
        outbox.lock().unwrap().push_back(out_pkt(A, vec![1]));
        outbox.lock().unwrap().push_back(out_pkt(B, vec![0x10]));

        let drained = endpoint.drain_outbound_at(now_ms());
        assert_eq!(drained.len(), 3);
        // Only B's packet failed at the transport, while A's queue remained unbroken.
        let failed: Vec<OutboundPacket> =
            drained.into_iter().filter(|p| p.dest == B).collect();
        assert_eq!(endpoint.requeue_outbound(failed), 1);
        let state = endpoint.requeue.get(&B).copied().expect("B is paused");
        assert_eq!(state.backoff_ms, MIN_REQUEUE_BACKOFF_MS);
        assert!(
            !endpoint.requeue.contains_key(&A),
            "a healthy destination must not inherit the pause"
        );

        // A's next packet, the quick ACK owed to an inbound burst, drains at once.
        outbox.lock().unwrap().push_back(out_pkt(A, vec![0xFF]));
        let now = now_ms();
        let drained = endpoint.drain_outbound_at(now);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].dest, A);
        assert_eq!(&drained[0].bytes[..], &[0xFF]);

        // B remains queued without keeping the loop busy, its pause doing the patient work of waiting.
        assert!(!endpoint.has_pending_outbound_at(now));
        // Once its own pause expires, B is retried, as though the queue had only been holding its breath.
        let later = now + MAX_REQUEUE_BACKOFF_MS;
        assert!(endpoint.has_pending_outbound_at(later));
        let drained = endpoint.drain_outbound_at(later);
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].dest, B);
        // A flush that actually reaches the peer clears its backoff, returning the destination to its ordinary cadence.
        endpoint.note_outbound_sent(&B, 1, drained[0].bytes.len());
        assert!(endpoint.requeue.is_empty());
    }

    /// The caps are kept per destination, so one dead peer cannot starve
    /// another, while the outbox as a whole stays beneath its ceiling; a
    /// destination speaking to many unresolvable peers therefore cannot grow
    /// its memory without bound.
    #[test]
    fn requeue_caps_are_per_destination_and_total() {
        let mut endpoint = StreamingDestination::new();
        let outbox = endpoint.outbox();
        let flood = |dest: [u8; 32], n: u16| -> Vec<OutboundPacket> {
            (0..n)
                .map(|seq| {
                    let mut bytes = dest[0..2].to_vec();
                    bytes.extend_from_slice(&seq.to_be_bytes());
                    out_pkt(dest, bytes)
                })
                .collect()
        };

        // Each destination receives its own packet budget: one failed send may
        // return at most `MAX_REQUEUE_PACKETS_PER_PEER`, and the per-destination
        // cap bounds the queue across repeated rounds.
        assert_eq!(
            endpoint.requeue_outbound(flood([0x01; 32], 400)),
            MAX_REQUEUE_PACKETS_PER_PEER
        );
        let mut owned = MAX_REQUEUE_PACKETS_PER_PEER;
        while owned < MAX_REQUEUE_PACKETS_PER_DEST {
            let kept = endpoint.requeue_outbound(flood([0x01; 32], 400));
            assert_eq!(kept, MAX_REQUEUE_PACKETS_PER_PEER);
            owned += kept;
        }
        assert_eq!(
            endpoint.requeue_outbound(flood([0x01; 32], 400)),
            0,
            "the per-destination cap holds across rounds"
        );
        assert_eq!(
            endpoint.requeue_outbound(flood([0x02; 32], 400)),
            MAX_REQUEUE_PACKETS_PER_PEER,
            "a second peer gets its own share of the budget"
        );
        assert_eq!(
            outbox.lock().unwrap().len(),
            MAX_REQUEUE_PACKETS_PER_DEST + MAX_REQUEUE_PACKETS_PER_PEER
        );

        // A healthy destination still drains while both failing destinations remain paused.
        outbox.lock().unwrap().push_back(out_pkt([0x03; 32], vec![7]));
        let drained = endpoint.drain_outbound_at(now_ms());
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].dest, [0x03; 32]);

        // The per-destination byte budget holds as well: 100 KiB packets meet a 256 KiB cap.
        let big: Vec<OutboundPacket> = (0..3)
            .map(|i| out_pkt([0x04; 32], vec![i as u8; 100 * 1024]))
            .collect();
        assert_eq!(endpoint.requeue_outbound(big), 2);

        // The total ceiling also holds however many peers are dead, which is why the rounds are repeated until the per-round share is no longer the binding limit.
        for _ in 0..4 {
            for i in 0..8u8 {
                endpoint.requeue_outbound(flood([0x10 + i; 32], 400));
            }
        }
        let len = outbox.lock().unwrap().len();
        assert!(len <= MAX_REQUEUE_PACKETS_TOTAL, "outbox bounded: {len}");
        let bytes: usize = outbox.lock().unwrap().iter().map(|p| p.bytes.len()).sum();
        assert!(
            bytes <= MAX_REQUEUE_BYTES_TOTAL,
            "outbox bytes bounded: {bytes}"
        );
        assert!(
            i2p_metrics::METRICS.stream_outbox_dropped.get() > 0,
            "dropped packets are visible in the metrics"
        );
    }

    // Every (local, remote) peer pair allows one ordered send at a time.

    /// The claiming drain marks the peers it has taken, every later drain leaves
    /// their packets where they lie, the plain path included, and releasing the
    /// claim hands the queue back in its original order.
    #[test]
    fn a_claimed_target_keeps_its_packets_until_the_claim_is_released() {
        const A: [u8; 32] = [0xA7; 32];
        const B: [u8; 32] = [0xB7; 32];
        const C: [u8; 32] = [0xC7; 32];
        let mut endpoint = StreamingDestination::new();
        let outbox = endpoint.outbox();
        outbox.lock().unwrap().push_back(out_pkt(A, vec![0]));
        outbox.lock().unwrap().push_back(out_pkt(B, vec![1]));
        outbox.lock().unwrap().push_back(out_pkt(A, vec![2]));

        let first = endpoint.drain_outbound_claimed(usize::MAX);
        assert_eq!(first.len(), 3, "both peers drain in one pass");
        assert_eq!(endpoint.sending_targets(), 2, "both are claimed");

        // Newer packets of a claimed peer must wait, for a second send would overtake the one still in flight.
        outbox.lock().unwrap().push_back(out_pkt(A, vec![3]));
        outbox.lock().unwrap().push_back(out_pkt(B, vec![4]));
        outbox.lock().unwrap().push_back(out_pkt(C, vec![5]));
        let second = endpoint.drain_outbound();
        let peers: Vec<[u8; 32]> = second.iter().map(|p| p.dest).collect();
        assert_eq!(peers, vec![C], "only the unclaimed peer drains");

        // Once A's send has finished, its queue moves again, and still in order.
        endpoint.release_outbound_claim(&A);
        assert_eq!(endpoint.sending_targets(), 1);
        let third = endpoint.drain_outbound();
        assert_eq!(third.len(), 1);
        assert_eq!(third[0].dest, A);
        assert_eq!(&third[0].bytes[..], &[3]);

        // B stays blocked until its own send reports back, holding its packets in patient order.
        assert!(endpoint.drain_outbound().is_empty());
        endpoint.release_outbound_claim(&B);
        let fourth = endpoint.drain_outbound();
        assert_eq!(fourth.len(), 1);
        assert_eq!(fourth[0].dest, B);
        assert_eq!(&fourth[0].bytes[..], &[4]);
        assert_eq!(endpoint.sending_targets(), 0);
    }

    /// The claiming drain takes at most as many peers as the caller has worker
    /// slots, and a peer it does not take keeps all of its packets, so nothing of
    /// that peer can leave out of order.
    #[test]
    fn a_claimed_drain_stops_at_the_advertised_target_count() {
        const A: [u8; 32] = [0xA8; 32];
        const B: [u8; 32] = [0xB8; 32];
        const C: [u8; 32] = [0xC8; 32];
        let mut endpoint = StreamingDestination::new();
        let outbox = endpoint.outbox();
        for (dest, seq) in [(A, 0u8), (B, 1), (C, 2), (C, 3)] {
            outbox.lock().unwrap().push_back(out_pkt(dest, vec![seq]));
        }

        let first = endpoint.drain_outbound_claimed(2);
        let peers: Vec<[u8; 32]> = first.iter().map(|p| p.dest).collect();
        assert_eq!(peers, vec![A, B], "queue order decides which peers go");
        assert_eq!(endpoint.sending_targets(), 2);
        let rest: Vec<u8> = outbox.lock().unwrap().iter().map(|p| p.bytes[0]).collect();
        assert_eq!(rest, vec![2, 3], "C waits whole, in order");

        // With no slot there is no work: the loop skips the drain entirely once its budget is spent, and this pass also takes nothing.
        assert!(endpoint.drain_outbound_claimed(0).is_empty());

        endpoint.release_outbound_claim(&A);
        let third = endpoint.drain_outbound_claimed(1);
        assert_eq!(third.len(), 2, "C drains once a slot frees up");
        assert!(third.iter().all(|p| p.dest == C));
        assert_eq!(endpoint.sending_targets(), 2, "A's claim is gone, C's is new");
    }

    // Fair turns are kept for the tail of the round-robin.

    /// Four active addressees can spend the whole per-pass packet budget, leaving
    /// the short request at the tail of the round-robin without a turn. The peers
    /// that just spent the budget are moved behind it, so the request is served on
    /// the very next pass instead of waiting for those four others to drain
    /// completely.
    #[test]
    fn outbox_serves_the_short_request_before_the_peers_that_used_the_pass() {
        const A: [u8; 32] = [0x71; 32];
        const B: [u8; 32] = [0x72; 32];
        const C: [u8; 32] = [0x73; 32];
        const D: [u8; 32] = [0x74; 32];
        const E: [u8; 32] = [0x75; 32];
        let mut endpoint = StreamingDestination::new();
        {
            let outbox = endpoint.outbox();
            let mut q = outbox.lock().expect("outbox");
            for dest in [A, B, C, D] {
                for seq in 0..200u8 {
                    q.push_back(out_pkt(dest, vec![seq; 64]));
                }
            }
            q.push_back(out_pkt(E, b"short".to_vec()));
        }

        let first = endpoint.drain_outbound_at(0);
        assert_eq!(
            first.len(),
            MAX_DRAIN_PACKETS_PER_PASS,
            "the four active addressees take the whole pass"
        );
        assert!(
            first.iter().all(|p| p.dest != E),
            "the short request does not fit next to them"
        );
        for dest in [A, B, C, D] {
            let seqs: Vec<u8> = first
                .iter()
                .filter(|p| p.dest == dest)
                .map(|p| p.bytes[0])
                .collect();
            assert_eq!(seqs.len(), MAX_DRAIN_PACKETS_PER_PEER, "one share each");
            assert!(seqs.windows(2).all(|w| w[0] < w[1]), "FIFO inside a peer");
        }

        let second = endpoint.drain_outbound_at(0);
        assert_eq!(second.len(), MAX_DRAIN_PACKETS_PER_PASS);
        assert_eq!(
            second[0].dest, E,
            "the addressee that got no turn is served first"
        );
        // The peers follow in their turn, and a share that the remaining budget
        // covers only in part, with D receiving 63, continues in order on the next
        // pass.
        for dest in [A, B, C, D] {
            let seqs: Vec<u8> = second
                .iter()
                .filter(|p| p.dest == dest)
                .map(|p| p.bytes[0])
                .collect();
            assert_eq!(
                seqs.first().copied(),
                Some(MAX_DRAIN_PACKETS_PER_PEER as u8),
                "the remainder starts where the previous pass stopped"
            );
            assert!(seqs.windows(2).all(|w| w[0] < w[1]), "FIFO inside a peer");
        }
        let rest = outbox_len(&endpoint);
        assert_eq!(
            rest,
            4 * 200 + 1 - first.len() - second.len(),
            "every packet is either drained or still queued"
        );
    }

    /// Short control packets, SYNs and payload-less pure ACKs from other streams,
    /// receive a bounded head start over a long transfer's queued data bound for
    /// the same destination, while each stream's own FIFO order stays intact and
    /// data keeps most of the pass.
    #[test]
    fn outbox_prioritizes_short_control_packets_between_streams_only() {
        const PEER: [u8; 32] = [0x7Au8; 32];
        fn pkt(
            send_stream_id: u32,
            recv_stream_id: u32,
            seqn: u32,
            flags: u16,
            payload: usize,
        ) -> OutboundPacket {
            let mut p = Packet::new_header(
                send_stream_id,
                recv_stream_id,
                seqn,
                0,
                &[],
                flags,
                0,
                &[],
            );
            if payload > 0 {
                p.append_payload(&vec![0x44u8; payload]);
            }
            p.freeze();
            OutboundPacket {
                dest: PEER,
                port: 0,
                bytes: p.wire_bytes(),
                enqueued_ms: 0,
                enqueued_epoch: None,
                switch_outbound_tunnel: false,
            }
        }
        fn parsed(p: &OutboundPacket) -> Packet {
            Packet::from_bytes(&p.bytes).expect("valid test packet")
        }

        let mut endpoint = StreamingDestination::new();
        {
            let outbox = endpoint.outbox();
            let mut q = outbox.lock().expect("outbox");
            // Stream A carries a long transfer, with a pure ACK of its own between data packets 8 and 9 that must remain where it lies.
            for seqn in 1..=20u32 {
                q.push_back(pkt(0x11, 0xAA, seqn, 0, 1500));
                if seqn == 8 {
                    q.push_back(pkt(0x11, 0xAA, 0, 0, 0));
                }
            }
            // Behind A arrive stream B's SYN and stream C's pure ACK, both small enough to deserve a brief precedence.
            q.push_back(pkt(
                0,
                0xBB,
                0,
                PACKET_FLAG_SYNCHRONIZE,
                64,
            ));
            q.push_back(pkt(0x33, 0xCC, 0, 0, 0));
        }
        let drained = endpoint.drain_outbound_at(0);
        assert_eq!(drained.len(), 23, "one pass takes the whole small queue");
        assert_eq!(parsed(&drained[0]).recv_stream_id(), 0xBB, "B's SYN goes first");
        assert!(parsed(&drained[0]).is_syn());
        assert_eq!(
            parsed(&drained[1]).recv_stream_id(),
            0xCC,
            "C's pure ACK is promoted next"
        );
        assert_eq!(parsed(&drained[1]).payload_len(), 0);

        // The remainder is stream A in its original order: data packets 1..=8, A's
        // own pure ACK, then data packets 9..=20; that own ACK was not promoted
        // ahead of A's data, for a stream does not overtake itself.
        let tail: Vec<Packet> = drained[2..].iter().map(parsed).collect();
        assert!(tail.iter().all(|p| p.recv_stream_id() == 0xAA));
        let own_ack = tail
            .iter()
            .position(|p| p.payload_len() == 0)
            .expect("A's own ACK is still queued");
        assert_eq!(own_ack, 8, "A's ACK stays after its first eight data packets");
        let seqns: Vec<u32> = tail
            .iter()
            .filter(|p| p.payload_len() > 0)
            .map(|p| p.seqn())
            .collect();
        assert_eq!(seqns, (1..=20).collect::<Vec<_>>(), "A keeps its FIFO");

        // As a safeguard against floods, however many other-stream SYNs sit ahead of A's data, they spend only the bounded control share and leave room for data in the pass.
        let mut endpoint = StreamingDestination::new();
        {
            let outbox = endpoint.outbox();
            let mut q = outbox.lock().expect("outbox");
            for seqn in 1..=200u32 {
                q.push_back(pkt(0x11, 0xAA, seqn, 0, 1500));
            }
            for stream in 0..60u32 {
                q.push_back(pkt(
                    0,
                    0x1000 + stream,
                    0,
                    PACKET_FLAG_SYNCHRONIZE,
                    64,
                ));
            }
        }
        let drained = endpoint.drain_outbound_at(0);
        assert_eq!(
            drained.len(),
            MAX_DRAIN_PACKETS_PER_PEER,
            "the peer share bounds the pass"
        );
        let promoted = drained
            .iter()
            .take_while(|p| parsed(p).is_syn())
            .count();
        assert!(promoted > 0, "short connections do get promoted");
        assert!(
            promoted <= MAX_PRIORITY_CONTROL_PACKETS_PER_PASS,
            "the control share stays bounded: {promoted}"
        );
        let data = drained
            .iter()
            .filter(|p| parsed(p).recv_stream_id() == 0xAA && parsed(p).payload_len() > 0)
            .count();
        assert!(
            data >= MAX_DRAIN_PACKETS_PER_PEER - MAX_PRIORITY_CONTROL_PACKETS_PER_PASS,
            "the long stream keeps a regular share of every pass: {data}"
        );
    }

    /// With a single free worker slot the pass takes A and leaves B waiting; B must
    /// be the next pass's target rather than waiting for A's queue, which keeps
    /// refilling, to run dry.
    #[test]
    fn outbox_serves_the_waiting_addressee_before_the_peer_with_the_worker_slot() {
        const A: [u8; 32] = [0x76; 32];
        const B: [u8; 32] = [0x77; 32];
        let mut endpoint = StreamingDestination::new();
        {
            let outbox = endpoint.outbox();
            let mut q = outbox.lock().expect("outbox");
            for seq in 0..128u8 {
                q.push_back(out_pkt(A, vec![seq; 64]));
            }
            q.push_back(out_pkt(B, b"one".to_vec()));
        }

        let first = endpoint.drain_outbound_claimed(1);
        assert_eq!(first.len(), MAX_DRAIN_PACKETS_PER_PEER);
        assert!(
            first.iter().all(|p| p.dest == A),
            "the only worker serves the first addressee"
        );
        endpoint.release_outbound_claim(&A);

        let second = endpoint.drain_outbound_claimed(1);
        assert_eq!(second.len(), 1, "the waiting addressee is served next");
        assert_eq!(second[0].dest, B);
        endpoint.release_outbound_claim(&B);

        let third = endpoint.drain_outbound_claimed(1);
        assert_eq!(third[0].dest, A, "the remainder follows in its turn");
        assert_eq!(third[0].bytes[0], MAX_DRAIN_PACKETS_PER_PEER as u8);
    }

    /// The per-pass byte budget can be spent by a mere handful of large packets, so
    /// fairness must hold at that limit as well: the addressees that received no
    /// turn go ahead of those that did.
    #[test]
    fn outbox_serves_the_short_request_before_the_peers_that_filled_the_byte_budget() {
        const SHORT: [u8; 32] = [0x85; 32];
        let mut endpoint = StreamingDestination::new();
        {
            let outbox = endpoint.outbox();
            let mut q = outbox.lock().expect("outbox");
            // One packet per peer already fills its own byte share, and four such packets fill the entire pass.
            for dest in [[0x81u8; 32], [0x82u8; 32], [0x83u8; 32], [0x84u8; 32]] {
                for seq in 0..2u8 {
                    q.push_back(out_pkt(dest, vec![seq; MAX_DRAIN_BYTES_PER_PEER]));
                }
            }
            q.push_back(out_pkt(SHORT, b"tiny".to_vec()));
        }

        let first = endpoint.drain_outbound_at(0);
        assert_eq!(
            first.len(),
            MAX_DRAIN_BYTES_PER_PASS / MAX_DRAIN_BYTES_PER_PEER,
            "one large packet per peer spends the byte budget"
        );
        assert!(first.iter().all(|p| p.dest != SHORT));

        let second = endpoint.drain_outbound_at(0);
        assert_eq!(second[0].dest, SHORT, "the short request goes next");
        let taken: usize = first.len() + second.len();
        assert_eq!(outbox_len(&endpoint), 9 - taken, "nothing is lost");
    }

    /// The pause of a peer whose lease set is unknown and the TTL of an expired
    /// packet keep their meaning; a paused addressee holds every packet and takes
    /// the first turn once its pause ends, while an expired one never takes a turn
    /// and never spends the pass budget.
    #[test]
    fn outbox_keeps_a_paused_addressee_and_drops_expired_packets() {
        const ACTIVE: [u8; 32] = [0x91; 32];
        const PAUSED: [u8; 32] = [0x92; 32];
        const DEAD: [u8; 32] = [0x93; 32];
        let mut endpoint = StreamingDestination::new();
        {
            let outbox = endpoint.outbox();
            let mut q = outbox.lock().expect("outbox");
            q.push_back(out_pkt(PAUSED, vec![0x20]));
            q.push_back(out_pkt(ACTIVE, vec![0x30]));
            let mut stale = out_pkt(DEAD, vec![0x40]);
            stale.enqueued_ms = wall_ms().saturating_sub(MAX_OUTBOX_TTL_MS + 1_000);
            q.push_back(stale);
        }

        // Only `PAUSED`'s lease set is unknown, so its send fails and pauses that destination.
        let now = now_ms();
        let first = endpoint.drain_outbound_at(now);
        assert_eq!(first.len(), 2, "the expired packet never leaves");
        let failed: Vec<OutboundPacket> = first.into_iter().filter(|p| p.dest == PAUSED).collect();
        assert_eq!(endpoint.requeue_outbound(failed), 1);
        assert!(endpoint.requeue.contains_key(&PAUSED));
        assert_eq!(
            endpoint.outbox().lock().expect("outbox").peer_usage(&DEAD),
            (0, 0),
            "the expired packet is gone"
        );

        // `ACTIVE` keeps draining while `PAUSED` waits, and the paused peer keeps its packet untouched in the queue.
        {
            let outbox = endpoint.outbox();
            let mut q = outbox.lock().expect("outbox");
            for seq in 0..200u8 {
                q.push_back(out_pkt(ACTIVE, vec![seq; 64]));
            }
        }
        let second = endpoint.drain_outbound_at(now);
        assert!(!second.is_empty(), "the active peer is not held back");
        assert!(second.iter().all(|p| p.dest == ACTIVE));
        assert_eq!(
            endpoint.outbox().lock().expect("outbox").peer_usage(&PAUSED),
            (1, 1),
            "the paused addressee keeps its packet"
        );

        // When the pause expires, the packet is still first in its FIFO and the peer takes the first turn of the pass, as though it had never been away.
        let later = now + MAX_REQUEUE_BACKOFF_MS;
        let third = endpoint.drain_outbound_at(later);
        assert_eq!(third[0].dest, PAUSED);
        assert_eq!(&third[0].bytes[..], &[0x20]);
        assert!(third[1..].iter().all(|p| p.dest == ACTIVE));
    }

    /// Counts the packets still queued in `endpoint`'s outbox.
    fn outbox_len(endpoint: &StreamingDestination) -> usize {
        endpoint.outbox().lock().expect("outbox").len()
    }

    // Outbox reservations are tracked across the work in flight.

    /// Builds an endpoint with one open outgoing stream ready to emit data
    /// packets, send pacing disabled, a small MTU and an explicit congestion
    /// window, so a test controls exactly how many packets leave.
    fn opened_outgoing(
        endpoint: &mut StreamingDestination,
        peer: [u8; 32],
        window: f32,
        mtu: usize,
    ) -> Arc<Mutex<Stream>> {
        let stream = endpoint.create_outgoing_stream(peer, 80);
        {
            let mut st = stream.lock().expect("stream");
            unpaced(&mut st);
            st.set_mtu(mtu);
            st.send_stream_id = 0x5151;
            st.status = StreamStatus::Open;
            st.last_received_seqn = 0;
            st.rto = MIN_RTO;
            st.max_num_resend_attempts = i32::MAX;
            st.window_size = window;
            st.max_window_size = window;
        }
        stream
    }

    /// Returns the sequence numbers of the streaming packets found in `packets`.
    fn seqns(packets: &[OutboundPacket]) -> Vec<u32> {
        packets
            .iter()
            .map(|p| Packet::from_bytes(&p.bytes).expect("streaming packet").seqn())
            .collect()
    }

    /// Continuous writing against a blocked transport must not grow memory once the
    /// outbox and the work in flight are accounted together. Before the ledger
    /// existed, a drain hid every byte from the outbox: `queued_bytes` fell to zero
    /// while copies piled up in local groups, flush tasks and RTO retransmissions
    /// with no ceiling in sight.
    #[test]
    fn send_buffer_and_retransmissions_into_a_blocked_transport_stay_bounded() {
        const PEER: [u8; 32] = [0x51; 32];
        const WINDOW: f32 = 8.0;
        const MTU: usize = 1000;
        const ROUNDS: usize = 96;

        // The pre-fix behaviour is shown without accounting, where every RTO copy piles up without check.
        let unlimited = Arc::new(OutboxLedger::new(
            OutboxLimits::unlimited(),
            OutboxLimits::unlimited(),
            None,
        ));
        let (before, held_before) = blocked_upload(unlimited, PEER, WINDOW, MTU, ROUNDS);
        assert_eq!(before.queued_bytes, 0, "a drain hides the waiting bytes");
        assert_eq!(before.rejected_packets, 0);
        assert!(
            before.reserved_bytes > 64 * 1024,
            "unaccounted copies grow without a bound: {} bytes",
            before.reserved_bytes
        );

        // The production-style caps keep the same load quietly inside the ledger.
        let bounded = Arc::new(OutboxLedger::new(
            OutboxLimits::new(8, 8 * 1024),
            OutboxLimits::new(32, 32 * 1024),
            None,
        ));
        let (after, held_after) = blocked_upload(bounded, PEER, WINDOW, MTU, ROUNDS);
        assert_eq!(after.queued_bytes, 0, "nothing waits in the outbox");
        assert!(
            after.inflight_bytes > 0,
            "the in-flight work is visible instead of vanishing with the drain"
        );
        assert!(
            after.reserved_packets <= 8 && after.reserved_bytes <= 8 * 1024,
            "bounded: {} packets / {} bytes",
            after.reserved_packets,
            after.reserved_bytes
        );
        assert!(
            after.rejected_packets > 0,
            "refused reservations are counted: {}",
            after.rejected_packets
        );
        assert_eq!(
            after.dropped_packets, 0,
            "a refused emit is not a requeue drop; the RTO keeps the data"
        );
        assert!(held_after <= 8, "the transport holds only reserved copies");
        assert!(
            held_before > held_after,
            "the unbounded run holds {held_before} copies, the bounded one {held_after}"
        );
    }

    /// Runs one blocked upload: `WINDOW` data packets are drained into a
    /// transport that never resolves them, and then every RTO retransmits the
    /// oldest packet. Returns the final ledger snapshot together with the number
    /// of copies the blocked transport holds.
    fn blocked_upload(
        ledger: Arc<OutboxLedger>,
        peer: [u8; 32],
        window: f32,
        mtu: usize,
        rounds: usize,
    ) -> (OutboxQueueStats, usize) {
        let mut endpoint = StreamingDestination::with_outbox_ledger(ledger);
        let stream = opened_outgoing(&mut endpoint, peer, window, mtu);
        stream
            .lock()
            .expect("stream")
            .send(&vec![0x5Au8; (window as usize + 1) * (mtu - 22)]);
        let mut held = endpoint.drain_outbound();
        for _ in 0..rounds {
            {
                let mut st = stream.lock().expect("stream");
                for p in st.sent_packets.values_mut() {
                    p.send_time = 0;
                }
                st.tick();
            }
            held.extend(endpoint.drain_outbound());
        }
        (endpoint.outbox_stats(), held.len())
    }

    /// One drain pass takes a bounded prefix for each remote addressee, keeping
    /// FIFO order within each of them and independent progress between peers,
    /// rather than emptying the whole queue at once.
    #[test]
    fn drain_outbound_is_bounded_and_keeps_per_peer_order() {
        const A: [u8; 32] = [0x61; 32];
        const B: [u8; 32] = [0x62; 32];
        let mut endpoint = StreamingDestination::new();
        let outbox = endpoint.outbox();
        {
            let mut q = outbox.lock().unwrap();
            for seq in 0..300u16 {
                q.push_back(out_pkt(A, seq.to_be_bytes().to_vec()));
            }
            for seq in 0..300u16 {
                q.push_back(out_pkt(B, seq.to_be_bytes().to_vec()));
            }
        }

        let first = endpoint.drain_outbound();
        let a_first: Vec<u16> = first
            .iter()
            .filter(|p| p.dest == A)
            .map(|p| u16::from_be_bytes([p.bytes[0], p.bytes[1]]))
            .collect();
        let b_first: Vec<u16> = first
            .iter()
            .filter(|p| p.dest == B)
            .map(|p| u16::from_be_bytes([p.bytes[0], p.bytes[1]]))
            .collect();
        assert!(first.len() <= MAX_DRAIN_PACKETS_PER_PASS);
        assert_eq!(
            a_first.len(),
            MAX_DRAIN_PACKETS_PER_PEER,
            "one peer cannot take the whole pass"
        );
        assert_eq!(
            b_first.len(),
            MAX_DRAIN_PACKETS_PER_PEER,
            "the other peer keeps draining in the same pass"
        );
        assert!(a_first.windows(2).all(|w| w[0] < w[1]), "FIFO for A");
        assert!(b_first.windows(2).all(|w| w[0] < w[1]), "FIFO for B");
        assert_eq!(a_first[0], 0);
        assert_eq!(b_first[0], 0);

        // The next pass continues exactly where the first one stopped, in the same order.
        let second = endpoint.drain_outbound();
        let a_second: Vec<u16> = second
            .iter()
            .filter(|p| p.dest == A)
            .map(|p| u16::from_be_bytes([p.bytes[0], p.bytes[1]]))
            .collect();
        assert_eq!(
            a_second.first().copied(),
            Some(MAX_DRAIN_PACKETS_PER_PEER as u16),
            "the prefix is retried in order, not skipped"
        );
        assert_eq!(
            outbox.lock().unwrap().len(),
            600 - first.len() - second.len()
        );
    }

    /// The delivered packets release their own reservation once, the failed tail
    /// returns to the queue in its original order, and nothing leaks or is released
    /// twice.
    #[test]
    fn requeue_after_partial_delivery_preserves_order_and_releases_once() {
        const PEER: [u8; 32] = [0x52; 32];
        const MTU: usize = 300;
        let router = Arc::new(RouterOutboxBudget::new(OutboxLimits::new(
            64,
            64 * 1024,
        )));
        let mut endpoint = StreamingDestination::with_router_budget(Arc::clone(&router));
        let stream = opened_outgoing(&mut endpoint, PEER, 6.0, MTU);
        stream
            .lock()
            .expect("stream")
            .send(&vec![0x11u8; 6 * (MTU - 22)]);

        let queued = endpoint.drain_outbound();
        assert_eq!(queued.len(), 6);
        let all_seqns = seqns(&queued);
        let before = endpoint.outbox_stats();
        assert_eq!(before.inflight_packets, 6);
        assert_eq!(before.queued_packets, 0);
        assert_eq!(router.stats().reserved_packets, 6);

        // The first batch is accepted, while the rest fails in the middle of the sequence.
        let (sent, failed): (Vec<_>, Vec<_>) = queued
            .into_iter()
            .enumerate()
            .partition(|(i, _)| *i < 3);
        let sent: Vec<OutboundPacket> = sent.into_iter().map(|(_, p)| p).collect();
        let failed: Vec<OutboundPacket> = failed.into_iter().map(|(_, p)| p).collect();
        let sent_bytes: usize = sent.iter().map(|p| p.bytes.len()).sum();
        endpoint.note_outbound_sent(&PEER, sent.len(), sent_bytes);
        assert_eq!(endpoint.requeue_outbound(failed), 3);

        let after = endpoint.outbox_stats();
        assert_eq!(after.reserved_packets, 3, "the tail keeps its reservation");
        assert_eq!(after.queued_packets, 3);
        assert_eq!(after.inflight_packets, 0);
        assert_eq!(after.dropped_packets, 0);
        assert_eq!(router.stats().reserved_packets, 3);
        // The returned tail is queued and also held back by its peer's backoff, two
        // distinct states that a single `queued` number used to conceal.
        assert_eq!(after.paused_packets, 3);
        assert_eq!(after.paused_bytes, after.queued_bytes);
        assert!(
            endpoint.drain_outbound().is_empty(),
            "a paused addressee's packets do not leave during the backoff"
        );

        // The tail comes back in order once its pause has passed, and only then does it resume its place in the sequence.
        let later = now_ms() + MAX_REQUEUE_BACKOFF_MS;
        let tail = endpoint.drain_outbound_at(later);
        assert_eq!(seqns(&tail), all_seqns[3..].to_vec());
        // When that tail is finally delivered, the last reservations are released.
        let tail_bytes: usize = tail.iter().map(|p| p.bytes.len()).sum();
        endpoint.note_outbound_sent(&PEER, tail.len(), tail_bytes);
        let done = endpoint.outbox_stats();
        assert_eq!(done.reserved_packets, 0);
        assert_eq!(done.reserved_bytes, 0);
        assert_eq!(router.stats().reserved_packets, 0);
        assert_eq!(router.stats().reserved_bytes, 0);
    }

    /// Two elements with different arrival times in a queue that never empties;
    /// once the first leaves, the head age must belong to the second element and
    /// not to the departed one. `next_head_stamp` is what the drain hands to
    /// `pop_with_head`, and the gauge itself is process-wide, so a parallel test
    /// cannot assert it directly.
    #[test]
    fn a_drain_reports_the_surviving_head_not_the_departed_one() {
        let mut older = out_pkt([0x41u8; 32], vec![1u8; 8]);
        older.enqueued_ms = 10_000;
        let mut newer = out_pkt([0x42u8; 32], vec![2u8; 8]);
        newer.enqueued_ms = 12_500;
        let mut unstamped = out_pkt([0x43u8; 32], vec![3u8; 8]);
        unstamped.enqueued_ms = 0;

        let mut kept: VecDeque<OutboundPacket> = VecDeque::new();
        kept.push_back(older.clone());
        kept.push_back(newer.clone());
        assert_eq!(
            StreamingDestination::next_head_stamp(&kept),
            Some(10_000),
            "the current head's stamp"
        );

        // The head has left, and the successor's arrival time becomes the new head age.
        kept.pop_front();
        assert_eq!(
            StreamingDestination::next_head_stamp(&kept),
            Some(12_500),
            "the age is measured from the second element, not the first"
        );

        // A drained queue has no head at all, and an unstamped packet cannot report a wait it never measured.
        kept.clear();
        assert_eq!(StreamingDestination::next_head_stamp(&kept), None);
        kept.push_back(unstamped);
        assert_eq!(StreamingDestination::next_head_stamp(&kept), None);
    }

    /// Drain and requeue rounds neither leak a reservation nor release one twice.
    #[test]
    fn requeue_rounds_keep_the_reservation_balance() {
        const PEER: [u8; 32] = [0x53; 32];
        const MTU: usize = 300;
        let mut endpoint = StreamingDestination::new();
        let stream = opened_outgoing(&mut endpoint, PEER, 4.0, MTU);
        stream
            .lock()
            .expect("stream")
            .send(&vec![0x22u8; 4 * (MTU - 22)]);
        let mut next = endpoint.drain_outbound();
        assert_eq!(next.len(), 4);

        for round in 1..=5u64 {
            let at = now_ms() + round * MAX_REQUEUE_BACKOFF_MS;
            assert_eq!(endpoint.requeue_outbound_at(next, at), 4, "round {round}");
            let stats = endpoint.outbox_stats();
            assert_eq!(
                (
                    stats.reserved_packets,
                    stats.queued_packets,
                    stats.inflight_packets
                ),
                (4, 4, 0),
                "round {round}: the whole reservation is back in the queue"
            );
            next = endpoint.drain_outbound_at(at + MAX_REQUEUE_BACKOFF_MS);
            assert_eq!(next.len(), 4, "round {round}");
            let stats = endpoint.outbox_stats();
            assert_eq!(
                (
                    stats.reserved_packets,
                    stats.queued_packets,
                    stats.inflight_packets
                ),
                (4, 0, 4),
                "round {round}: the same four packets are in flight again"
            );
        }
        let bytes: usize = next.iter().map(|p| p.bytes.len()).sum();
        endpoint.note_outbound_sent(&PEER, next.len(), bytes);
        let done = endpoint.outbox_stats();
        assert_eq!(done.reserved_packets, 0);
        assert_eq!(done.dropped_packets, 0);
    }

    /// The remainder returns to the router budget, and stream handles that outlive
    /// the destination cannot grow a queue nobody drains.
    #[test]
    fn a_destroyed_destination_returns_its_router_reservation() {
        const PEER: [u8; 32] = [0x54; 32];
        let router = Arc::new(RouterOutboxBudget::new(OutboxLimits::new(
            64,
            64 * 1024,
        )));
        let mut endpoint = StreamingDestination::with_router_budget(Arc::clone(&router));
        let stream = opened_outgoing(&mut endpoint, PEER, 4.0, 300);
        stream
            .lock()
            .expect("stream")
            .send(&vec![0x33u8; 4 * 278]);
        assert_eq!(endpoint.outbox_stats().reserved_packets, 4);
        assert_eq!(router.stats().reserved_packets, 4);

        drop(endpoint);
        assert_eq!(router.stats().reserved_packets, 0, "the budget is back");
        assert_eq!(router.stats().reserved_bytes, 0);

        // The stream handle outlives the destination: once its window is freed and it
        // writes again, the closed ledger must refuse the packet rather than grow a
        // queue that nobody will drain.
        let before = stream
            .lock()
            .expect("stream")
            .outbox
            .lock()
            .expect("outbox")
            .len();
        {
            let mut st = stream.lock().expect("stream");
            st.sent_packets.clear();
            st.send(&vec![0x44u8; 600]);
        }
        assert!(
            stream.lock().expect("stream").send_buffered_bytes() > 0,
            "the destroyed destination keeps the write buffered instead of queueing it"
        );
        assert_eq!(router.stats().reserved_packets, 0);
        let after = stream
            .lock()
            .expect("stream")
            .outbox
            .lock()
            .expect("outbox")
            .len();
        assert_eq!(
            before, after,
            "no packet was queued after the destruction"
        );
    }

    /// Expiring queued, non-inflight packets past `MAX_OUTBOX_TTL_MS` must release
    /// their reservations from the per-peer, destination and router budgets rather
    /// than leak them forever; calling `note_resolved` on a queued packet
    /// previously clamped against `inflight_packets == 0`.
    #[test]
    fn expired_queued_packets_release_outbox_ledger_and_fail_connecting_syn() {
        const PEER: [u8; 32] = [0x55; 32];
        let router = Arc::new(RouterOutboxBudget::new(OutboxLimits::new(
            64,
            64 * 1024,
        )));
        let mut endpoint = StreamingDestination::with_router_budget(Arc::clone(&router));
        let stream = endpoint.create_outgoing_stream(PEER, 80);
        stream.lock().expect("stream").send(b"GET / HTTP/1.1\r\n\r\n");

        let before = endpoint.outbox_stats();
        assert_eq!(before.queued_packets, 1);
        assert_eq!(before.inflight_packets, 0);
        assert_eq!(router.stats().reserved_packets, 1);

        // The queued packet is aged past `MAX_OUTBOX_TTL_MS` while being kept queued, so expiration is the only reason it may leave.
        {
            let mut q = endpoint.outbox.lock().expect("outbox");
            for p in q.iter_mut() {
                p.enqueued_ms = wall_ms().saturating_sub(MAX_OUTBOX_TTL_MS + 1_000);
            }
        }

        let drained = endpoint.drain_outbound();
        assert!(drained.is_empty(), "expired SYN must be dropped, not drained");

        let after = endpoint.outbox_stats();
        assert_eq!(after.queued_packets, 0, "queued reservation must not leak");
        assert_eq!(after.queued_bytes, 0, "queued byte reservation must not leak");
        assert_eq!(after.reserved_packets, 0);
        assert_eq!(after.dropped_packets, 1);
        assert_eq!(router.stats().reserved_packets, 0, "router budget returned");
        assert_eq!(router.stats().reserved_bytes, 0);
        assert_eq!(
            stream.lock().expect("stream").status,
            StreamStatus::Reset,
            "connecting stream whose SYN expired in outbox must fail promptly"
        );
    }

    /// Disables send pacing for deterministic unit tests; the pacing itself is
    /// covered by `test_pacing_limits_packets_per_slot`. A zero RTT keeps
    /// `pacing_time` at 0 through every `update_pacing_time` call.
    fn unpaced(stream: &mut Stream) {
        stream.min_rtt = 0.0;
        stream.slow_rtt = 0.0;
        stream.pacing_time = 0;
        stream.pacing_time_rem = 0;
    }

    #[test]
    fn test_send_buffer_queue() {
        let mut q = SendBufferQueue::new();
        assert!(q.is_empty());
        assert_eq!(q.size(), 0);

        q.add(SendBuffer::new(b"hello".to_vec()));
        q.add(SendBuffer::new(b" world".to_vec()));
        assert_eq!(q.size(), 11);

        let mut buf = vec![0u8; 11];
        let n = q.get(&mut buf);
        assert_eq!(n, 11);
        assert_eq!(&buf[..n], b"hello world");
        assert!(q.is_empty());
    }

    #[test]
    fn test_send_buffer_queue_partial() {
        let mut q = SendBufferQueue::new();
        q.add(SendBuffer::new(b"abcdef".to_vec()));
        q.add(SendBuffer::new(b"ghijkl".to_vec()));

        let mut buf = vec![0u8; 4];
        let n = q.get(&mut buf);
        assert_eq!(n, 4);
        assert_eq!(&buf[..n], b"abcd");
        assert_eq!(q.size(), 8);

        let mut buf2 = vec![0u8; 8];
        let n2 = q.get(&mut buf2);
        assert_eq!(n2, 8);
        assert_eq!(&buf2[..n2], b"efghijkl");
        assert!(q.is_empty());
    }

    #[test]
    fn test_stream_new_outgoing() {
        let outbox = new_outbox();
        let stream = Stream::new_outgoing(outbox, [0xAAu8; 32], 8080);
        assert_eq!(stream.port, 8080);
        assert_eq!(stream.status, StreamStatus::New);
        assert!(!stream.is_incoming);
        assert!(stream.recv_stream_id != 0);
    }

    /// Data buffered before the SYN-ACK must remain buffered: emitted too
    /// early, it would carry `sendStreamID = 0`, and no peer can route such a
    /// packet to the stream it has just opened, parking it instead as arrived
    /// before the SYN. The live failure this keeps shut is the one seen when a
    /// SOCKS request met a built-in echo: the first window came back, then
    /// everything stalled, because each later packet was unroutable and
    /// retransmitted forever.
    #[test]
    fn outgoing_stream_holds_data_until_synack() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0xCCu8; 32], 80);
        assert_eq!(stream.send(&[0x41u8; 8192]), 8192);

        let sent: Vec<Packet> = outbox
            .lock()
            .unwrap()
            .drain(..)
            .map(|p| Packet::from_bytes(&p.bytes).unwrap())
            .collect();
        assert_eq!(sent.len(), 1, "only the SYN leaves before the SYN-ACK");
        assert!(sent[0].is_syn());
        assert_eq!(sent[0].send_stream_id(), 0);
        assert!(
            sent[0].payload_len() > 0,
            "the SYN still carries the first window (i2pd SendPackets)"
        );
        assert!(
            !stream.send_buffer.is_empty(),
            "the rest of the data stays buffered"
        );

        // The SYN-ACK names our id in its receive field, which is how the outgoing stream learns the id it must place in `sendStreamID`.
        let our_id = stream.recv_stream_id;
        let mut synack =
            Packet::new_header(our_id, 0x1234_5678, 0, 0, &[], PACKET_FLAG_SYNCHRONIZE, 0, &[]);
        synack.append_payload(b"");
        stream.handle_next_packet(synack);
        assert_eq!(stream.send_stream_id, 0x1234_5678);
        assert_eq!(stream.status, StreamStatus::Open);

        // Pacing alone would hold the next packet back for one slot, while this test is concerned with routability and not with pacing.
        stream.pacing_time = 0;
        stream.send_buffer_flush();
        let after: Vec<Packet> = outbox
            .lock()
            .unwrap()
            .drain(..)
            .map(|p| Packet::from_bytes(&p.bytes).unwrap())
            .collect();
        assert!(!after.is_empty(), "buffered data flows after the SYN-ACK");
        assert!(
            after.iter().all(|p| p.send_stream_id() == 0x1234_5678),
            "every data packet carries the peer-visible stream id"
        );
    }

    /// `open()` is the one safe way for a transparent bridge to start the handshake
    /// before its client speaks: the empty SYN is held for the coalescing window
    /// and emitted by the stream's tick when the client has written nothing, while
    /// the first write afterward joins that handshake instead of emitting a second
    /// SYN or an unroutable data packet.
    #[test]
    fn open_starts_the_handshake_and_the_first_send_joins_it() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0xDDu8; 32], 80);
        stream.open();
        assert_eq!(
            stream.status,
            StreamStatus::New,
            "the empty SYN waits for the coalescing window"
        );
        assert!(
            drain_outbox(&outbox).is_empty(),
            "open() alone emits nothing yet"
        );
        // Enough of the window has passed with no client bytes, so the tick sends the SYN.
        stream.syn_delay_until_ms = 1;
        stream.tick();
        assert_eq!(stream.status, StreamStatus::Connecting);

        let first: Vec<Packet> = drain_outbox(&outbox)
            .iter()
            .map(|b| Packet::from_bytes(b).unwrap())
            .collect();
        assert_eq!(first.len(), 1, "open() emits exactly one SYN");
        assert!(first[0].is_syn());
        assert_eq!(first[0].payload_len(), 0, "an early SYN carries no payload");
        assert_eq!(first[0].send_stream_id(), 0);

        // The first local write waits for the SYN-ACK that names our send id, keeping its bytes close until the route is known.
        let request = b"GET / HTTP/1.0\r\n\r\n";
        assert_eq!(stream.send(request), request.len());
        assert!(
            drain_outbox(&outbox).is_empty(),
            "the first send must not repeat the SYN or emit sendStreamID 0"
        );
        assert_eq!(stream.send_buffer.size(), request.len());

        // The SYN-ACK names our id, and the buffered request then follows once, neither duplicated nor lost.
        let our_id = stream.recv_stream_id;
        let synack = Packet::new_header(
            our_id,
            0x0BAD_F00D,
            0,
            0,
            &[],
            PACKET_FLAG_SYNCHRONIZE,
            0,
            &[],
        );
        stream.handle_next_packet(synack);
        assert_eq!(stream.status, StreamStatus::Open);
        stream.pacing_time = 0;
        stream.send_buffer_flush();
        let data: Vec<Packet> = drain_outbox(&outbox)
            .iter()
            .map(|b| Packet::from_bytes(b).unwrap())
            .collect();
        assert!(!data.is_empty(), "the buffered request flows after the SYN-ACK");
        assert!(data.iter().all(|p| !p.is_syn()), "no second handshake packet");
        assert!(data.iter().all(|p| p.send_stream_id() == 0x0BAD_F00D));
        let delivered: Vec<u8> = data.iter().flat_map(|p| p.payload().to_vec()).collect();
        assert_eq!(delivered, request, "the request crossed exactly once");
        assert_eq!(stream.send_buffer.size(), 0);

        // A second `open()` is inert, since the handshake has already begun.
        stream.open();
        assert!(drain_outbox(&outbox).is_empty());
    }

    /// `open_immediate()`, used for SAM `STREAM CONNECT`: the empty SYN leaves
    /// within the call itself instead of waiting out [`SYN_COALESCE_MS`], because
    /// the bridge cannot send client bytes before the SYN-ACK it is awaiting.
    #[test]
    fn open_immediate_sends_the_syn_without_the_coalescing_window() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0xDDu8; 32], 80);
        stream.open_immediate();
        assert_eq!(
            stream.status,
            StreamStatus::Connecting,
            "the handshake starts in this call"
        );
        assert_eq!(stream.syn_delay_until_ms, 0, "no window was armed");

        let sent: Vec<Packet> = drain_outbox(&outbox)
            .iter()
            .map(|b| Packet::from_bytes(b).unwrap())
            .collect();
        assert_eq!(sent.len(), 1, "open_immediate() emits exactly one SYN");
        assert!(sent[0].is_syn());
        assert_eq!(sent[0].payload_len(), 0, "an early SYN carries no payload");

        // The call is idempotent like `open()`, for nothing more may leave until the SYN-ACK arrives.
        stream.open_immediate();
        assert!(drain_outbox(&outbox).is_empty());

        // On an incoming stream the call is inert, since a SYN-ACK is already the answer to the peer's SYN.
        let mut incoming = Stream::new_incoming(new_outbox());
        incoming.open_immediate();
        assert_eq!(incoming.status, StreamStatus::New);
    }

    /// A normal HTTP request still bundles its head into the SYN; `open()` is
    /// reserved for transparent tunnels only.
    #[test]
    fn a_first_send_still_bundles_the_request_into_the_syn() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0xF0u8; 32], 80);
        let request = b"GET / HTTP/1.0\r\nHost: site.i2p\r\n\r\n";
        stream.send(request);

        let sent: Vec<Packet> = drain_outbox(&outbox)
            .iter()
            .map(|b| Packet::from_bytes(b).unwrap())
            .collect();
        assert_eq!(sent.len(), 1);
        assert!(sent[0].is_syn());
        assert_eq!(sent[0].payload(), request, "the head rides in the SYN");
        assert_eq!(stream.status, StreamStatus::Connecting);

        // A defensive `open()` after the write adds no second SYN, leaving the first handshake to stand alone.
        stream.open();
        assert!(drain_outbox(&outbox).is_empty());
    }

    /// Cancelling an open must remain local to that attempt's stream: a late
    /// `open()` or `send()` on the cancelled handle can neither emit packets nor
    /// touch the stream that the same client opened next.
    #[test]
    fn a_cancelled_open_cannot_touch_the_next_stream_of_the_same_client() {
        let mut sd = StreamingDestination::new();
        let peer = [0xEEu8; 32];

        let first = sd.create_outgoing_stream(peer, 80);
        let first_recv = {
            let mut st = first.lock().unwrap();
            st.open();
            // The coalescing window has ended, and the tick emits the empty SYN at
            // last.
            st.syn_delay_until_ms = 1;
            st.tick();
            assert_eq!(st.status, StreamStatus::Connecting);
            st.recv_stream_id
        };
        let syn = sd.drain_outbound_at(now_ms());
        assert_eq!(syn.len(), 1, "the first attempt queued its SYN");
        assert_eq!(
            Packet::from_bytes(&syn[0].bytes).unwrap().recv_stream_id(),
            first_recv
        );

        // The client gives up before the SYN-ACK, and no send id exists yet, so nothing is sent to the peer, nor could it be routed if it were.
        first.lock().unwrap().reset();
        assert!(first.lock().unwrap().status.is_terminal());
        assert!(
            sd.drain_outbound_at(now_ms()).is_empty(),
            "a handshake without a send id has nothing to reset remotely"
        );

        // The same client reconnects and opens a stream of its own, unrelated to the abandoned one.
        let second = sd.create_outgoing_stream(peer, 80);
        let second_recv = {
            let mut st = second.lock().unwrap();
            st.open();
            st.syn_delay_until_ms = 1;
            st.tick();
            assert_eq!(st.status, StreamStatus::Connecting);
            st.recv_stream_id
        };
        assert_ne!(first_recv, second_recv, "each attempt has its own generation");
        let syn = sd.drain_outbound_at(now_ms());
        assert_eq!(syn.len(), 1);
        assert_eq!(
            Packet::from_bytes(&syn[0].bytes).unwrap().recv_stream_id(),
            second_recv
        );

        // Late work belonging to the cancelled attempt leaves no trace on the wire or in the new stream.
        {
            let mut st = first.lock().unwrap();
            st.open();
            st.send(b"late request");
        }
        assert!(
            sd.drain_outbound_at(now_ms()).is_empty(),
            "the cancelled stream must not emit anything"
        );
        assert_eq!(
            second.lock().unwrap().status,
            StreamStatus::Connecting,
            "the new stream is untouched"
        );
        assert_eq!(second.lock().unwrap().send_buffer.size(), 0);
    }

    #[test]
    fn test_stream_send_receive() {        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0xBBu8; 32], 0);
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 100;
        stream.recv_stream_id = 200;

        // The application hands its data to the outgoing stream for transmission.
        let n = stream.send(b"test data");
        assert_eq!(n, 9);
        assert!(!stream.sent_packets.is_empty());
        assert_eq!(stream.num_sent_bytes, 9);
        // The packet has reached the outbox, where the transport bridge will take it onward.
        assert_eq!(outbox.lock().unwrap().len(), 1);
    }

    #[test]
    fn test_packet_handling_in_order() {
        let mut stream = Stream::new_incoming(new_outbox());
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 50;
        stream.recv_stream_id = 60;

        // A packet in the expected sequence is built and offered to the stream for reception.
        let mut p = Packet::new_header(60, 50, 0, 0, &[], 0, 0, &[]);
        p.append_payload(b"hello");
        stream.handle_next_packet(p);

        assert_eq!(stream.last_received_seqn, 0);
        assert_eq!(stream.receive_queue.len(), 1);

        // The payload is then read back and found intact, in the order it was sent.
        let mut buf = vec![0u8; 32];
        let n = stream.read_some(&mut buf);
        assert_eq!(&buf[..n], b"hello");
    }

    #[test]
    fn test_packet_handling_out_of_order() {
        let mut stream = Stream::new_incoming(new_outbox());
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 50;
        stream.recv_stream_id = 60;

        // A packet carrying seqn 1 arrives while seqn 0 is still missing, opening a gap.
        let mut p1 = Packet::new_header(60, 50, 1, 0, &[], 0, 0, &[]);
        p1.append_payload(b"world");
        stream.handle_next_packet(p1);

        assert_eq!(stream.last_received_seqn, -1); // The out-of-order packet is held back, not yet processed, until the missing one arrives.
        assert!(stream.receive_queue.is_empty());
        assert_eq!(stream.saved_packets.len(), 1);

        // Now seqn 0 arrives and fills the gap, letting the saved packet proceed.
        let mut p0 = Packet::new_header(60, 50, 0, 0, &[], 0, 0, &[]);
        p0.append_payload(b"hello ");
        stream.handle_next_packet(p0);

        assert_eq!(stream.last_received_seqn, 1);
        assert_eq!(stream.receive_queue.len(), 2);

        // The receive queue is then read to the end, and both payloads come out in order.
        let mut buf = vec![0u8; 32];
        let n = stream.read_some(&mut buf);
        assert_eq!(n, 11);
        assert_eq!(&buf[..n], b"hello world");
    }

    /// A caller buffer smaller than the head packet must resume from the
    /// consumption cursor rather than replay the payload from byte 0: six 1500-byte
    /// packets read through an 8192-byte buffer once returned 9692 bytes, quietly
    /// duplicating the skipped prefix.
    #[test]
    fn read_some_resumes_partial_packet() {
        let mut stream = Stream::new_incoming(new_outbox());
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 50;
        stream.recv_stream_id = 60;

        let mut expected = Vec::new();
        for i in 0..6u8 {
            let payload: Vec<u8> = (0..1500u16)
                .map(|j| (i.wrapping_mul(37)).wrapping_add(j as u8))
                .collect();
            expected.extend_from_slice(&payload);
            let mut p = Packet::new_header(60, 50, i as u32, 0, &[], 0, 0, &[]);
            p.append_payload(&payload);
            stream.handle_next_packet(p);
        }

        let mut got = Vec::new();
        let mut buf = vec![0u8; 8192];
        loop {
            let n = stream.read_some(&mut buf);
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got.len(), 9000);
        assert_eq!(got, expected);
        assert!(stream.receive_queue.is_empty());
    }

    /// `receive_queue_bytes` backs the backlog gauge, so it must track a partial
    /// read and a full drain exactly, and must reset on `abort` and on `reset`.
    #[test]
    fn receive_queue_bytes_tracks_partial_reads_and_resets_on_abort() {
        let mut stream = Stream::new_incoming(new_outbox());
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 50;
        stream.recv_stream_id = 60;

        for (seqn, payload) in [(0u32, &b"abcdef"[..]), (1, b"0123456789"), (2, b"XYZ")] {
            let mut p = Packet::new_header(60, 50, seqn, 0, &[], 0, 0, &[]);
            p.append_payload(payload);
            stream.handle_next_packet(p);
        }
        assert_eq!(stream.receive_queue.len(), 3);
        assert_eq!(stream.receive_queue_bytes, 6 + 10 + 3);

        // Half of the head packet is consumed: 3 bytes leave while 16 remain unread in the queue.
        let mut buf = [0u8; 3];
        assert_eq!(stream.read_some(&mut buf), 3);
        assert_eq!(&buf, b"abc");
        assert_eq!(
            stream.receive_queue_bytes, 16,
            "the partial read moves the cursor, not just the queue"
        );

        // The rest is taken in one go, and the queue drains while the counter follows it down.
        let mut rest = vec![0u8; 64];
        let n = stream.read_some(&mut rest);
        assert_eq!(n, 16);
        assert_eq!(&rest[..n], b"def0123456789XYZ");
        assert!(stream.receive_queue.is_empty());
        assert_eq!(stream.receive_queue_bytes, 0);

        // A reset in the middle of a payload zeroes that counter as well.
        for (seqn, payload) in [(3u32, &b"more"[..]), (4, b"data")] {
            let mut p = Packet::new_header(60, 50, seqn, 0, &[], 0, 0, &[]);
            p.append_payload(payload);
            stream.handle_next_packet(p);
        }
        assert_eq!(stream.receive_queue_bytes, 8);
        stream.abort();
        assert!(stream.receive_queue.is_empty());
        assert_eq!(stream.receive_queue_bytes, 0);
    }

    #[test]
    fn read_some_partial_packet_in_four_byte_reads() {
        let mut stream = Stream::new_incoming(new_outbox());
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 50;
        stream.recv_stream_id = 60;

        let mut p = Packet::new_header(60, 50, 0, 0, &[], 0, 0, &[]);
        p.append_payload(b"abcdefghijklmnop");
        stream.handle_next_packet(p);

        let mut buf = [0u8; 4];
        for want in [b"abcd", b"efgh", b"ijkl", b"mnop"] {
            assert_eq!(stream.read_some(&mut buf), 4);
            assert_eq!(&buf, want);
        }
        assert_eq!(stream.read_some(&mut buf), 0);
        assert!(stream.receive_queue.is_empty());
    }

    /// One-byte reads must cross packet boundaries without duplication or loss, including the threshold where a packet is exhausted partway through the loop.
    #[test]
    fn read_some_one_byte_buffer_spans_packets() {
        let mut stream = Stream::new_incoming(new_outbox());
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 50;
        stream.recv_stream_id = 60;

        for (seqn, payload) in [b"hello".as_slice(), b" ", b"world"].into_iter().enumerate() {
            let mut p = Packet::new_header(60, 50, seqn as u32, 0, &[], 0, 0, &[]);
            p.append_payload(payload);
            stream.handle_next_packet(p);
        }

        let mut got = Vec::new();
        let mut byte = [0u8; 1];
        loop {
            let n = stream.read_some(&mut byte);
            if n == 0 {
                break;
            }
            got.push(byte[0]);
        }
        assert_eq!(got, b"hello world".as_slice());
    }

    #[test]
    fn test_stream_close() {
        let mut stream = Stream::new_incoming(new_outbox());
        stream.status = StreamStatus::Open;
        stream.close();
        assert_eq!(stream.status, StreamStatus::Closed);
    }

    #[test]
    fn test_streaming_destination() {
        let mut sd = StreamingDestination::new();

        // An outgoing stream is created and left in its freshly opened state.
        let _stream = sd.create_outgoing_stream([0xCCu8; 32], 1234);
        assert_eq!(sd.streams.len(), 1);
    }

    /// Pending `STREAM CONNECT`s share one destination, so their fallback timer
    /// must not multiply the destination pass; the first caller ticks, and the
    /// remainder of the interval is a quiet no-op.
    #[test]
    fn tick_if_due_ticks_once_per_interval() {
        let mut sd = StreamingDestination::new();
        let interval = std::time::Duration::from_millis(25);
        assert!(sd.tick_if_due(interval), "the first caller ticks");
        assert!(
            !sd.tick_if_due(interval),
            "waiters inside the interval must not tick again"
        );
        assert!(
            sd.tick_if_due(std::time::Duration::ZERO),
            "a zero interval always ticks"
        );
        // A plain tick, such as the router's flush loop performs, refreshes the timestamp as well.
        sd.tick();
        assert!(!sd.tick_if_due(interval));
    }

    /// Finished streams once remained in `streams` and `incoming_streams` forever.
    /// A terminal stream must leave both tables once the application has dropped
    /// its handle and nothing remains to be read or acknowledged, and a handle the
    /// application forgot must not pin it past the grace window.
    #[test]
    fn closed_streams_leave_the_destination_tables() {
        let mut sd = StreamingDestination::new();
        let mut handles = Vec::new();
        for i in 0..1000u32 {
            let s = sd.create_outgoing_stream([0x10u8; 32], 80);
            {
                let mut st = s.lock().unwrap();
                st.send_stream_id = 0x1000 + i; // The SYN-ACK has arrived, opening the stream.
                st.set_status(StreamStatus::Reset);
            }
            handles.push(s);
        }
        assert_eq!(sd.streams.len(), 1000);

        // While the application still holds a handle, the stream remains reachable in the table.
        sd.tick();
        assert_eq!(sd.streams.len(), 1000, "a live handle keeps the stream");

        // Dropping every handle and allowing one tick empties the table completely.
        handles.clear();
        sd.tick();
        assert_eq!(sd.streams.len(), 0);
        assert!(sd.incoming_streams.is_empty());
        assert!(sd.pending_incoming.is_empty());

        // A handle that nobody drops is reaped after the terminal grace window and never before, since the object itself must stay readable in the meantime.
        let held = sd.create_outgoing_stream([0x20u8; 32], 80);
        {
            let mut st = held.lock().unwrap();
            st.send_stream_id = 0x4242;
            st.set_status(StreamStatus::Closed);
        }
        let now = now_ms();
        sd.cleanup_at(now);
        assert_eq!(sd.streams.len(), 1, "inside the grace window");
        sd.cleanup_at(now + STREAM_TERMINAL_GRACE_MS + 1);
        assert_eq!(sd.streams.len(), 0, "grace window expired");
        drop(held);
    }

    /// A FIN from the peer must not remove the stream from the tables while the
    /// application still has bytes to read (delivery of the last bytes to the
    /// application must be allowed to finish).
    #[test]
    fn application_reads_the_tail_after_a_peer_fin() {
        let mut sd = StreamingDestination::new();
        let peer = peer_identity(0x30);
        // An incoming SYN carries `sendStreamID` 0, and its receive field names the send id we must adopt for our replies.
        let syn = syn_from(&peer, 0x88);
        sd.handle_data_message_payload(&syn.buf, peer.ident_hash());
        assert_eq!(sd.streams.len(), 1);
        assert_eq!(sd.incoming_streams.len(), 1);
        let stream = sd.accept_incoming().expect("incoming stream");
        let recv_id = stream.lock().unwrap().recv_stream_id;

        // One data packet arrives, followed by the peer's FIN.
        let mut data = Packet::new_header(recv_id, 0x88, 1, 0, &[], 0, 0, &[]);
        data.append_payload(b"tail bytes");
        sd.handle_data_message_payload(&data.buf, peer.ident_hash());
        let fin = Packet::new_header(recv_id, 0x88, 2, 0, &[], PACKET_FLAG_CLOSE, 0, &[]);
        sd.handle_data_message_payload(&fin.buf, peer.ident_hash());
        assert_eq!(stream.lock().unwrap().status, StreamStatus::Closed);

        // Ticks leave the closed stream in place, for the application still holds it and has not yet read the payload.
        sd.tick();
        assert_eq!(sd.streams.len(), 1);

        // The tail is delivered, and dropping the handle lets the next tick reap the stream, so no table entry survives a finished stream.
        let mut buf = [0u8; 64];
        let n = stream.lock().unwrap().read_some(&mut buf);
        assert_eq!(&buf[..n], b"tail bytes");
        drop(stream);
        sd.tick();
        assert!(sd.streams.is_empty());
        assert!(sd.incoming_streams.is_empty());
        assert!(sd.pending_incoming.is_empty());
    }

    /// `take_connect_failures` must still see a failed outgoing connect after
    /// the application has dropped its handle, since lease attribution depends
    /// on that report, and only afterward may the stream be reaped.
    #[test]
    fn connect_failures_are_reported_before_the_stream_is_reaped() {
        let mut sd = StreamingDestination::new();
        let stream = sd.create_outgoing_stream([0x55u8; 32], 80);
        {
            let mut st = stream.lock().unwrap();
            // The SYN timer gives up, no SYN-ACK ever arrives, and the send id stays 0.
            st.handshake_failed_by_network = true;
            st.set_status(StreamStatus::Reset);
        }
        drop(stream);

        // Before the failure is booked, the entry survives the tick so the router
        // can still attribute it to the lease that carried the SYNs; the same pass
        // that would reap it reports it (`tick_and_collect`).
        let report = sd.tick_and_collect();
        assert_eq!(sd.streams.len(), 1);
        assert_eq!(report.failed, vec![[0x55u8; 32]]);

        // Once booked and unreferenced, the stream is reaped on the next tick and never reported again.
        let report = sd.tick_and_collect();
        assert!(sd.streams.is_empty());
        assert!(report.failed.is_empty());
        assert!(sd.take_connect_failures().is_empty());
    }

    /// A local client giving up before the SYN-ACK arrives through `abort()` must
    /// not be booked as a network connect failure, for `note_connect_failure` would
    /// drive a healthy site into backoff over the client's own change of heart.
    #[test]
    fn test_connect_failure_ignores_local_abort() {
        let mut sd = StreamingDestination::new();
        let peer = [0x71u8; 32];
        let stream = sd.create_outgoing_stream(peer, 80);
        {
            let mut st = stream.lock().unwrap();
            st.send(b"GET / HTTP/1.0\r\n\r\n"); // The SYN has left and the status has advanced to `Connecting`.
            assert_eq!(st.status, StreamStatus::Connecting);
            st.abort();
            assert_eq!(st.status, StreamStatus::Terminated);
        }
        assert!(sd.take_connect_failures().is_empty());
    }

    /// A graceful local `close()` before the SYN-ACK is likewise not a network
    /// failure, even after the close has run to completion.
    #[test]
    fn test_connect_failure_ignores_local_close() {
        let mut sd = StreamingDestination::new();
        let peer = [0x72u8; 32];
        let stream = sd.create_outgoing_stream(peer, 80);
        {
            let mut st = stream.lock().unwrap();
            st.send(b"GET / HTTP/1.0\r\n\r\n"); // The SYN is on its way, and the stream now sits in `Connecting`.
            assert_eq!(st.status, StreamStatus::Connecting);
            // With nothing left in flight, the close completes at once rather than lingering in `Closing` while a SYN drains.
            st.sent_packets.clear();
            st.close();
            assert_eq!(st.status, StreamStatus::Closed);
            assert_eq!(st.send_stream_id, 0, "the SYN-ACK never came");
        }
        assert!(sd.take_connect_failures().is_empty());
    }

    /// When a peer resets a stream whose SYN-ACK never arrived, the handshake has
    /// indeed failed, and the router must book that failure.
    #[test]
    fn test_connect_failure_reports_peer_reset() {
        let mut sd = StreamingDestination::new();
        let peer = [0x73u8; 32];
        let stream = sd.create_outgoing_stream(peer, 80);
        let recv_id = {
            let mut st = stream.lock().unwrap();
            st.send(b"GET / HTTP/1.0\r\n\r\n"); // The SYN leaves the stream, which enters `Connecting`.
            assert_eq!(st.status, StreamStatus::Connecting);
            st.recv_stream_id
        };
        // `sendStreamID` echoes our receive id, so the reset packet can route back
        // to this stream, while `receiveStreamID` is still 0 because no SYN-ACK
        // ever named our send id.
        let reset = Packet::new_header(recv_id, 0, 0, 0, &[], PACKET_FLAG_RESET, 0, &[]);
        sd.handle_data_message_payload(&reset.buf, &peer);
        {
            let st = stream.lock().unwrap();
            assert_eq!(st.status, StreamStatus::Reset);
            assert_eq!(st.send_stream_id, 0);
            assert!(st.handshake_failed_by_network);
        }
        assert_eq!(sd.take_connect_failures(), vec![peer]);
        assert!(sd.take_connect_failures().is_empty(), "reported once");
    }

    /// An outgoing stream whose SYN retransmission timer finally gives up, having
    /// spent `MAX_SYN_RESENDS`, must be reported as a network connect failure.
    #[test]
    fn test_connect_failure_reports_syn_resend_exhaustion() {
        let mut sd = StreamingDestination::new();
        let peer = [0x74u8; 32];
        let stream = sd.create_outgoing_stream(peer, 80);
        {
            let mut st = stream.lock().unwrap();
            st.send(b"GET / HTTP/1.0\r\n\r\n"); // The SYN departs and the stream settles into `Connecting`.
            assert_eq!(st.status, StreamStatus::Connecting);
            for _ in 0..=MAX_SYN_RESENDS {
                if let Some(p) = st.sent_packets.values_mut().next() {
                    p.send_time = 0; // The packet is overdue on every pass, so each tick may retransmit it.
                }
                st.tick();
            }
            assert_eq!(st.status, StreamStatus::Reset);
            assert_eq!(st.send_stream_id, 0);
            assert!(st.handshake_failed_by_network);
        }
        assert_eq!(sd.take_connect_failures(), vec![peer]);
    }

    /// A SYN-ACK proves that the destination is reachable, and the router clears
    /// the destination's connect-backoff streak with it, once per stream and
    /// only for outgoing streams, since an incoming stream says nothing about
    /// our path out.
    #[test]
    fn successful_connects_are_reported_once_and_only_for_outgoing_streams() {
        let mut sd = StreamingDestination::new();
        let peer = [0x33u8; 32];
        let stream = sd.create_outgoing_stream(peer, 80);
        let recv_id = {
            let mut st = stream.lock().unwrap();
            st.send(b"request");
            assert_eq!(st.send_stream_id, 0, "no SYN-ACK yet");
            st.recv_stream_id
        };
        assert!(sd.take_connect_successes().is_empty(), "no SYN-ACK yet");

        let synack = Packet::new_header(recv_id, 0x4242, 0, 0, &[], PACKET_FLAG_SYNCHRONIZE, 0, &[]);
        sd.handle_data_message_payload(&synack.buf, &peer);
        {
            let st = stream.lock().unwrap();
            assert_eq!(st.status, StreamStatus::Open);
            assert_eq!(st.send_stream_id, 0x4242, "the SYN-ACK named our send id");
        }
        assert_eq!(sd.take_connect_successes(), vec![peer]);
        assert!(sd.take_connect_successes().is_empty(), "reported once");

        // An incoming stream is no proof of our own path's health and so records no such success.
        let incoming = peer_identity(0x44);
        let syn = syn_from(&incoming, 0x99);
        sd.handle_data_message_payload(&syn.buf, incoming.ident_hash());
        assert!(sd.take_connect_successes().is_empty());
    }

    /// The handshake leg of TTFB is measured from stream creation to SYN-ACK, and
    /// only for outgoing streams, because an incoming stream never waited for one.
    #[test]
    fn syn_to_syn_ack_duration_is_recorded_for_outgoing_streams() {
        let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
            i2p_metrics::DiagGroup::Streaming,
        );
        let before = i2p_metrics::METRICS.stream_syn.snapshot().count;
        let mut sd = StreamingDestination::new();
        let peer = [0x35u8; 32];
        let stream = sd.create_outgoing_stream(peer, 80);
        let recv_id = {
            let mut st = stream.lock().unwrap();
            st.send(b"request");
            st.recv_stream_id
        };
        let synack = Packet::new_header(recv_id, 0x4343, 0, 0, &[], PACKET_FLAG_SYNCHRONIZE, 0, &[]);
        sd.handle_data_message_payload(&synack.buf, &peer);
        // The counter is process-wide and other tests run in parallel, so the
        // sample is asserted monotonically; an incoming stream cannot record one,
        // being created `Open` and never passing through `Connecting`.
        assert!(
            i2p_metrics::METRICS.stream_syn.snapshot().count > before,
            "the SYN-ACK completed the handshake stage"
        );

        // An incoming stream is created open, so there is no handshake interval to measure.
        let incoming = peer_identity(0x46);
        let syn = syn_from(&incoming, 0x98);
        sd.handle_data_message_payload(&syn.buf, incoming.ident_hash());
    }

    /// The pre-SYN backlog, `saved_packets`, and the unclaimed incoming queue,
    /// `pending_incoming`, are bounded in both size and age.
    #[test]
    fn pre_syn_and_pending_backlogs_are_bounded() {
        let mut sd = StreamingDestination::new();
        let peer = [0x40u8; 32];
        let syn_peer = peer_identity(0x40);
        let t0 = now_ms();

        // One follow-on packet arrives for each of many unknown stream ids, and the map is capped as the oldest entries are evicted.
        for i in 0..(MAX_SAVED_PACKET_STREAMS as u32 + 10) {
            let p = Packet::new_header(0, 0x1000 + i, 1, 0, &[], 0, 0, &[]);
            sd.handle_data_message_payload(&p.buf, &peer);
        }
        assert_eq!(sd.saved_packets.len(), MAX_SAVED_PACKET_STREAMS);

        // A single id is capped per stream, so one persistent sender cannot grow its saved list without end.
        for _ in 0..(MAX_SAVED_PACKETS_PER_STREAM * 3) {
            let p = Packet::new_header(0, 0x2000, 1, 0, &[], 0, 0, &[]);
            sd.handle_data_message_payload(&p.buf, &peer);
        }
        assert_eq!(
            sd.saved_packets[&0x2000].packets.len(),
            MAX_SAVED_PACKETS_PER_STREAM
        );

        // Stale pre-SYN packets expire after `MAX_RECEIVE_TIMEOUT`; the horizon is
        // taken after the packets were stamped, so a millisecond tick between `t0`
        // and the last packet cannot leave one just inside the TTL.
        sd.cleanup_at(t0);
        assert!(!sd.saved_packets.is_empty());
        sd.cleanup_at(now_ms() + SAVED_PACKETS_TTL_MS + 1);
        assert!(sd.saved_packets.is_empty());

        // The stream-table ceilings allow one authenticated peer to hold at most
        // `MAX_STREAMS_PER_PEER` streams, so a SYN burst from it is refused rather
        // than allowed to fill the destination's table.
        for i in 0..(MAX_STREAMS_PER_PEER as u32 + 8) {
            let syn = syn_from(&syn_peer, 0x9000 + i);
            sd.handle_data_message_payload(&syn.buf, syn_peer.ident_hash());
        }
        assert_eq!(sd.streams.len(), MAX_STREAMS_PER_PEER);
        assert_eq!(sd.pending_incoming.len(), MAX_STREAMS_PER_PEER);
        assert_eq!(sd.incoming_streams.len(), MAX_STREAMS_PER_PEER);

        // The destination keeps admitting peers until its own ceiling stops the growth, even though each peer remains below its personal limit.
        let mut seed = 0x41u8;
        while sd.streams.len() < MAX_STREAMS_PER_DESTINATION && seed < 0xF0 {
            let other = peer_identity(seed);
            for i in 0..MAX_STREAMS_PER_PEER as u32 {
                let syn = syn_from(&other, (seed as u32) << 16 | i);
                sd.handle_data_message_payload(&syn.buf, other.ident_hash());
            }
            seed += 1;
        }
        assert_eq!(sd.streams.len(), MAX_STREAMS_PER_DESTINATION);
        assert_eq!(sd.incoming_streams.len(), MAX_STREAMS_PER_DESTINATION);

        // Unclaimed streams expire after `PENDING_INCOMING_TIMEOUT`, at which point they are reset and removed from the main table as well.
        sd.cleanup_at(t0 + 3 * PENDING_INCOMING_TIMEOUT_MS);
        assert!(sd.pending_incoming.is_empty());
        assert!(sd.streams.is_empty());
        assert!(sd.incoming_streams.is_empty());
    }

    /// The duplicate-SYN index must not resurrect a terminal stream, for a peer
    /// may open a new stream under a send id it has used before.
    #[test]
    fn terminal_incoming_stream_frees_its_send_id() {
        let mut sd = StreamingDestination::new();
        let peer = peer_identity(0x60);
        let syn = syn_from(&peer, 0xAA);
        sd.handle_data_message_payload(&syn.buf, peer.ident_hash());
        let first = sd.accept_incoming().expect("first stream");
        {
            let mut st = first.lock().unwrap();
            st.set_status(StreamStatus::Reset);
        }
        drop(first);
        sd.tick();
        assert!(sd.incoming_streams.is_empty() && sd.streams.is_empty());

        // The same send id is accepted again, a fresh connection rather than a duplicate to discard.
        sd.handle_data_message_payload(&syn.buf, peer.ident_hash());
        assert_eq!(sd.streams.len(), 1);
        assert!(sd.accept_incoming().is_some());
    }

    // The accept queue keeps its order and its single owner.

    /// Feeds one SYN for the peer's send id `peer_id` and returns our own send id, the key under which the stream sits in `streams`.
    fn syn_for(sd: &mut StreamingDestination, peer: &i2p_core::IdentityEx, peer_id: u32) -> u32 {
        let syn = syn_from(peer, peer_id);
        sd.handle_data_message_payload(&syn.buf, peer.ident_hash());
        let stream = sd.pending_incoming.back().expect("queued").stream().unwrap();
        let our_id = stream.lock().unwrap().recv_stream_id;
        our_id
    }

    /// Queues `count` in-order packets of `len` payload bytes on an incoming stream, as a peer fills the window of a connection nobody has accepted yet.
    fn fill_receive_queue(stream: &Arc<Mutex<Stream>>, count: u32, len: usize) {
        let (peer_id, our_id) = {
            let st = stream.lock().unwrap();
            (st.send_stream_id, st.recv_stream_id)
        };
        let payload = vec![0x5Au8; len];
        let mut st = stream.lock().unwrap();
        for seqn in 1..=count {
            let mut p = Packet::new_header(peer_id, our_id, seqn, 0, &[], 0, 0, &[]);
            p.append_payload(&payload);
            st.handle_next_packet(p);
        }
        assert_eq!(
            st.last_received_seqn as u32, count,
            "every packet was accepted in order"
        );
    }

    /// A SYN without FROM is invalid, a duplicate SYN is filtered, and a later
    /// packet cannot replace the established identity.
    #[test]
    fn a_syn_must_come_from_the_authenticated_peer() {
        let mut sd = StreamingDestination::new();
        let attacker = peer_identity(0x71);
        let victim = peer_identity(0x72);

        // Here FROM carries a victim's identity through the attacker's session, and it must not be believed.
        let forged = syn_from(&victim, 0x1234);
        sd.handle_data_message_payload(&forged.buf, attacker.ident_hash());
        assert!(sd.streams.is_empty(), "a spoofed FROM creates no stream");
        assert!(sd.pending_incoming.is_empty());

        // A bare 22-byte SYN without FROM is rejected, for the option is not optional in this protocol.
        let bare = Packet::new_header(0, 0x1235, 0, 0, &[], PACKET_FLAG_SYNCHRONIZE, 0, &[]);
        assert_eq!(bare.len, MIN_HEADER_SIZE);
        sd.handle_data_message_payload(&bare.buf, attacker.ident_hash());
        assert!(sd.streams.is_empty());

        // A duplicate SYN from the authenticated peer is caught by the repeat filter before a second stream can be created.
        let syn = syn_from(&attacker, 0x1236);
        sd.handle_data_message_payload(&syn.buf, attacker.ident_hash());
        assert_eq!(sd.streams.len(), 1);
        sd.handle_data_message_payload(&syn.buf, attacker.ident_hash());
        assert_eq!(sd.streams.len(), 1, "the duplicate SYN created no stream");

        // A later packet, whatever identity it may carry, cannot replace the established one.
        let stream = sd.accept_incoming().expect("incoming stream");
        let (peer_id, our_id) = {
            let st = stream.lock().unwrap();
            (st.send_stream_id, st.recv_stream_id)
        };
        let swap = Packet::new_header(
            our_id,
            peer_id,
            1,
            0,
            &[],
            PACKET_FLAG_FROM_INCLUDED,
            0,
            &victim.to_bytes(),
        );
        sd.handle_data_message_payload(&swap.buf, attacker.ident_hash());
        let st = stream.lock().unwrap();
        assert_eq!(
            st.remote_identity.as_ref().map(|id| *id.ident_hash()),
            Some(*attacker.ident_hash()),
            "the established identity is not replaceable"
        );
        assert_eq!(st.status, StreamStatus::Terminated, "the spoofed packet was dropped");
    }

    /// The queue is FIFO with a single owner, so a burst is handed out in arrival
    /// order and each stream exactly once; the old `Vec::pop` served the newest
    /// connection first and left the oldest to starve.
    #[test]
    fn incoming_accept_is_fifo_and_hands_each_stream_out_once() {
        let mut sd = StreamingDestination::new();
        let peer = peer_identity(0x61);
        for peer_id in [0x11u32, 0x12, 0x13] {
            syn_for(&mut sd, &peer, peer_id);
        }
        assert_eq!(sd.pending_incoming.len(), 3);

        let mut order = Vec::new();
        while let Some(stream) = sd.accept_incoming() {
            order.push(stream.lock().unwrap().send_stream_id);
        }
        assert_eq!(order, [0x11, 0x12, 0x13], "oldest first, each once");
        assert!(sd.pending_incoming.is_empty());
        // The accepted streams remain live in the main table, for their owner holds them now.
        assert_eq!(sd.streams.len(), 3);
    }

    /// A stream that ended while it waited is never handed to a late acceptor, and
    /// accepting it frees its send id once more.
    #[test]
    fn a_late_accept_never_receives_a_closed_stream() {
        let mut sd = StreamingDestination::new();
        let peer = peer_identity(0x62);
        syn_for(&mut sd, &peer, 0x21);
        // The connection ends while it is still waiting for an acceptor.
        {
            let queued = sd.pending_incoming.front().unwrap().stream().unwrap();
            queued.lock().unwrap().set_status(StreamStatus::Reset);
        }

        assert!(
            sd.accept_incoming().is_none(),
            "a closed connection is not handed out"
        );
        assert!(sd.pending_incoming.is_empty());
        assert!(
            !sd.incoming_streams.contains_key(&0x21),
            "the peer may reopen the send id it used"
        );

        // A later SYN under the same id is a new connection rather than a duplicate, since the previous stream is gone.
        syn_for(&mut sd, &peer, 0x21);
        assert!(sd.accept_incoming().is_some());
    }

    /// Unclaimed streams end at their deadline and leave both tables, while a
    /// stream the application has already taken is left untouched.
    #[test]
    fn an_expired_unclaimed_stream_is_reset_and_leaves_the_tables() {
        let mut sd = StreamingDestination::new();
        let peer = peer_identity(0x63);
        syn_for(&mut sd, &peer, 0x31);
        let claimed = sd.accept_incoming().expect("first stream");
        let claimed_key = claimed.lock().unwrap().recv_stream_id;
        syn_for(&mut sd, &peer, 0x32);

        sd.cleanup_at(now_ms() + 3 * PENDING_INCOMING_TIMEOUT_MS);

        assert!(sd.pending_incoming.is_empty());
        assert_eq!(
            sd.incoming_streams.keys().copied().collect::<Vec<_>>(),
            [0x31],
            "the unclaimed stream released its send id, the claimed one did not"
        );
        assert_eq!(sd.streams.len(), 1, "only the claimed stream stays");
        assert!(sd.streams.contains_key(&claimed_key));
        assert!(
            !claimed.lock().unwrap().status.is_terminal(),
            "cleanup never touches a stream the application owns"
        );
        assert_eq!(sd.pending_bytes, 0, "the accounting followed the sweep");
    }

    /// The byte budget drops the oldest unclaimed stream rather than let every
    /// pending connection pin its receive queue.
    #[test]
    fn the_pending_byte_budget_closes_the_oldest_unclaimed_stream() {
        let mut sd = StreamingDestination::new();
        let peer = peer_identity(0x64);
        let oldest = syn_for(&mut sd, &peer, 0x41);
        let _newer = syn_for(&mut sd, &peer, 0x42);
        let empty = syn_for(&mut sd, &peer, 0x43);

        // Half the budget sits in each of the two oldest streams, and together they exceed it, so the head must go.
        let half = (MAX_PENDING_INCOMING_BYTES / 2) as u32 + 4096;
        let packets = half / 4096 + 1;
        for i in [0usize, 1] {
            let stream = sd.pending_incoming[i].stream().unwrap();
            fill_receive_queue(&stream, packets, 4096);
        }
        let measured = sd
            .pending_incoming
            .iter()
            .filter_map(|e| e.stream())
            .map(|s| s.lock().unwrap().receive_queue_bytes)
            .sum::<usize>();
        assert!(measured > MAX_PENDING_INCOMING_BYTES, "{measured}");

        sd.cleanup_at(now_ms());

        assert!(
            !sd.streams.contains_key(&oldest),
            "the oldest unclaimed stream was closed and removed"
        );
        assert_eq!(
            sd.pending_incoming.len(),
            2,
            "the newer stream and the empty one stay queued"
        );
        assert!(sd.pending_incoming.iter().any(|e| {
            e.stream().map(|s| s.lock().unwrap().recv_stream_id) == Some(empty)
        }));
        assert!(
            sd.pending_bytes <= MAX_PENDING_INCOMING_BYTES,
            "the accounting is within the budget: {}",
            sd.pending_bytes
        );
    }

    /// A queued stream wakes every waiting acceptor rather than leaving them to a
    /// 200 ms timer.
    #[tokio::test]
    async fn a_queued_incoming_stream_wakes_every_acceptor() {
        let mut sd = StreamingDestination::new();
        let mut first = sd.incoming_wake();
        let mut second = sd.incoming_wake();
        let idle = std::time::Duration::from_millis(50);
        assert!(
            tokio::time::timeout(idle, first.changed()).await.is_err(),
            "an empty queue does not wake anybody"
        );

        let peer = peer_identity(0x65);
        syn_for(&mut sd, &peer, 0x51);

        tokio::time::timeout(idle, first.changed())
            .await
            .expect("the first acceptor wakes up")
            .expect("the watch sender is alive");
        tokio::time::timeout(idle, second.changed())
            .await
            .expect("every acceptor sees the new stream, not just one")
            .expect("the watch sender is alive");
    }

    // The tests below follow the state machine and its scheduler.

    fn drain_outbox(outbox: &Outbox) -> Vec<Vec<u8>> {
        let mut q = outbox.lock().unwrap();
        q.drain(..).map(|p| p.bytes.to_vec()).collect()
    }

    /// The retransmission timeout must not be doubled by the ACK-pacing term:
    /// `ack_receive_interval` tracks the spacing of ACK arrivals, which on a
    /// slow tunnel path is simply the packet cadence, about one RTT, and not an
    /// extra delay. Counting it twice made RTO about twice the RTT (live71:
    /// 2844 ms and 5841 ms), so every loss stalled a stream for seconds.
    #[test]
    fn rto_does_not_double_rtt_from_ack_pacing() {
        let outbox = new_outbox();
        let mut s = Stream::new_outgoing(outbox, [0x31u8; 32], 0);
        s.is_first_rtt_sample = true;
        s.ack_receive_interval = 5_000; // Sparse ACKs arrive, one for each slow round trip.
        s.update_rtt_sample(1_200, 1, false);
        let jitter = s.jitter;
        // The expected bound is `rtt + 2*jitter + min(ack interval, rtt)`, never the raw interval itself.
        assert!(
            s.rto as f64 <= 1_200.0 + 2.0 * jitter + 1_200.0 + 1.0,
            "rto {} must stay within ~2x RTT (jitter {jitter})",
            s.rto
        );
        assert!(s.rto > 0);
        // The initial estimate arms the first timer at the published 900 ms.
        assert_eq!(INITIAL_RTT, 900.0);
    }

    /// A full exchange between an outgoing and an incoming stream over two
    /// outboxes: SYN, SYN-ACK, data, quick ACK, after which the sender's
    /// in-flight queue must be drained. This is the live echo path, where
    /// live62 once reported `num_sent_acks: 0` while the same packets were
    /// resent until the stream was reset.
    #[test]
    fn quick_ack_clears_sender_in_flight_queue() {
        let a_out = new_outbox();
        let b_out = new_outbox();
        let mut a = Stream::new_outgoing(a_out.clone(), [0x21u8; 32], 0);
        a.session_authenticated = true;
        let mut b = Stream::new_incoming(b_out.clone());
        b.remote_dest_key = Some([0x22u8; 32]);
        b.session_authenticated = true;
        unpaced(&mut a);
        unpaced(&mut b);

        // The SYN carries application data with it, as the first packet is allowed to do.
        a.send(b"hello");
        let syn = drain_outbox(&a_out).pop().expect("SYN emitted");
        b.handle_next_packet(Packet::from_bytes(&syn).unwrap());
        assert_eq!(b.status, StreamStatus::Open, "SYN-ACK sent, stream open");

        // The SYN-ACK returns to the client, opening the stream.
        let synack = drain_outbox(&b_out).pop().expect("SYN-ACK emitted");
        a.handle_next_packet(Packet::from_bytes(&synack).unwrap());
        assert_eq!(a.status, StreamStatus::Open);
        assert_ne!(a.send_stream_id, 0, "send id learned from SYN-ACK");
        assert!(
            a.sent_packets.is_empty(),
            "SYN-ACK acknowledges the SYN: {:?}",
            a.sent_packets
        );

        // The peer echoes data on its own stream, now open, while the bridge flushes its buffered data from the periodic tick.
        b.send(b"hello");
        unpaced(&mut b);
        b.tick();
        for p in drain_outbox(&b_out) {
            a.handle_next_packet(Packet::from_bytes(&p).unwrap());
        }
        assert_eq!(a.num_received_packets, 2, "SYN-ACK + one data packet");

        // The scheduled quick ACK fires on the next tick and must cover the packet that was received.
        a.scheduled_ack_at = 0;
        a.is_ack_send_scheduled = true;
        a.tick();
        assert!(a.num_sent_acks >= 1, "receiver sent a quick ACK");

        let acks = drain_outbox(&a_out);
        assert!(!acks.is_empty(), "quick ACK emitted to the outbox");
        for p in &acks {
            b.handle_next_packet(Packet::from_bytes(p).unwrap());
        }
        assert!(
            b.sent_packets.is_empty(),
            "peer's in-flight queue drained by our ACK: {:?}",
            b.sent_packets
        );
    }

    /// The ACK builder raised `ackThrough` to the highest saved seqn, while
    /// `Packet::new_header` silently truncated the NACK list to the eight words
    /// reserved for the SYN destination hash. With only #10 delivered, #9 fell
    /// outside the NACKs yet still sat below `ackThrough`, so the sender freed it
    /// as acknowledged and both sides waited forever. Every hole up to `ackThrough`
    /// must therefore be described.
    #[test]
    fn quick_ack_nacks_every_hole_up_to_ack_through() {
        let a_out = new_outbox();
        let b_out = new_outbox();
        let mut a = Stream::new_outgoing(a_out.clone(), [0x21u8; 32], 0);
        a.session_authenticated = true;
        let mut b = Stream::new_incoming(b_out.clone());
        b.remote_dest_key = Some([0x22u8; 32]);
        b.session_authenticated = true;
        unpaced(&mut a);
        unpaced(&mut b);

        // The SYN and SYN-ACK complete the handshake.
        a.send(b"");
        let syn = drain_outbox(&a_out).pop().expect("SYN emitted");
        b.handle_next_packet(Packet::from_bytes(&syn).unwrap());
        let synack = drain_outbox(&b_out).pop().expect("SYN-ACK emitted");
        a.handle_next_packet(Packet::from_bytes(&synack).unwrap());
        assert_eq!(a.status, StreamStatus::Open);
        assert_eq!(b.last_received_seqn, 0);

        // Window 1..=10 leaves the sender, but only packet #10 reaches the peer.
        for i in 1..=10u32 {
            a.send(&i.to_be_bytes());
        }
        let sent: Vec<Packet> = drain_outbox(&a_out)
            .into_iter()
            .map(|p| Packet::from_bytes(&p).unwrap())
            .collect();
        assert_eq!(
            sent.iter().map(|p| p.seqn()).collect::<Vec<_>>(),
            (1..=10).collect::<Vec<_>>()
        );
        b.packet_ack_interval_rem = 100_000; // Pacing is kept out of the assertion, leaving only the loss behaviour under test.
        b.handle_next_packet(Packet::from_bytes(sent[9].as_bytes()).unwrap());
        assert_eq!(b.last_received_seqn, 0, "#10 is parked as out of order");

        let ack = Packet::from_bytes(&drain_outbox(&b_out).pop().expect("ACK")).unwrap();
        assert_eq!(ack.ack_through(), 10);
        assert_eq!(ack.nacks(), (1..=9).collect::<Vec<_>>());

        // The sender keeps every NACKed packet in flight, once the threshold is
        // reached, fast-retransmits #9 rather than treating it as acknowledged.
        for _ in 0..FAST_RETRANSMIT_THRESHOLD {
            a.handle_next_packet(Packet::from_bytes(ack.as_bytes()).unwrap());
        }
        assert_eq!(
            a.sent_packets.keys().copied().collect::<Vec<_>>(),
            (1..=9).collect::<Vec<_>>()
        );
        let resent: Vec<u32> = drain_outbox(&a_out)
            .into_iter()
            .map(|p| Packet::from_bytes(&p).unwrap().seqn())
            .collect();
        assert!(resent.contains(&9), "packet #9 retransmitted: {resent:?}");
    }

    /// `nackCount` holds at most 255 entries. When the run of holes does not fit,
    /// `ackThrough` must stop before the first undescribed hole, since the sender
    /// frees everything at or below `ackThrough` that is not NACKed. `ackThrough`
    /// may still pass the last NACK when the packets after it were actually
    /// received.
    #[test]
    fn quick_ack_caps_nacks_and_never_acks_an_undescribed_hole() {
        let outbox = new_outbox();
        let mut s = Stream::new_incoming(outbox.clone());
        s.status = StreamStatus::Open;
        s.send_stream_id = 0x1234_5678;
        s.recv_stream_id = 0x8765_4321;
        s.remote_dest_key = Some([0x22u8; 32]);
        s.session_authenticated = true;
        s.last_received_seqn = 0;
        s.last_confirmed_received_seqn = 0;
        // A periodic ACK is already armed, so out-of-order packets must not emit an ACK of their own before the assertion below.
        s.is_ack_send_scheduled = true;
        s.scheduled_ack_at = now_ms() + 60_000;

        // Packets 2, 257 and 400 arrive, while 1, 3..=256 and 258..=399 remain holes.
        for &seqn in &[2u32, 257, 400] {
            let mut p = Packet::new_header(
                s.send_stream_id,
                s.recv_stream_id,
                seqn,
                0,
                &[],
                0,
                0,
                &[],
            );
            p.append_payload(&seqn.to_be_bytes());
            s.handle_next_packet(p);
        }
        assert_eq!(s.saved_packets.len(), 3);

        s.packet_ack_interval_rem = 1_000_000;
        s.send_quick_ack();
        let sent = drain_outbox(&outbox);
        assert_eq!(sent.len(), 1);
        let ack = Packet::from_bytes(&sent[0]).unwrap();
        assert_eq!(ack.ack_through(), 257);
        assert_eq!(ack.nack_count(), u8::MAX);
        let nacks = ack.nacks();
        assert_eq!(nacks.len(), 255);
        for seqn in 1..=ack.ack_through() {
            if seqn != 2 && seqn != 257 {
                assert!(nacks.contains(&seqn), "hole {seqn} left undescribed");
            }
        }
        assert!(
            nacks.iter().all(|&n| n <= 256),
            "258..=399 have no NACK and must stay above ackThrough"
        );
        assert_eq!(s.last_confirmed_received_seqn, 257);

        // When every missing packet has arrived, the stream recovers byte for byte.
        let mut expected = Vec::new();
        for seqn in 1..=400u32 {
            expected.extend_from_slice(&seqn.to_be_bytes());
            if matches!(seqn, 2 | 257 | 400) {
                continue; // The packet was already delivered out of order and must not be delivered twice.
            }
            let mut p = Packet::new_header(
                s.send_stream_id,
                s.recv_stream_id,
                seqn,
                0,
                &[],
                0,
                0,
                &[],
            );
            p.append_payload(&seqn.to_be_bytes());
            s.handle_next_packet(p);
        }
        assert_eq!(s.last_received_seqn, 400);
        assert!(s.saved_packets.is_empty());

        let mut got = Vec::new();
        let mut buf = vec![0u8; 8192];
        loop {
            let n = s.read_some(&mut buf);
            if n == 0 {
                break;
            }
            got.extend_from_slice(&buf[..n]);
        }
        assert_eq!(got, expected);
    }

    fn flags_of(bytes: &[u8]) -> u16 {
        Packet::from_bytes(bytes).unwrap().flags()
    }

    /// Live148: a scheduled ACK whose deadline lies in the past must be
    /// consumed once, not re-armed and re-logged on every 50 ms tick. One idle
    /// stream emitted 2,681,257 `scheduled ACK fired late` lines over 32 h
    /// because an early return left the flag armed forever.
    #[test]
    fn a_stale_scheduled_ack_is_consumed_once() {
        let outbox = new_outbox();
        let mut s = Stream::new_outgoing(outbox.clone(), [0x23u8; 32], 0);
        s.session_authenticated = true;
        unpaced(&mut s);
        // A SYN has been sent with no reply, so the ACK path has nothing to confirm and returns before emitting anything.
        s.send(b"x");
        drain_outbox(&outbox);
        s.send_stream_id = 1234;
        s.is_ack_send_scheduled = true;
        s.scheduled_ack_at = 0; // The deadline is set to 1970, as stale as a deadline can be.
        s.tick();
        assert!(
            !s.is_ack_send_scheduled,
            "stale deadline must be consumed even when no ACK is sent"
        );
        // A quiet tick afterward must not resurrect the stale deadline.
        s.tick();
        assert!(!s.is_ack_send_scheduled, "the flag stays clear while idle");
    }

    #[test]
    fn test_outgoing_state_transitions() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x01u8; 32], 0);
        unpaced(&mut stream);
        assert_eq!(stream.status, StreamStatus::New);

        // The first send emits the SYN and moves the stream to `Connecting`.
        stream.send(b"hello");
        assert_eq!(stream.status, StreamStatus::Connecting);
        let sent = drain_outbox(&outbox);
        assert_eq!(sent.len(), 1);
        let syn = Packet::from_bytes(&sent[0]).unwrap();
        assert!(syn.is_syn());
        assert_eq!(syn.seqn(), 0);
        // The first packet bundles buffered data, as the published sender fills the SYN from the send buffer: `hello` rides on the SYN itself.
        assert!(syn.payload() == b"hello");

        // The SYN-ACK establishes the stream, revealing our send id and promoting it to `Open`; because the payload was already delivered with the SYN, it must not be sent a second time.
        let mut synack = Packet::new_header(
            stream.recv_stream_id,
            77,
            0,
            0,
            &[],
            PACKET_FLAG_SYNCHRONIZE,
            0,
            &[],
        );
        synack.send_time = 0;
        stream.handle_next_packet(synack);
        assert_eq!(stream.status, StreamStatus::Open);
        assert_eq!(stream.send_stream_id, 77);
        // The payload was delivered with the SYN as drained above, so nothing else may carry it again.
        let sent = drain_outbox(&outbox);
        assert!(sent
            .iter()
            .all(|b| Packet::from_bytes(b).unwrap().payload().is_empty()));
    }

    /// The close once reached `Closed` before the FIN was even sent, so
    /// `scheduler_closed` never retransmitted it and one lost FIN left the peer
    /// with an open stream forever. The FIN is now tracked like any other packet,
    /// and only its ACK completes the close.
    #[test]
    fn close_emits_fin_and_waits_for_its_ack() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x04u8; 32], 0);
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 5;
        stream.recv_stream_id = 6;

        stream.close();
        assert_eq!(
            stream.status,
            StreamStatus::Closing,
            "the FIN is in flight, not yet acknowledged"
        );
        assert!(stream.fin_sent);
        let sent = drain_outbox(&outbox);
        assert!(sent
            .iter()
            .any(|b| flags_of(b) & PACKET_FLAG_CLOSE != 0));
        // The FIN is tracked for ACK processing and for RTO resends alike.
        assert_eq!(stream.sent_packets.len(), 1);
        let fin_seqn = *stream.sent_packets.keys().next().expect("FIN tracked");

        // A lost FIN must be retransmitted rather than quietly forgotten.
        stream.sent_packets.values_mut().next().expect("FIN").send_time = 0;
        stream.tick();
        assert_eq!(
            drain_outbox(&outbox)
                .iter()
                .filter(|b| flags_of(b) & PACKET_FLAG_CLOSE != 0)
                .count(),
            1,
            "the RTO resent the FIN"
        );

        // The cumulative ACK covering the FIN's sequence number completes the close.
        let ack = Packet::new_header(6, 5, fin_seqn, fin_seqn, &[], 0, 0, &[]);
        stream.handle_next_packet(ack);
        assert_eq!(stream.status, StreamStatus::Closed);
    }

    #[test]
    fn test_close_waits_for_drain_then_fin() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x03u8; 32], 0);
        unpaced(&mut stream);
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 10;
        stream.recv_stream_id = 20;
        stream.window_size = 1.0;

        stream.send(b"chunk"); // One packet is in flight at seqn 0, filling the window.
        stream.send(b"more"); // The next bytes are buffered, blocked by the full window.
        assert!(!stream.send_buffer.is_empty());
        drain_outbox(&outbox);

        // Closing while data is still buffered emits no FIN yet, for the bytes must go first.
        stream.close();
        assert_eq!(stream.status, StreamStatus::Closing);

        // An ACK for seqn 0 lets `more` flush, but it is still in flight, so the stream remains `Closing`.
        let ack0 = Packet::new_header(20, 10, 0, 0, &[], 0, 0, &[]);
        stream.handle_next_packet(ack0);
        assert_eq!(stream.status, StreamStatus::Closing);
        let sent = drain_outbox(&outbox);
        assert!(sent.iter().any(|b| {
            let p = Packet::from_bytes(b).unwrap();
            p.payload() == b"more"
        }));
        assert!(sent.iter().all(|b| flags_of(b) & PACKET_FLAG_CLOSE == 0));

        // An ACK for seqn 1 drains everything, the FIN goes out, and the stream is still `Closing`.
        let ack1 = Packet::new_header(20, 10, 1, 1, &[], 0, 0, &[]);
        stream.handle_next_packet(ack1);
        assert_eq!(stream.status, StreamStatus::Closing);
        let sent = drain_outbox(&outbox);
        assert!(sent
            .iter()
            .any(|b| flags_of(b) & PACKET_FLAG_CLOSE != 0));

        // The ACK for the FIN itself closes the stream.
        let fin_seqn = *stream.sent_packets.keys().next().expect("FIN tracked");
        let ack_fin = Packet::new_header(
            20,
            10,
            fin_seqn,
            fin_seqn,
            &[],
            0,
            0,
            &[],
        );
        stream.handle_next_packet(ack_fin);
        assert_eq!(stream.status, StreamStatus::Closed);
    }

    /// Giving up on a handshake must not keep the SYN alive. `reset()` drops
    /// everything and sends nothing, since the peer has no send id of ours to route
    /// an RST, and the local close is never booked as a network failure.
    #[test]
    fn reset_on_connecting_is_local_and_silent() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x21u8; 32], 80);
        unpaced(&mut stream);
        stream.send(b"GET / HTTP/1.0\r\n\r\n");
        assert_eq!(stream.status, StreamStatus::Connecting);
        assert_eq!(stream.send_stream_id, 0, "no SYN-ACK yet");
        drain_outbox(&outbox);

        stream.reset();
        assert_eq!(stream.status, StreamStatus::Terminated);
        assert!(!stream.handshake_failed_by_network);
        assert!(stream.sent_packets.is_empty());
        assert_eq!(stream.send_buffered_bytes(), 0);
        assert!(
            drain_outbox(&outbox).is_empty(),
            "no RST without a send id the peer could route"
        );

        // The resend timer dies with the stream, so no SYN keeps leaving.
        for _ in 0..(MAX_SYN_RESENDS + 2) {
            stream.tick();
        }
        assert!(drain_outbox(&outbox).is_empty());
    }

    /// `reset()` on an established stream tells the peer, so that it stops
    /// retransmitting into a stream this router no longer holds.
    #[test]
    fn reset_on_open_sends_a_signed_rst() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x22u8; 32], 80);
        let alice = i2p_core::destination::LocalDestination::generate();
        stream.set_local_identity(
            alice.identity.to_bytes(),
            alice.signing_key.to_bytes().to_vec(),
        );
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 42;
        stream.recv_stream_id = 43;

        stream.reset();
        assert_eq!(stream.status, StreamStatus::Terminated);
        assert!(stream.sent_packets.is_empty(), "an RST is not retransmitted");
        let sent = drain_outbox(&outbox);
        assert_eq!(sent.len(), 1, "exactly one RST");
        let rst = Packet::from_bytes(&sent[0]).expect("parse RST");
        assert!(rst.is_reset());
        assert_eq!(rst.send_stream_id(), 42);
        assert_eq!(rst.recv_stream_id(), 43);
        assert!(rst.is_signature_included(), "CLOSE/RESET must be signed");
        assert!(
            rst.is_from_included(),
            "the RST carries our identity for the peer to verify"
        );
        // The signature must verify against the identity that the packet itself carries.
        let identity = i2p_core::IdentityEx::from_bytes(&rst.buf[rst.options_offset()..])
            .expect("FROM identity");
        let consumed = identity.full_len();
        let raw: [u8; 32] = identity
            .signing_public_key_raw()
            .try_into()
            .expect("ed25519 key");
        let vk = i2p_core::ed25519_dalek::VerifyingKey::from_bytes(&raw).expect("verifying key");
        assert!(rst.verify_at(consumed, &vk), "valid RST signature");
    }

    /// Closing a handshake whose SYNs were never answered is a failed connect once
    /// the retransmission budget runs out, so the lease that swallowed every one of
    /// them must be rotated rather than kept.
    #[test]
    fn closing_an_unanswered_syn_books_a_connect_failure() {
        let mut sd = StreamingDestination::new();
        let peer = [0x23u8; 32];
        let stream = sd.create_outgoing_stream(peer, 80);
        {
            let mut st = stream.lock().unwrap();
            unpaced(&mut st);
            st.send(b"GET / HTTP/1.0\r\n\r\n");
            st.close();
            assert_eq!(st.status, StreamStatus::Closing);
            for _ in 0..=MAX_SYN_RESENDS {
                if let Some(p) = st.sent_packets.values_mut().next() {
                    p.send_time = 0;
                }
                st.tick();
            }
            assert_eq!(st.status, StreamStatus::Reset);
            assert!(st.handshake_failed_by_network);
            assert_eq!(st.send_stream_id, 0);
        }
        assert_eq!(sd.take_connect_failures(), vec![peer]);
    }

    #[test]
    fn test_peer_close_sends_fin_back() {
        let outbox = new_outbox();
        let mut stream = Stream::new_incoming(outbox.clone());
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 5;
        stream.recv_stream_id = 6;
        stream.remote_dest_key = Some([0x11u8; 32]);
        // Inbound packets arrive through the destination's authenticated ratchet session, as the bridge marks them, so an unsigned FIN from an established session is accepted.
        stream.session_authenticated = true;

        let fin = Packet::new_header(6, 5, 0, 0, &[], PACKET_FLAG_CLOSE, 0, &[]);
        stream.handle_next_packet(fin);
        assert_eq!(stream.status, StreamStatus::Closed);
        let sent = drain_outbox(&outbox);
        assert!(sent
            .iter()
            .any(|b| flags_of(b) & PACKET_FLAG_CLOSE != 0));
    }

    /// An ECHO ping draws a pong answer, and the round trip is recorded, the same small exchange that the BOB `ping` command performs.
    #[test]
    fn ping_gets_pong_and_records_rtt() {
        use i2p_core::destination::LocalDestination;
        let alice = LocalDestination::generate();
        let bob = LocalDestination::generate();

        let mut a = StreamingDestination::new();
        a.set_local_identity(
            alice.identity.to_bytes(),
            alice.signing_key.to_bytes().to_vec(),
        );
        let mut b = StreamingDestination::new();
        b.set_local_identity(bob.identity.to_bytes(), bob.signing_key.to_bytes().to_vec());

        a.send_ping(*bob.ident_hash());
        let ping = {
            let mut q = a.outbox.lock().unwrap();
            q.pop_front().expect("ping queued")
        };
        assert_eq!(ping.dest, *bob.ident_hash());
        let ping_pkt = Packet::from_bytes(&ping.bytes).unwrap();
        assert!(ping_pkt.is_echo(), "ping carries the ECHO flag");
        assert_ne!(ping_pkt.send_stream_id(), 0, "ping has a stream id");

        // Bob receives it on an unknown stream as a ping and answers with a pong routed back to the hash of the FROM identity.
        b.handle_data_message_payload(&ping.bytes, alice.ident_hash());
        let pong = {
            let mut q = b.outbox.lock().unwrap();
            q.pop_front().expect("pong queued")
        };
        assert_eq!(pong.dest, *alice.ident_hash());
        let pong_pkt = Packet::from_bytes(&pong.bytes).unwrap();
        assert!(pong_pkt.is_echo() && pong_pkt.send_stream_id() == 0);
        assert_eq!(pong_pkt.recv_stream_id(), ping_pkt.send_stream_id());

        // Alice records the round trip, and only once.
        a.handle_data_message_payload(&pong.bytes, bob.ident_hash());
        assert!(a.take_pong(bob.ident_hash()).is_some());
        assert!(a.take_pong(bob.ident_hash()).is_none());

        // A ping whose contents were tampered with must not be answered.
        let mut tampered = ping.bytes.to_vec();
        let last = tampered.len() - 1;
        tampered[last] ^= 0xff;
        assert!(verify_unbound_packet(&Packet::from_bytes(&tampered).unwrap()).is_none());
    }

    #[test]
    fn test_unsigned_fin_without_session_auth_is_rejected() {
        let outbox = new_outbox();
        let mut stream = Stream::new_incoming(outbox.clone());
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 5;
        stream.recv_stream_id = 6;
        stream.remote_dest_key = Some([0x11u8; 32]);
        // With neither session authentication nor a signature, the packet is dropped, as the protocol requires.
        let fin = Packet::new_header(6, 5, 0, 0, &[], PACKET_FLAG_CLOSE, 0, &[]);
        stream.handle_next_packet(fin);
        assert_eq!(stream.status, StreamStatus::Terminated);
    }

    #[test]
    fn signed_syn_carries_from_mtu_and_nack_ident() {
        use i2p_core::destination::LocalDestination;
        let alice = LocalDestination::generate();
        let bob = LocalDestination::generate();

        let outbox = new_outbox();
        let mut a = Stream::new_outgoing(outbox.clone(), *bob.ident_hash(), 0);
        a.set_local_identity(alice.identity.to_bytes(), alice.signing_key.to_bytes().to_vec());
        a.send(b"");
        let syn_bytes = drain_outbox(&outbox).pop().expect("SYN emitted");
        let syn = Packet::from_bytes(&syn_bytes).unwrap();
        assert!(syn.is_syn());
        assert!(syn.flags() & PACKET_FLAG_NO_ACK != 0, "first packet is NO_ACK");
        assert!(syn.flags() & PACKET_FLAG_FROM_INCLUDED != 0);
        assert!(
            syn.flags() & PACKET_FLAG_MAX_PACKET_SIZE_INCLUDED != 0
        );
        assert!(syn.flags() & PACKET_FLAG_SIGNATURE_INCLUDED != 0);
        // The NACK-ident convention packs the destination hash into 8 NACK words, here the hash being dialed.
        assert_eq!(syn.nack_count() as usize, SYN_DESTINATION_HASH_WORDS);
        let mut hash = [0u8; 32];
        for i in 0..8 {
            hash[i * 4..i * 4 + 4].copy_from_slice(&syn.nack(i).to_be_bytes());
        }
        assert_eq!(&hash, bob.ident_hash());

        // The options are laid out as `[DELAY_REQUESTED:2][identity][mtu:2][signature:64]`, each field in that order.
        let opts = syn.options();
        let id = i2p_core::IdentityEx::from_bytes(&opts[2..]).expect("FROM identity");
        assert_eq!(id.ident_hash(), alice.ident_hash());
        let mtu_off = 2 + id.full_len();
        assert_eq!(
            u16::from_be_bytes([opts[mtu_off], opts[mtu_off + 1]]) as usize,
            STREAMING_MTU
        );
        let raw: [u8; 32] = id.signing_public_key_raw().try_into().unwrap();
        let vk = i2p_core::ed25519_dalek::VerifyingKey::from_bytes(&raw).unwrap();
        assert!(syn.verify_at(mtu_off + 2, &vk), "SYN signature must verify");

        // The peer accepts the signed SYN and learns our identity from its options.
        let mut b = Stream::new_incoming(new_outbox());
        b.remote_dest_key = Some(*alice.ident_hash());
        b.handle_next_packet(Packet::from_bytes(syn.as_bytes()).unwrap());
        assert_ne!(b.status, StreamStatus::Terminated, "signed SYN accepted");
        assert_eq!(
            b.remote_identity.as_ref().map(|i| *i.ident_hash()),
            Some(*alice.ident_hash())
        );
        assert_eq!(b.remote_max_packet_size, STREAMING_MTU);
    }

    #[test]
    fn tampered_syn_signature_is_rejected() {
        use i2p_core::destination::LocalDestination;
        let alice = LocalDestination::generate();
        let bob = LocalDestination::generate();

        let outbox = new_outbox();
        let mut a = Stream::new_outgoing(outbox.clone(), *bob.ident_hash(), 0);
        a.set_local_identity(alice.identity.to_bytes(), alice.signing_key.to_bytes().to_vec());
        a.send(b"");
        let mut syn_bytes = drain_outbox(&outbox).pop().expect("SYN emitted");
        let last = syn_bytes.len() - 1;
        syn_bytes[last] ^= 0x01; // The final signature byte is flipped to corrupt the signature.

        let mut b = Stream::new_incoming(new_outbox());
        b.remote_dest_key = Some(*alice.ident_hash());
        b.handle_next_packet(Packet::from_bytes(&syn_bytes).unwrap());
        assert_eq!(b.status, StreamStatus::Terminated);
    }

    #[test]
    fn signed_fin_verifies_against_known_identity() {
        use i2p_core::destination::LocalDestination;
        let alice = LocalDestination::generate();

        let outbox = new_outbox();
        let mut a = Stream::new_outgoing(outbox.clone(), [0x77u8; 32], 0);
        a.set_local_identity(alice.identity.to_bytes(), alice.signing_key.to_bytes().to_vec());
        a.status = StreamStatus::Open;
        a.send_stream_id = 1;
        a.recv_stream_id = 2;
        a.send_close();
        let fin_bytes = drain_outbox(&outbox).pop().expect("FIN emitted");
        let fin = Packet::from_bytes(&fin_bytes).unwrap();
        assert!(fin.is_close());
        assert!(fin.is_signature_included());

        let mut b = Stream::new_incoming(new_outbox());
        b.status = StreamStatus::Open;
        b.send_stream_id = 2;
        b.recv_stream_id = 1;
        b.remote_dest_key = Some([0x77u8; 32]);
        b.remote_identity = Some(alice.identity.clone());
        b.handle_next_packet(fin);
        assert_ne!(b.status, StreamStatus::Terminated, "signed FIN accepted");
    }

    /// A legacy destination observed in live48 signs with DSA-SHA1: its
    /// SYN-ACK carries `FROM` with a signing type 0 identity. The packet
    /// arrived through the authenticated ratchet session, so, exactly as the
    /// option parser skips verification when `verified = true` and imposes no
    /// type requirement, the type-0 signature block of 40 bytes is skipped and
    /// the stream establishes. Before the fix an EdDSA-only check dropped it
    /// as `signature type 0 unsupported` and the fetch died.
    #[test]
    fn legacy_dsa_signed_synack_accepted_over_authenticated_session() {
        let outbox = new_outbox();
        let mut s = Stream::new_outgoing(outbox.clone(), [0x44u8; 32], 0);
        s.session_authenticated = true;
        s.send(b"request"); // The SYN goes out and the stream moves to `Connecting`.
        let peer_id = s.recv_stream_id; // The peer's send id is chosen as the matching key.

        let dsa = i2p_core::IdentityEx::new(
            &[0x33u8; 256],
            &[0x44u8; 128],
            i2p_core::identity::SIGNING_KEY_TYPE_DSA_SHA1,
            i2p_core::identity::CRYPTO_KEY_TYPE_ELGAMAL,
        );
        // The FROM identity must be the authenticated peer, demands.
        s.remote_dest_key = Some(*dsa.ident_hash());
        let mut options = dsa.to_bytes();
        options.extend(std::iter::repeat_n(0u8, 40)); // A 40-byte DSA signature fills the option.
        let flags = PACKET_FLAG_SYNCHRONIZE
            | PACKET_FLAG_FROM_INCLUDED
            | PACKET_FLAG_SIGNATURE_INCLUDED;
        let synack = Packet::new_header(peer_id, 7, 0, 0, &[], flags, 0, &options);
        s.handle_next_packet(synack);
        assert_eq!(
            s.status,
            StreamStatus::Open,
            "a type-0 signed SYNACK over an authenticated session establishes the stream"
        );
    }

    /// A signing service observed in live48 signs with an offline (transient)
    /// key: its SYN-ACK carries `PACKET_FLAG_OFFLINE_SIGNATURE` (`flags=0x8eb`).
    /// Over an authenticated session the reference parsers read the block,
    /// `timestamp:4 || key type:2 || transient pubkey || identity signature`,
    /// and skip it without verification, while the transient signature that
    /// follows is skipped by its own length.
    #[test]
    fn offline_signature_block_is_skipped_over_authenticated_session() {
        use i2p_core::destination::LocalDestination;
        let alice = LocalDestination::generate();

        let outbox = new_outbox();
        let mut s = Stream::new_outgoing(outbox.clone(), [0x55u8; 32], 0);
        s.remote_dest_key = Some(*alice.ident_hash());
        s.session_authenticated = true;
        s.send(b"request"); // The SYN is emitted and the stream enters `Connecting`.
        let peer_id = s.recv_stream_id;

        let mut options = alice.identity.to_bytes();
        options.extend_from_slice(&[0u8; 4]); // A four-byte timestamp begins the offline key block.
        options.extend_from_slice(
            &i2p_core::identity::SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519.to_be_bytes(),
        );
        options.extend(std::iter::repeat_n(0u8, 32)); // Thirty-two bytes hold the transient public key.
        options.extend(std::iter::repeat_n(0u8, 64)); // Sixty-four bytes are reserved for the identity signature.
        options.extend(std::iter::repeat_n(0u8, 64)); // Another sixty-four bytes carry the transient signature that follows.
        let flags = PACKET_FLAG_SYNCHRONIZE
            | PACKET_FLAG_FROM_INCLUDED
            | PACKET_FLAG_SIGNATURE_INCLUDED
            | PACKET_FLAG_OFFLINE_SIGNATURE;
        let synack = Packet::new_header(peer_id, 9, 0, 0, &[], flags, 0, &options);
        s.handle_next_packet(synack);
        assert_eq!(
            s.status,
            StreamStatus::Open,
            "an offline-signature SYNACK over an authenticated session is accepted"
        );
    }

    /// The fail-closed deviation for unauthenticated offline signatures remains in place, since no offline key verification is implemented.
    #[test]
    fn offline_signature_without_session_auth_is_still_dropped() {
        use i2p_core::destination::LocalDestination;
        let alice = LocalDestination::generate();

        let outbox = new_outbox();
        let mut s = Stream::new_outgoing(outbox.clone(), [0x66u8; 32], 0);
        s.session_authenticated = false;
        let peer_id = s.recv_stream_id;

        let mut options = alice.identity.to_bytes();
        options.extend_from_slice(&[0u8; 4]);
        options.extend_from_slice(
            &i2p_core::identity::SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519.to_be_bytes(),
        );
        options.extend(std::iter::repeat_n(0u8, 32));
        options.extend(std::iter::repeat_n(0u8, 64));
        options.extend(std::iter::repeat_n(0u8, 64));
        let flags = PACKET_FLAG_SYNCHRONIZE
            | PACKET_FLAG_FROM_INCLUDED
            | PACKET_FLAG_SIGNATURE_INCLUDED
            | PACKET_FLAG_OFFLINE_SIGNATURE;
        let synack = Packet::new_header(peer_id, 11, 0, 0, &[], flags, 0, &options);
        s.handle_next_packet(synack);
        assert_eq!(s.status, StreamStatus::Terminated);
    }

    /// A peer that already knows our identity signs its packets without the
    /// FROM option: the FROM option appears on the connection's first packet
    /// only, and reset paths send none at all. The stream must authenticate
    /// those packets from the identity supplied by the verified lease set, just
    /// as the reference constructor seeds its remote identity from the remote
    /// lease set.
    #[test]
    fn signed_packet_without_from_is_accepted_with_a_lease_set_identity() {
        use i2p_core::destination::LocalDestination;
        let alice = LocalDestination::generate();
        let bob = LocalDestination::generate();

        let ids: RemoteIdentityMap = Default::default();
        ids.lock()
            .unwrap()
            .insert(*alice.ident_hash(), alice.identity.to_bytes());

        let mut b = StreamingDestination::new();
        b.set_local_identity(bob.identity.to_bytes(), bob.signing_key.to_bytes().to_vec());
        b.set_remote_identity_source(ids);

        let stream = b.create_outgoing_stream(*alice.ident_hash(), 80);
        let (recv_id, our_send_id) = {
            let mut st = stream.lock().unwrap();
            st.send(b"request"); // The SYN leaves and the stream moves into `Connecting`.
            (st.recv_stream_id, st.send_stream_id)
        };

        // A SYN-ACK arrives carrying a signature but no FROM option.
        let options = vec![0u8; 64];
        let flags = PACKET_FLAG_SYNCHRONIZE | PACKET_FLAG_SIGNATURE_INCLUDED;
        let synack = Packet::new_header(recv_id, our_send_id, 0, 0, &[], flags, 0, &options);
        b.handle_data_message_payload(&synack.buf, alice.ident_hash());

        assert_eq!(
            stream.lock().unwrap().status,
            StreamStatus::Open,
            "the lease-set identity authenticates a signature-only SYN-ACK"
        );
    }

    /// Fail-closed remains the default: when no lease set stands behind the destination hash, the signature-only packet is still dropped.
    #[test]
    fn signed_packet_without_from_is_dropped_without_a_lease_set_identity() {
        use i2p_core::destination::LocalDestination;
        let alice = LocalDestination::generate();
        let bob = LocalDestination::generate();

        let mut b = StreamingDestination::new();
        b.set_local_identity(bob.identity.to_bytes(), bob.signing_key.to_bytes().to_vec());

        let stream = b.create_outgoing_stream(*alice.ident_hash(), 80);
        let (recv_id, our_send_id) = {
            let mut st = stream.lock().unwrap();
            st.send(b"request"); // The SYN is emitted and the status becomes `Connecting`.
            (st.recv_stream_id, st.send_stream_id)
        };

        let options = vec![0u8; 64];
        let flags = PACKET_FLAG_SYNCHRONIZE | PACKET_FLAG_SIGNATURE_INCLUDED;
        let synack = Packet::new_header(recv_id, our_send_id, 0, 0, &[], flags, 0, &options);
        b.handle_data_message_payload(&synack.buf, alice.ident_hash());

        assert_ne!(
            stream.lock().unwrap().status,
            StreamStatus::Open,
            "without a known identity the packet cannot be checked"
        );
    }

    /// Live50: a stale `saved_packets` entry below the delivered window
    /// underflowed `seqn - next_seqn` while the quick ACK was being composed,
    /// panicking the whole router with `attempt to subtract with overflow` and
    /// killing every connection mid-request. The loop now skips such entries.
    #[test]
    fn stale_saved_packet_below_window_does_not_panic_quick_ack() {
        let outbox = new_outbox();
        let mut s = Stream::new_incoming(outbox.clone());
        s.status = StreamStatus::Open;
        s.send_stream_id = 10;
        s.recv_stream_id = 20;
        s.remote_dest_key = Some([0x11u8; 32]);
        s.last_received_seqn = 5;
        s.last_confirmed_received_seqn = 5;
        s.saved_packets
            .insert(3, Packet::new_header(10, 20, 3, 0, &[], 0, 0, &[])); // The entry is stale, lying below the delivered window.
        s.saved_packets
            .insert(8, Packet::new_header(10, 20, 8, 0, &[], 0, 0, &[])); // A genuine gap leaves the NACK list `[6, 7]`.
        s.send_quick_ack();
        let sent = drain_outbox(&outbox);
        assert_eq!(sent.len(), 1);
        let ack = Packet::from_bytes(&sent[0]).unwrap();
        assert!(ack.nacks().contains(&6) && ack.nacks().contains(&7));
        // `ackThrough` includes the out-of-order saved packet as received, with the holes NACKed, which is the reference interpretation.
        assert_eq!(ack.ack_through(), 8);
    }

    /// Live51: a `Connecting` stream that had received nothing yet collapsed its
    /// RTO through the tail-loss heuristic and burned all 10 SYN resends in
    /// seconds, ending with `too many resend attempts, terminating stream`, so
    /// every connection died long before its SYN-ACK could arrive. The resend
    /// timer must floor at [`INITIAL_SYN_RTO`] until the first inbound packet
    /// supplies an RTT sample, as the reference resend handler does.
    #[test]
    fn connecting_stream_resends_at_initial_rto_until_first_reply() {
        let outbox = new_outbox();
        let mut s = Stream::new_outgoing(outbox.clone(), [0x77u8; 32], 0);
        s.session_authenticated = true;
        s.send(b"GET / HTTP/1.0\r\n\r\n"); // The SYN goes out, and the stream advances to `Connecting`.
        let syn = drain_outbox(&outbox);
        assert_eq!(syn.len(), 1);
        assert_eq!(s.status, StreamStatus::Connecting);

        // One second after the SYN, still below the start-up RTO, no resend is due.
        {
            let first = s.sent_packets.values_mut().next().expect("SYN in flight");
            first.send_time = now_ms().saturating_sub(1_000);
        }
        s.tick();
        assert!(
            drain_outbox(&outbox).is_empty(),
            "no resend before INITIAL_SYN_RTO"
        );

        // Once the start-up RTO has passed, exactly one SYN retry is sent.
        let overdue = initial_syn_rto_ms() as u64 + 1_000;
        {
            let first = s.sent_packets.values_mut().next().expect("SYN in flight");
            first.send_time = now_ms().saturating_sub(overdue);
        }
        s.tick();
        assert_eq!(
            drain_outbox(&outbox).len(),
            1,
            "one retry per INITIAL_SYN_RTO"
        );
    }

    /// Only the handshake timer was lowered. Once a stream has received a packet,
    /// its RTO is capped at the reference `INITIAL_RTO` again, so a slow
    /// established stream keeps its 9 s ceiling.
    #[test]
    fn the_lowered_startup_rto_does_not_lower_the_established_ceiling() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x4Bu8; 32], 0);
        unpaced(&mut stream);
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 5;
        stream.recv_stream_id = 6;
        stream.last_received_seqn = 0; // The handshake is over, and the stream is established.
        stream.send(b"x");
        let _ = drain_outbox(&outbox);

        stream.rto = 60_000; // A measured RTO sits far above the ceiling and must be brought back to it.
        stream.tick();
        assert_eq!(
            stream.rto, INITIAL_RTO,
            "the established stream is capped at the reference ceiling, not at INITIAL_SYN_RTO"
        );
        assert!(
            drain_outbox(&outbox).is_empty(),
            "the packet was just sent; the 9 s ceiling is not yet due"
        );

        {
            let p = stream.sent_packets.values_mut().next().expect("DATA in flight");
            p.send_time = now_ms().saturating_sub(INITIAL_RTO as u64 + 1_000);
        }
        stream.tick();
        assert_eq!(
            drain_outbox(&outbox).len(),
            1,
            "past the 9 s ceiling the retransmission fires"
        );
    }

    /// A connect that never received its SYN-ACK must be reported exactly once,
    /// so the router can mark the lease that carried the SYNs as suspect, while
    /// a stream that did connect, with its send id known, must never be
    /// reported.
    #[test]
    fn connect_failures_are_reported_once_and_only_for_dead_connects() {
        use crate::stream::{StreamStatus, StreamingDestination};
        let mut engine = StreamingDestination::new();
        let dead = engine.create_outgoing_stream([0x11u8; 32], 80);
        let live = engine.create_outgoing_stream([0x22u8; 32], 80);
        {
            let mut d = dead.lock().unwrap();
            d.handshake_failed_by_network = true; // The network has failed the attempt, and the stream is reset.
            d.status = StreamStatus::Reset; // The send id remains 0, for no SYN-ACK ever named one.
        }
        {
            let mut l = live.lock().unwrap();
            l.send_stream_id = 0x1234; // The SYN-ACK has arrived, so the stream did connect.
            l.status = StreamStatus::Reset;
        }
        let first = engine.take_connect_failures();
        assert_eq!(first, vec![[0x11u8; 32]], "only the dead connect is reported");
        assert!(
            engine.take_connect_failures().is_empty(),
            "the same failure must not be reported twice"
        );
    }

    /// A NACK list is written by the peer, so it must not decide how much we
    /// transmit. The first retransmission requires [`FAST_RETRANSMIT_THRESHOLD`]
    /// NACKs, later ones wait a full RTO, and a NACK alone never rotates the lease,
    /// which only a resend timeout may do.
    #[test]
    fn nack_retransmit_needs_the_threshold_and_is_rate_limited() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x05u8; 32], 0);
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 30;
        stream.recv_stream_id = 40;
        unpaced(&mut stream);

        stream.send(b"abc"); // The first data packet leaves at seqn 0.
        drain_outbox(&outbox);

        // One NACK leaves the packet in flight and retransmits nothing, whereas the old code sent a copy for every single NACK.
        stream.handle_next_packet(Packet::new_header(40, 30, 0, 0, &[0], 0, 0, &[]));
        assert!(stream.sent_packets.contains_key(&0), "the packet stays in flight");
        assert_eq!(stream.num_resent_packets, 0);
        assert!(drain_outbox(&outbox).is_empty(), "one NACK is not a loss");
        assert!(
            !stream.remote_lease_change,
            "a NACK must not rotate the lease (audit STR-02)"
        );

        // The third NACK reaches the threshold and draws exactly one retransmission.
        for _ in 0..2 {
            stream.handle_next_packet(Packet::new_header(40, 30, 0, 0, &[0], 0, 0, &[]));
        }
        assert_eq!(stream.num_resent_packets, 1, "one fast retransmit");
        assert_eq!(stream.sent_packets[&0].nack_count, 0, "the counter restarts");
        let sent = drain_outbox(&outbox);
        assert_eq!(sent.len(), 1);
        assert_eq!(Packet::from_bytes(&sent[0]).unwrap().seqn(), 0);
        assert!(
            !stream.remote_lease_change,
            "a fast retransmit must not rotate the lease (audit STR-02)"
        );

        // Ten further NACKs inside the same RTO pull out nothing, since fast retransmit is rate-limited to one per RTO.
        for _ in 0..10 {
            stream.handle_next_packet(Packet::new_header(40, 30, 0, 0, &[0], 0, 0, &[]));
        }
        assert_eq!(stream.num_resent_packets, 1, "still one fast retransmit");
        assert!(drain_outbox(&outbox).is_empty());
    }

    /// One ACK listing 255 NACKs must not produce a burst beyond the window, so a
    /// hostile peer cannot use the length of the list to multiply our traffic.
    #[test]
    fn a_255_nack_ack_stays_within_the_window() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x15u8; 32], 0);
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 130;
        stream.recv_stream_id = 140;
        unpaced(&mut stream);
        stream.window_size = MAX_WINDOW_SIZE;

        for _ in 0..300 {
            stream.send(b"z");
        }
        assert_eq!(stream.sent_packets.len(), 300);
        drain_outbox(&outbox);
        // Every packet is overdue by a full RTO, so the elapsed-time branch permits a retransmission, while the response budget still caps the burst.
        let now = now_ms();
        for p in stream.sent_packets.values_mut() {
            p.send_time = now.saturating_sub(stream.rto.max(MIN_RTO) as u64 + 1_000);
        }
        let nacks: Vec<u32> = (0..255).collect();
        stream.handle_next_packet(Packet::new_header(140, 130, 255, 255, &nacks, 0, 0, &[]));
        assert!(
            stream.num_resent_packets <= MAX_NACK_RESENDS_PER_ACK as u64,
            "the response budget bounds the burst, sent {}",
            stream.num_resent_packets
        );
        assert!(stream.num_resent_packets >= 1);
        assert!(
            drain_outbox(&outbox).len() <= MAX_NACK_RESENDS_PER_ACK,
            "no amplification beyond the budget"
        );
    }

    #[test]
    fn test_congestion_window_blocks_flush() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x06u8; 32], 0);
        unpaced(&mut stream);
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 50;
        stream.window_size = 2.0;

        stream.send(&vec![0u8; 9000]); // Many MTU-sized packets are queued, enough to fill the window.
        assert_eq!(stream.sent_packets.len(), 2);
        assert!(!stream.send_buffer.is_empty());
        drain_outbox(&outbox);

        // One ACK frees one slot, one more packet goes out, and the response remains capped.
        let ack = Packet::new_header(0, 50, 0, 0, &[], 0, 0, &[]);
        stream.handle_next_packet(ack);
        assert_eq!(stream.sent_packets.len(), 2);
        assert!(!stream.send_buffer.is_empty());
    }

    /// The send timer paces one packet per `pacing_time`, with the unspent microseconds carried over into the next slot.
    #[test]
    fn test_pacing_limits_packets_per_slot() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x0Au8; 32], 0);
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 82;
        stream.recv_stream_id = 83;
        stream.pacing_time = 50_000; // The pacing time is set to 50 ms per packet.
        stream.last_send_time = now_ms().saturating_sub(60); // One slot has elapsed since the last send.

        stream.send(&vec![0u8; 9000]); // Roughly six MTU-sized packets are waiting to leave.
        let sent = drain_outbox(&outbox).len();
        assert_eq!(sent, 1, "one packet per elapsed pacing slot");

        // With no time passed, the carried remainder sits below one slot and nothing is sent.
        stream.send_buffer_flush();
        assert!(drain_outbox(&outbox).is_empty(), "pacing must wait");
        assert!(!stream.send_buffer.is_empty());

        // One hundred fifty milliseconds later, with the roughly 10 ms remainder beside it, three slots are due.
        stream.last_send_time = now_ms().saturating_sub(150);
        stream.send_buffer_flush();
        let more = drain_outbox(&outbox).len();
        assert!(
            (3..=4).contains(&more),
            "accumulated pacing budget, sent {more}"
        );
    }

    /// The first ACK round of a new stream must not be paced from the 900 ms RTT
    /// guess. Its start is bounded by the initial window, and the change to the
    /// measured formula happens only at the first reliable RTT sample; a mid-stream
    /// window reset must not arm it again.
    #[test]
    fn a_new_stream_keeps_its_first_ack_round_unpaced() {
        let mut stream = Stream::new_outgoing(new_outbox(), [0x4Au8; 32], 0);
        assert!(stream.startup_pacing);
        assert_eq!(
            stream.pacing_time, 0,
            "the start-up phase has no RTT to derive a rate from"
        );

        // Even while the 900 ms assumption still stands, a recalculation leaves the start-up phase unpaced.
        stream.min_rtt = INITIAL_RTT;
        stream.slow_rtt = INITIAL_RTT;
        stream.window_size = INITIAL_WINDOW_SIZE;
        stream.is_win_dropped = true;
        stream.update_pacing_time();
        assert_eq!(
            stream.pacing_time, 0,
            "the 900 ms guess must not pace the first ACK round"
        );

        // The first reliable sample ends that phase, and 120 ms over the initial 10-packet window becomes 12 ms per packet.
        stream.is_win_dropped = false;
        stream.is_first_rtt_sample = true;
        stream.is_first_ack = false;
        stream.update_rtt_sample(120, 0, false);
        assert!(!stream.startup_pacing);
        assert_eq!(stream.pacing_time, 12_000);

        // A mid-stream window reset caused by a peer choke keeps the measured formula intact.
        stream.reset_window_size();
        assert!(!stream.startup_pacing);
        assert!(
            stream.pacing_time > 0,
            "the start-up exception is not re-armed by a window reset"
        );
    }

    /// An unacknowledged SYN receives [`MAX_SYN_RESENDS`] transmissions, not the
    /// session budget. Before this cap, measurements showed eleven SYNs to one
    /// gateway and 99 s per attempt on every failure, while a different lease was
    /// the only thing that could have made progress.
    #[test]
    fn test_unacknowledged_syn_gives_up_after_three_transmissions() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x0Au8; 32], 0);
        unpaced(&mut stream);
        stream.send(b"hello"); // The stream emits the SYN and moves to `Connecting`.
        assert_eq!(stream.status, StreamStatus::Connecting);
        assert_eq!(stream.send_stream_id, 0, "no SYN-ACK yet");
        drain_outbox(&outbox);

        for transmissions in 1..=MAX_SYN_RESENDS {
            if let Some(p) = stream.sent_packets.values_mut().next() {
                p.send_time = 0; // The packet is overdue on every pass, so each tick tries again.
            }
            stream.tick();
            assert_eq!(
                stream.status,
                StreamStatus::Connecting,
                "still connecting after {transmissions} retransmissions"
            );
        }
        assert_eq!(stream.num_resend_attempts, MAX_SYN_RESENDS);
        if let Some(p) = stream.sent_packets.values_mut().next() {
            p.send_time = 0;
        }
        stream.tick();
        assert_eq!(
            stream.status,
            StreamStatus::Reset,
            "the next pass abandons the lease instead of burning the session budget"
        );
        assert!(
            stream.num_resend_attempts < stream.max_num_resend_attempts,
            "gave up long before MAX_NUM_RESEND_ATTEMPTS"
        );
    }

    /// While the SYN is parked in the requeue queue, its lease set still being
    /// looked up, nothing has reached the network, so the resend timer must neither
    /// stamp duplicate SYNs nor spend the handshake budget. A real transport send
    /// restarts the budget; a site that never appears in the DHT still ends the
    /// connect, but without blaming the healthy tunnels.
    #[test]
    fn requeued_syn_freezes_the_handshake_budget_until_a_real_send() {
        let mut sd = StreamingDestination::new();
        let peer = [0x1Du8; 32];
        let stream = sd.create_outgoing_stream(peer, 80);
        let syn = {
            let mut st = stream.lock().unwrap();
            unpaced(&mut st);
            st.send(b"GET / HTTP/1.0\r\n\r\n");
            assert_eq!(st.status, StreamStatus::Connecting);
            sd.drain_outbound_at(now_ms())
        };
        assert_eq!(syn.len(), 1, "the SYN is queued");
        assert_eq!(sd.requeue_outbound(syn), 1);

        {
            let mut st = stream.lock().unwrap();
            assert!(st.syn_requeued_since_ms > 0, "deferral tracked");
            // Forty-five seconds have passed behind the lookup, and the SYN has never left the process.
            st.syn_requeued_since_ms = st.syn_requeued_since_ms.saturating_sub(45_000);
            for _ in 0..(MAX_SYN_RESENDS + 2) {
                if let Some(p) = st.sent_packets.values_mut().next() {
                    p.send_time = 0; // Every pass would call the packet overdue without the freeze that suspends the timer.
                }
                st.tick();
            }
            assert_eq!(
                st.status,
                StreamStatus::Connecting,
                "a SYN that never reached the network must not exhaust the budget"
            );
            assert_eq!(st.num_resend_attempts, 0);
            assert_eq!(st.num_sent_packets, 1, "no duplicate SYN stamped");
        }
        assert!(sd.take_connect_failures().is_empty());
        assert_eq!(
            sd.outbox.lock().unwrap().len(),
            1,
            "the single parked SYN, no duplicates"
        );

        // With no lease set at all, the connect still ends at the cap, but it is not counted as a network failure, for the tunnels it might rotate are fine.
        {
            let mut st = stream.lock().unwrap();
            st.syn_requeued_since_ms =
                st.syn_requeued_since_ms.saturating_sub(CONNECT_NO_LEASESET_TIMEOUT_MS + 1_000);
            st.tick();
            assert_eq!(st.status, StreamStatus::Reset);
            assert!(
                !st.handshake_failed_by_network,
                "a missing lease set is not a tunnel failure"
            );
        }
        assert!(
            sd.take_connect_failures().is_empty(),
            "no false lease rotation"
        );

        // Once the transport truly takes the SYN, the usual `MAX_SYN_RESENDS` budget begins again from zero.
        let mut sd = StreamingDestination::new();
        let stream = sd.create_outgoing_stream(peer, 80);
        let syn = {
            let mut st = stream.lock().unwrap();
            unpaced(&mut st);
            st.send(b"");
            sd.drain_outbound_at(now_ms())
        };
        assert_eq!(sd.requeue_outbound(syn), 1);
        sd.note_outbound_sent(&peer, 1, 0);
        {
            let mut st = stream.lock().unwrap();
            assert_eq!(st.syn_requeued_since_ms, 0, "deferral cleared");
            for transmissions in 1..=MAX_SYN_RESENDS {
                if let Some(p) = st.sent_packets.values_mut().next() {
                    p.send_time = 0;
                }
                st.tick();
                assert_eq!(
                    st.status,
                    StreamStatus::Connecting,
                    "still connecting after {transmissions} resends"
                );
            }
            if let Some(p) = st.sent_packets.values_mut().next() {
                p.send_time = 0;
            }
            st.tick();
            assert_eq!(st.status, StreamStatus::Reset);
            assert!(st.handshake_failed_by_network);
        }
        assert_eq!(sd.take_connect_failures(), vec![peer]);
    }

    /// The session budget still applies once the handshake has completed, so an established stream must not be reset after three lost packets.
    #[test]
    fn test_established_stream_keeps_the_full_resend_budget() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x0Bu8; 32], 0);
        unpaced(&mut stream);
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 80;
        stream.recv_stream_id = 81;
        stream.send(b"payload");
        for _ in 0..=(MAX_SYN_RESENDS + 1) {
            if let Some(p) = stream.sent_packets.values_mut().next() {
                p.send_time = 0;
            }
            stream.tick();
        }
        assert_ne!(
            stream.status,
            StreamStatus::Reset,
            "an open stream keeps retransmitting well past three attempts"
        );
    }

    #[test]
    fn test_resend_exhaustion_open_stream_resets() {        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x07u8; 32], 0);
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 60;
        stream.recv_stream_id = 61;
        stream.send(b"x");
        stream.num_resend_attempts = stream.max_num_resend_attempts;
        if let Some(p) = stream.sent_packets.values_mut().next() {
            p.send_time = 0; // The packet is long overdue, far beyond one RTO.
        }
        stream.tick();
        assert_eq!(stream.status, StreamStatus::Reset);
    }

    #[test]
    fn test_closing_exhaustion_gives_up_to_closed() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x08u8; 32], 0);
        stream.status = StreamStatus::Closing;
        stream.send_stream_id = 70;
        stream.recv_stream_id = 71;
        stream.send(b"data"); // The packet is in flight and has never been acknowledged.
        stream.num_resend_attempts = stream.max_num_resend_attempts;
        if let Some(p) = stream.sent_packets.values_mut().next() {
            p.send_time = 0;
        }
        stream.tick();
        assert_eq!(stream.status, StreamStatus::Closed);
    }

    #[test]
    fn test_scheduler_preconnect_and_dead_are_inert() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x09u8; 32], 0);
        stream.tick(); // A `New` stream has no packets and sees no change of status.
        assert_eq!(stream.status, StreamStatus::New);
        assert!(drain_outbox(&outbox).is_empty());

        stream.status = StreamStatus::Terminated;
        stream.tick();
        assert_eq!(stream.status, StreamStatus::Terminated);
        assert!(drain_outbox(&outbox).is_empty());
    }

    #[test]
    fn test_metrics_snapshot() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x0Au8; 32], 0);
        stream.send(b"metrics");
        let m = stream.metrics();
        assert_eq!(m.status, StreamStatus::Connecting);
        assert_eq!(m.num_sent_packets, 1); // The only packet is the SYN, as expected at this stage.
        assert_eq!(m.num_received_packets, 0);
        assert_eq!(m.window_size, INITIAL_WINDOW_SIZE);
        assert_eq!(m.num_sent_unacked, 1);
    }

    #[test]
    fn test_receive_choke_delay_mapping() {
        // The option parser reads 65534 as a full peer receive queue, `choking3`, which resets the whole window, and 65535 as a large receive gap, `choking2`.
        let mut stream = Stream::new_incoming(new_outbox());
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 90;
        stream.recv_stream_id = 91;
        stream.window_size = 100.0;

        let choke3 = Packet::new_header(
            91,
            90,
            0,
            0,
            &[],
            PACKET_FLAG_DELAY_REQUESTED,
            0,
            &DELAY_CHOKING_3.to_be_bytes(),
        );
        stream.process_options(PACKET_FLAG_DELAY_REQUESTED, &choke3);
        assert!(stream.is_client_choked);
        assert_eq!(stream.window_drop_target_size, MIN_WINDOW_SIZE);
        assert!(!stream.is_client_choked2);

        let mut stream2 = Stream::new_incoming(new_outbox());
        stream2.status = StreamStatus::Open;
        stream2.send_stream_id = 92;
        stream2.recv_stream_id = 93;
        let choke2 = Packet::new_header(
            93,
            92,
            0,
            0,
            &[],
            PACKET_FLAG_DELAY_REQUESTED,
            0,
            &DELAY_CHOKING_2.to_be_bytes(),
        );
        stream2.process_options(PACKET_FLAG_DELAY_REQUESTED, &choke2);
        assert!(stream2.is_client_choked2);
        assert!(!stream2.is_client_choked);
        assert_eq!(stream2.window_drop_target_size, 0.0);
    }

    #[test]
    fn test_quick_ack_advertises_choking() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x0Bu8; 32], 0);
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 95;
        stream.recv_stream_id = 96;
        stream.last_received_seqn = 3;
        stream.is_choking3 = true;

        stream.send_quick_ack();
        let sent = drain_outbox(&outbox);
        assert_eq!(sent.len(), 1);
        let p = Packet::from_bytes(&sent[0]).unwrap();
        assert_eq!(
            p.flags() & PACKET_FLAG_DELAY_REQUESTED,
            PACKET_FLAG_DELAY_REQUESTED
        );
        assert_eq!(p.options(), DELAY_CHOKING_3.to_be_bytes().as_slice());
        assert_eq!(p.ack_through(), 3);
        // The choke is cleared once it has been advertised.
        assert!(!stream.is_choking3);
        assert_eq!(stream.last_confirmed_received_seqn, 3);
    }

    /// The window grows multiplicatively, as the reference scheduler specifies, so
    /// a stream reaches the 512-packet cap in a handful of round trips; the old
    /// rule required a whole window of ACKs for a single added packet.
    #[test]
    fn window_grows_multiplicatively_like_i2pd() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox, [0x0Cu8; 32], 0);
        stream.window_size = INITIAL_WINDOW_SIZE;
        stream.max_window_size = MAX_WINDOW_SIZE;
        stream.rtt = 100.0;
        let mut now = 1_000u64;
        let mut rtts = 0;
        while stream.window_size < 256.0 && rtts < 12 {
            stream.window_inc_counter = stream.window_size as i32;
            now += 100; // One round trip passes at a 100 ms RTT.
            stream.grow_window(now);
            rtts += 1;
        }
        assert!(
            stream.window_size >= 256.0,
            "window reached only {} after {} RTTs",
            stream.window_size,
            rtts
        );
        assert!(rtts <= 8, "growth too slow: {rtts} RTTs to reach 256");
    }

    /// The per-RTT cap, `MAX_WINDOW_SIZE_INC_PER_RTT`, bounds a burst of credit to what a single round trip can justify.
    #[test]
    fn window_growth_is_capped_per_rtt() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox, [0x0Du8; 32], 0);
        stream.window_size = 10.0;
        stream.max_window_size = MAX_WINDOW_SIZE;
        stream.rtt = 100.0;
        stream.last_window_inc_time = 1_000;
        stream.window_inc_counter = 400; // The request claims far more credit than 5 ms could ever justify.
        stream.grow_window(1_005);
        // Five milliseconds out of a 100 ms RTT allows `5/100 * 512`, or 25.6 packets.
        assert!(
            stream.window_size < 40.0,
            "window grew to {} despite a 5 ms interval",
            stream.window_size
        );
        assert!(stream.window_size > 10.0, "the window must still grow");
    }

    /// A retransmission or a duplicate asks the router for a different remote
    /// lease, as the reference stream does; the endpoint reports the destination
    /// once per request.
    #[test]
    fn resend_and_duplicate_request_a_remote_lease_change() {
        let mut endpoint = StreamingDestination::new();
        let dest = [0x71u8; 32];
        let stream = endpoint.create_outgoing_stream(dest, 0);
        let outbox = endpoint.outbox();
        {
            let mut st = stream.lock().unwrap();
            unpaced(&mut st);
            st.status = StreamStatus::Open;
            st.send_stream_id = 31;
            st.recv_stream_id = 32;
            st.send(b"x");
        }
        drain_outbox(&outbox);
        assert!(endpoint.take_remote_lease_changes().is_empty());

        // A NACK burst retransmits without rotating the lease, for a first gap
        // caused by ordinary reordering is not yet a broken path.
        {
            let mut st = stream.lock().unwrap();
            for _ in 0..FAST_RETRANSMIT_THRESHOLD {
                st.process_ack(&Packet::new_header(31, 32, 1, 0, &[0], 0, 0, &[]));
            }
            assert_eq!(st.num_resent_packets, 1, "the threshold retransmits");
        }
        assert!(
            endpoint.take_remote_lease_changes().is_empty(),
            "a NACK-triggered retransmit leaves the lease alone"
        );
        drain_outbox(&outbox);

        // A resend timeout, when the packet has truly timed out, does ask for a different remote lease, following the reference stream.
        {
            let mut st = stream.lock().unwrap();
            if let Some(p) = st.sent_packets.values_mut().next() {
                p.send_time = 0; // The packet is long overdue, so a resend timeout is in order.
            }
            st.tick();
        }
        assert_eq!(endpoint.take_remote_lease_changes(), vec![dest]);
        assert!(
            endpoint.take_remote_lease_changes().is_empty(),
            "reported once"
        );

        // A duplicate, the peer resending because our ACK was lost, asks for the same change of lease.
        {
            let mut st = stream.lock().unwrap();
            st.last_received_seqn = 2;
            st.previous_received_seqn = 2;
            st.handle_next_packet(Packet::new_header(32, 31, 1, 0, &[], 0, 0, &[]));
        }
        assert_eq!(endpoint.take_remote_lease_changes(), vec![dest]);
    }

    /// The ordered map preserves what the `BTreeSet` and `Vec` pair once provided:
    /// the RTT sample comes from the oldest acknowledged packet, and NACKed packets
    /// are retransmitted in ascending sequence order.
    #[test]
    fn sent_map_keeps_resend_order_and_rtt_samples() {
        // The RTT sample is taken from the oldest acknowledged packet.
        let outbox = new_outbox();
        let mut s = Stream::new_outgoing(outbox.clone(), [0x51u8; 32], 0);
        s.status = StreamStatus::Open;
        s.send_stream_id = 11;
        s.recv_stream_id = 12;
        unpaced(&mut s);
        for _ in 0..3 {
            s.send(b"x");
        }
        assert_eq!(s.sent_packets.len(), 3);
        let now = now_ms();
        for (i, p) in s.sent_packets.values_mut().enumerate() {
            p.send_time = now.saturating_sub(600 - i as u64 * 200);
        }
        s.is_first_rtt_sample = true;
        s.is_first_ack = false;
        s.process_ack(&Packet::new_header(11, 12, 3, 2, &[], 0, 0, &[]));
        assert!(s.sent_packets.is_empty(), "a cumulative ACK drains the map");
        assert!(s.rtt > 500.0, "sample from the oldest packet, got {}", s.rtt);

        // NACKed packets remain in flight and leave oldest first.
        let outbox = new_outbox();
        let mut s = Stream::new_outgoing(outbox.clone(), [0x52u8; 32], 0);
        s.status = StreamStatus::Open;
        s.send_stream_id = 21;
        s.recv_stream_id = 22;
        unpaced(&mut s);
        for _ in 0..3 {
            s.send(b"y");
        }
        drain_outbox(&outbox);
        for _ in 0..FAST_RETRANSMIT_THRESHOLD {
            s.process_ack(&Packet::new_header(21, 22, 3, 2, &[0, 2], 0, 0, &[]));
        }
        assert_eq!(
            s.sent_packets.keys().copied().collect::<Vec<_>>(),
            vec![0, 2],
            "acked #1 left, NACKed #0 and #2 stay"
        );
        let resent: Vec<u32> = drain_outbox(&outbox)
            .into_iter()
            .map(|b| Packet::from_bytes(&b).unwrap().seqn())
            .collect();
        assert_eq!(resent, vec![0, 2], "retransmissions keep send order");
    }

    /// The router runs its streams at [`crate::STREAMING_MTU_RATCHETS`] (1812). The
    /// SYN advertises that MTU while carrying, SIGNATURE and the destination-hash
    /// NACKs, and the payload budget must pay for that header out of the packet
    /// limit, never exceeding the peer's advertised maximum.
    #[test]
    fn syn_options_and_payload_fit_the_peer_packet_limit() {
        use i2p_core::destination::LocalDestination;
        let alice = LocalDestination::generate();
        let bob = LocalDestination::generate();
        let send_big = |peer_max: usize| {
            let mut endpoint = StreamingDestination::new();
            endpoint.set_local_identity(
                alice.identity.to_bytes(),
                alice.signing_key.to_bytes().to_vec(),
            );
            endpoint.set_mtu(STREAMING_MTU_RATCHETS);
            let stream = endpoint.create_outgoing_stream(*bob.ident_hash(), 80);
            let outbox = endpoint.outbox();
            {
                let mut st = stream.lock().unwrap();
                st.remote_max_packet_size = peer_max;
                unpaced(&mut st);
                st.send(&vec![7u8; 8 * 1024]);
            }
            let mut packets = drain_outbox(&outbox);
            let syn = Packet::from_bytes(&packets[0]).expect("SYN parses");
            {
                // A synthetic SYN-ACK arrives, making our send id known, and the buffered payload then follows the handshake.
                let mut st = stream.lock().unwrap();
                st.status = StreamStatus::Open;
                st.send_stream_id = 42;
                st.send_buffer_flush();
            }
            packets.extend(drain_outbox(&outbox));
            (packets, syn)
        };

        // When a peer advertises the plain 1730 MTU, nothing may exceed it even though our own MTU is 1812, because the signed SYN's options count as part of the budget and not on top of it.
        let (packets, syn) = send_big(STREAMING_MTU);
        assert!(packets.len() >= 5, "8 KiB split over several packets");
        assert!(
            packets.iter().all(|p| p.len() <= STREAMING_MTU),
            "a packet exceeded the peer's maximum: {:?}",
            packets.iter().map(|p| p.len()).collect::<Vec<_>>()
        );
        assert!(syn.is_syn() && syn.is_from_included() && syn.is_signature_included());
        assert_eq!(syn.nack_count() as usize, SYN_DESTINATION_HASH_WORDS);
        // The SYN always requests an immediate ACK, so that option is skipped
        // before the FROM identity is read.
        let opts = syn.options();
        let id = i2p_core::IdentityEx::from_bytes(&opts[2..]).expect("FROM identity");
        assert_eq!(
            u16::from_be_bytes([opts[2 + id.full_len()], opts[3 + id.full_len()]]) as usize,
            STREAMING_MTU_RATCHETS,
            "the advertised MTU is the ratchet one"
        );

        // When the peer also accepts 1812, the data packets take the extra room.
        let (packets, _) = send_big(STREAMING_MTU_RATCHETS);
        assert!(packets.iter().all(|p| p.len() <= STREAMING_MTU_RATCHETS));
        let biggest = packets
            .iter()
            .map(|p| Packet::from_bytes(p).unwrap())
            .filter(|p| !p.is_syn())
            .map(|p| p.payload_len())
            .max()
            .unwrap_or(0);
        assert_eq!(
            biggest,
            STREAMING_MTU_RATCHETS - MIN_HEADER_SIZE,
            "a data packet carries the full ratchet-MTU payload"
        );
    }

    /// A SYN-ACK without `MAX_PACKET_SIZE` must not change the local limit. The
    /// reference implementation lowers a larger limit to 1730 in this case, whereas
    /// this code keeps its own value and bounds every send by it, so the stream
    /// stays at `STREAMING_MTU_RATCHETS`.
    #[test]
    fn a_synack_without_max_packet_size_keeps_the_local_limit() {
        use i2p_core::destination::LocalDestination;
        let bob = LocalDestination::generate();
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox, *bob.ident_hash(), 0);
        stream.session_authenticated = true;
        stream.set_mtu(STREAMING_MTU_RATCHETS);
        stream.send(b"request");
        let peer_id = stream.recv_stream_id;

        let mut options = bob.identity.to_bytes();
        options.extend(std::iter::repeat_n(0u8, 64)); // The signature is skipped over an authenticated session.
        let flags = PACKET_FLAG_SYNCHRONIZE
            | PACKET_FLAG_FROM_INCLUDED
            | PACKET_FLAG_SIGNATURE_INCLUDED;
        let synack = Packet::new_header(peer_id, 7, 0, 0, &[], flags, 0, &options);
        stream.handle_next_packet(synack);

        assert_eq!(stream.status, StreamStatus::Open);
        assert_eq!(
            stream.remote_max_packet_size, 0,
            "the SYN-ACK carried no MAX_PACKET_SIZE option"
        );
        assert_eq!(
            stream.effective_mtu(),
            STREAMING_MTU_RATCHETS,
            "without a peer limit our own MTU bounds every send"
        );
    }

    /// A peer that advertises a degenerate `MAX_PACKET_SIZE` is clamped from below
    /// to `MIN_PEER_MAX_PACKET_SIZE`, the reference floor of 512 bytes, so a
    /// byte-sized advertisement cannot turn one answer into hundreds of
    /// gzip-wrapped messages; a value above the protocol maximum is still capped.
    #[test]
    fn the_effective_limit_is_clamped_to_the_peer_floor() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x48u8; 32], 0);
        unpaced(&mut stream);
        stream.set_mtu(STREAMING_MTU);
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 70;
        stream.recv_stream_id = 71;
        stream.remote_max_packet_size = 1;
        assert_eq!(stream.effective_mtu(), MIN_PEER_MAX_PACKET_SIZE);

        stream.send(b"x");
        let packets = drain_outbox(&outbox);
        assert_eq!(packets.len(), 1, "one DATA packet carries the byte");
        let data = Packet::from_bytes(&packets[0]).expect("DATA parses");
        assert_eq!(data.payload_len(), 1, "DATA must carry at least one byte");
        assert_eq!(packets[0].len(), MIN_HEADER_SIZE + 1);

        stream.remote_max_packet_size = 10_000;
        assert_eq!(
            stream.effective_mtu(),
            STREAMING_MTU,
            "our own MTU still bounds every send"
        );
        stream.set_mtu(10_000);
        assert_eq!(
            stream.effective_mtu(),
            MAX_PACKET_SIZE,
            "the local MTU itself is capped at the protocol maximum"
        );

        stream.remote_max_packet_size = 0;
        stream.set_mtu(MIN_HEADER_SIZE);
        assert_eq!(
            stream.effective_mtu(),
            MIN_DATA_PACKET_SIZE,
            "even a degenerate local minimum still leaves room for one byte"
        );
    }

    /// An MTU at the bare header size once made `payload_max` zero, so the flush
    /// silently emitted nothing while `effective_mtu()` promised a single payload
    /// byte. The writer must still receive packets, one byte each, at that floor.
    #[test]
    fn stream_set_mtu_at_the_header_size_still_carries_a_byte() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x48u8; 32], 0);
        unpaced(&mut stream);
        stream.set_mtu(MIN_HEADER_SIZE);
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 70;
        stream.recv_stream_id = 71;
        assert_eq!(stream.mtu, MIN_DATA_PACKET_SIZE);
        assert_eq!(stream.effective_mtu(), MIN_DATA_PACKET_SIZE);

        stream.send(b"abc");
        let packets = drain_outbox(&outbox);
        assert_eq!(packets.len(), 3, "one byte per packet at the floor");
        let mut payload = 0usize;
        for packet in &packets {
            assert_eq!(packet.len(), MIN_DATA_PACKET_SIZE);
            let data = Packet::from_bytes(packet).expect("DATA parses");
            payload += data.payload_len();
        }
        assert_eq!(payload, 3, "every byte reached the wire");
    }

    /// The mandatory signature of a signed SYN is never trimmed to fit a tiny
    /// advertised packet limit; the packet may exceed that limit, but it still
    /// verifies in full.
    #[test]
    fn a_signed_syn_keeps_its_signature_at_the_smallest_effective_limit() {
        use i2p_core::destination::LocalDestination;
        let alice = LocalDestination::generate();
        let bob = LocalDestination::generate();
        let mut endpoint = StreamingDestination::new();
        endpoint.set_mtu(STREAMING_MTU_RATCHETS);
        endpoint.set_local_identity(
            alice.identity.to_bytes(),
            alice.signing_key.to_bytes().to_vec(),
        );
        let stream = endpoint.create_outgoing_stream(*bob.ident_hash(), 80);
        let outbox = endpoint.outbox();
        {
            let mut st = stream.lock().unwrap();
            st.remote_max_packet_size = 1;
            unpaced(&mut st);
            st.send(b"req");
        }

        let packets = drain_outbox(&outbox);
        let syn = Packet::from_bytes(&packets[0]).expect("SYN parses");
        assert!(syn.is_syn());
        assert!(
            syn.is_signature_included(),
            "the signature is not dropped for the MTU"
        );
        // The SYN options are the immediate-ACK request, FROM, the 2-byte `MAX_PACKET_SIZE` and the signature, while `verify_unbound_packet` accepts only FROM and SIGNATURE.
        let from =
            i2p_core::IdentityEx::from_bytes(&syn.options()[2..]).expect("FROM identity");
        assert!(
            syn.verify_at(2 + from.full_len() + 2, &alice.signing_key.verifying_key()),
            "the whole signed packet still verifies"
        );
    }

    // Covers loss recovery.

    /// A local outage, such as a tunnel rebuild with no outbound tunnel, must not
    /// kill an established stream. The resend interval doubles with each firing, so
    /// 10 s of blocked transmission costs a handful of attempts instead of the
    /// whole budget of 10 measured RTOs, about 4.4 s at an RTT of 300 ms.
    #[test]
    fn an_established_stream_survives_a_ten_second_local_outage() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x2Au8; 32], 0);
        unpaced(&mut stream);
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 40;
        stream.recv_stream_id = 41;
        stream.last_received_seqn = 5; // The handshake is over and the stream stands open.
        stream.rto = 400; // The measured RTT belongs to a fast path.
        stream.window_size = 10.0;
        stream.send(b"payload");
        drain_outbox(&outbox);

        let mut elapsed = 0u64;
        let mut fires = 0;
        while elapsed < 10_000 {
            let interval = stream.backed_off_resend_interval_ms();
            assert!(
                interval <= MAX_RESEND_DELAY_MS,
                "the backoff is capped, got {interval}"
            );
            elapsed += interval;
            fires += 1;
            if let Some(p) = stream.sent_packets.values_mut().next() {
                p.send_time = now_ms().saturating_sub(interval);
            }
            stream.tick();
            assert_eq!(
                stream.status,
                StreamStatus::Open,
                "the stream must survive the outage (elapsed {elapsed} ms)"
            );
            drain_outbox(&outbox);
        }
        assert!(fires >= 4, "the interval grew, {fires} fires in 10 s");
        assert!(
            stream.num_resend_attempts < stream.max_num_resend_attempts,
            "the outage must not come close to the session budget: {}",
            stream.num_resend_attempts
        );

        // The path returns, and one ACK frees the packet and resets the budget.
        stream.handle_next_packet(Packet::new_header(41, 40, 0, 0, &[], 0, 0, &[]));
        assert_eq!(stream.num_resend_attempts, 0);
        assert!(stream.sent_packets.is_empty());
    }

    /// One RTO firing retransmits every expired packet, not only the head, so a
    /// lost tail recovers within a single interval instead of one RTT per packet.
    #[test]
    fn one_rto_fire_retransmits_the_expired_tail() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x2Fu8; 32], 0);
        unpaced(&mut stream);
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 50;
        stream.recv_stream_id = 51;
        stream.last_received_seqn = 0;
        stream.rto = 400;
        stream.window_size = 10.0;
        for _ in 0..6 {
            stream.send(b"x");
        }
        drain_outbox(&outbox);
        assert_eq!(stream.sent_packets.len(), 6);
        for p in stream.sent_packets.values_mut() {
            p.send_time = now_ms().saturating_sub(1_000); // All queued packets are overdue at once.
        }
        stream.tick();
        let resent = drain_outbox(&outbox).len();
        assert!(
            resent >= 3,
            "the whole expired flight is repeated, not one packet (sent {resent})"
        );
        assert!(
            resent <= 3,
            "half the flight is the Java bound, sent {resent}"
        );
    }

    /// The first RTO of the data phase is derived from the SYN sample itself (`srtt
    /// = s`, `rttvar = s / 2`, so `RTO = 3*s`), not from a blend with the 900 ms
    /// guess, which sat below the path RTT for any `s > 1100 ms`.
    #[test]
    fn a_syn_sample_seeds_srtt_and_the_rto_directly() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x2Bu8; 32], 0);
        unpaced(&mut stream);
        stream.send(b"");
        assert_eq!(drain_outbox(&outbox).len(), 1);

        let rtt_ms = 2_000u64;
        let now = now_ms();
        stream.sent_packets.get_mut(&0).expect("SYN").send_time =
            now.saturating_sub(rtt_ms);
        let synack = Packet::new_header(
            0x10,
            0x77,
            0,
            0,
            &[],
            PACKET_FLAG_SYNCHRONIZE,
            0,
            &[],
        );
        stream.handle_next_packet(synack);

        assert_eq!(stream.status, StreamStatus::Open);
        assert!(
            (stream.rtt - rtt_ms as f64).abs() <= 50.0,
            "srtt is the sample itself, got {}",
            stream.rtt
        );
        assert!(
            stream.rto >= 3 * rtt_ms as i32 - 100,
            "RTO = srtt + 4·rttvar = 3·srtt, got {}",
            stream.rto
        );
    }

    /// A SYN that had to be retransmitted yields no RTT sample, so the first data
    /// RTO starts at the conservative reference ceiling rather than the 3 s
    /// handshake timer or a guessed blend.
    #[test]
    fn a_retransmitted_syn_leaves_a_conservative_first_data_rto() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x2Cu8; 32], 0);
        unpaced(&mut stream);
        stream.send(b"");
        drain_outbox(&outbox);
        let overdue = initial_syn_rto_ms() as u64 + 1_000;
        stream.sent_packets.get_mut(&0).expect("SYN").send_time =
            now_ms().saturating_sub(overdue);
        stream.tick();
        assert_eq!(stream.num_resent_packets, 1, "the SYN was retransmitted");
        assert!(stream.syn_resent);

        let synack = Packet::new_header(
            0x11,
            0x77,
            0,
            0,
            &[],
            PACKET_FLAG_SYNCHRONIZE,
            0,
            &[],
        );
        stream.handle_next_packet(synack);
        assert_eq!(stream.status, StreamStatus::Open);
        assert_eq!(
            stream.rto, INITIAL_RTO,
            "no sample from a retransmitted SYN: start at the conservative ceiling"
        );
    }

    /// A peer whose lease set never resolves backs off through 1, 2, 4 and 8 s
    /// across retries, keeps its packets out of the other peers' way, and has those
    /// packets dropped once their TTL expires.
    #[test]
    fn a_stuck_peer_backs_off_and_expires_its_packets() {
        const DEAD: [u8; 32] = [0xDEu8; 32];
        const LIVE: [u8; 32] = [0x1Fu8; 32];
        let mut endpoint = StreamingDestination::new();
        let outbox = endpoint.outbox();
        let mut stuck = out_pkt(DEAD, vec![7u8; 64]);
        stuck.enqueued_ms = wall_ms(); // The packet is stamped just as the real emit path would stamp it.
        outbox.lock().unwrap().push_back(stuck);

        let mut now = now_ms();
        let mut expected = MIN_REQUEUE_BACKOFF_MS;
        for round in 1..=4 {
            let drained = endpoint.drain_outbound_at(now);
            assert_eq!(drained.len(), 1, "round {round}: the packet is due");
            assert_eq!(endpoint.requeue_outbound_at(drained, now), 1);
            let state = endpoint.requeue.get(&DEAD).copied().expect("paused");
            assert_eq!(
                state.backoff_ms, expected,
                "round {round}: the step doubles"
            );
            assert!(
                !endpoint.has_pending_outbound_at(now),
                "a paused peer does not keep the flush loop busy"
            );
            now += expected;
            expected = (expected * 2).min(MAX_REQUEUE_BACKOFF_MS);
        }

        // The backoff step is still remembered after the queue has drained, and a healthy peer drains at once while the stuck one waits.
        let mut live = out_pkt(LIVE, vec![1u8; 64]);
        live.enqueued_ms = wall_ms();
        outbox.lock().unwrap().push_back(live);
        let drained = endpoint.drain_outbound_at(now.saturating_sub(1));
        assert_eq!(drained.len(), 1);
        assert_eq!(drained[0].dest, LIVE, "only the healthy peer drains");
        let live_bytes = drained[0].bytes.len();
        endpoint.note_outbound_sent(&LIVE, 1, live_bytes);
        assert_eq!(
            endpoint.requeue.get(&DEAD).map(|s| s.backoff_ms),
            Some(MAX_REQUEUE_BACKOFF_MS),
            "a success elsewhere does not reset the dead peer's backoff"
        );

        // A single failed send may return at most its own share, so one stuck peer cannot push the others out of the global budget.
        let flood: Vec<OutboundPacket> = (0..4 * MAX_REQUEUE_PACKETS_PER_PEER)
            .map(|seq| {
                let mut p = out_pkt(DEAD, vec![seq as u8; 64]);
                p.enqueued_ms = wall_ms();
                p
            })
            .collect();
        assert_eq!(
            endpoint.requeue_outbound_at(flood, now),
            MAX_REQUEUE_PACKETS_PER_PEER
        );

        // Once its TTL has passed, the packet is gone, even while its peer remains paused.
        for p in outbox.lock().unwrap().iter_mut() {
            p.enqueued_ms = wall_ms().saturating_sub(MAX_OUTBOX_TTL_MS + 1_000);
        }
        assert!(!outbox.lock().unwrap().is_empty());
        assert!(endpoint.drain_outbound_at(now).is_empty());
        assert_eq!(outbox.lock().unwrap().len(), 0, "expired packets are dropped");
    }

    /// A packet whose outbox reservation is refused never existed: the sequence
    /// number must not advance, the packet must not be registered as sent, and its
    /// bytes remain in the send buffer so the writer feels backpressure.
    #[test]
    fn a_refused_outbox_reservation_keeps_the_data_in_the_send_buffer() {
        let ledger = Arc::new(OutboxLedger::new(
            OutboxLimits::new(1, 64 * 1024),
            OutboxLimits::new(1, 64 * 1024),
            None,
        ));
        let mut endpoint = StreamingDestination::with_outbox_ledger(ledger);
        let stream = endpoint.create_outgoing_stream([0x3Au8; 32], 80);
        let mut st = stream.lock().unwrap();
        unpaced(&mut st);
        st.status = StreamStatus::Open;
        st.send_stream_id = 10;
        st.recv_stream_id = 11;
        st.last_received_seqn = 0;

        st.send(&vec![0u8; 3 * (STREAMING_MTU - MIN_HEADER_SIZE)]);
        assert_eq!(st.sent_packets.len(), 1, "only the reserved packet exists");
        assert_eq!(st.sequence_number, 1, "the refused packet kept its seqn");
        assert_eq!(st.num_sent_packets, 1);
        assert!(
            st.send_buffered_bytes() > 0,
            "the refused bytes are still buffered for the writer"
        );
    }

    /// Interval measurements never read the wall clock, so a backward step in time
    /// cannot freeze the RTO, ACK or pacing timers.
    #[test]
    fn the_interval_clock_is_monotonic_and_not_the_wall_clock() {
        let first = now_ms();
        std::thread::sleep(std::time::Duration::from_millis(2));
        let second = now_ms();
        assert!(second > first, "the interval clock advances");
        assert!(
            second < i2p_metrics::now_ms(),
            "interval timestamps are not epoch values"
        );
        assert!(
            wall_ms() > 1_600_000_000_000,
            "the outbox stamp stays wall-clock for the queue gauges"
        );
    }

    // Covers packet compatibility.

    /// A peer may write before its SYN-ACK arrives and address those packets with
    /// `sendStreamID = 0`. They were once parked as arrived before the SYN and
    /// delivered only after the peer's RTO retry; they must now reach the stream
    /// named by the receive field immediately.
    #[test]
    fn packets_before_the_syn_ack_are_delivered_to_their_stream() {
        let mut sd = StreamingDestination::new();
        let peer = peer_identity(0x71);
        let recv_id = 0x00A1_B2C3;
        let syn = syn_from(&peer, recv_id);
        sd.handle_data_message_payload(&syn.buf, peer.ident_hash());
        assert_eq!(sd.streams.len(), 1);

        for (seqn, payload) in [(1u32, &b"GET /"[..]), (2, &b" HTTP/1.0"[..])] {
            let mut p = Packet::new_header(0, recv_id, seqn, 0, &[], 0, 0, &[]);
            p.append_payload(payload);
            sd.handle_data_message_payload(&p.buf, peer.ident_hash());
        }
        assert!(
            sd.saved_packets.is_empty(),
            "nothing is parked as an unknown pre-SYN stream"
        );
        let stream = sd.streams.values().next().cloned().expect("stream");
        let mut st = stream.lock().unwrap();
        assert_eq!(st.last_received_seqn, 2, "both packets were delivered");
        let mut buf = [0u8; 32];
        let n = st.read_some(&mut buf);
        assert_eq!(&buf[..n], b"GET / HTTP/1.0");
    }

    /// Resets always carry `seq == 0`, and the plain-ACK shortcut once swallowed
    /// them after the first data packet, leaving the stream `Open` forever.
    #[test]
    fn a_reset_with_seq_zero_closes_an_established_stream() {
        let outbox = new_outbox();
        let mut stream = Stream::new_incoming(outbox);
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 0x1111_1111;
        stream.recv_stream_id = 0x2222_2222;
        stream.remote_dest_key = Some([0x31u8; 32]);
        stream.session_authenticated = true;
        stream.last_received_seqn = 5;

        let reset = Packet::new_header(
            0x1111_1111,
            0x2222_2222,
            0,
            0,
            &[],
            PACKET_FLAG_RESET,
            0,
            &[],
        );
        stream.handle_next_packet(reset);
        assert_eq!(stream.status, StreamStatus::Reset);
    }

    /// A repeated SYN-ACK on an established stream must be acknowledged at once,
    /// since waiting for the ACK timer keeps the peer's SYN retransmissions running
    /// until it resets the stream.
    #[test]
    fn a_duplicate_syn_ack_is_acknowledged_at_once() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x3Bu8; 32], 0);
        unpaced(&mut stream);
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 0x6161;
        stream.recv_stream_id = 0x6262;
        stream.last_received_seqn = 0;
        stream.last_confirmed_received_seqn = 0;

        let synack = Packet::new_header(
            0x6161,
            0x6262,
            0,
            0,
            &[],
            PACKET_FLAG_SYNCHRONIZE,
            0,
            &[],
        );
        stream.handle_next_packet(synack);
        let sent = drain_outbox(&outbox);
        assert!(
            sent.iter().any(|b| {
                let p = Packet::from_bytes(b).unwrap();
                p.seqn() == 0 && p.flags() == 0
            }),
            "a quick ACK answers the duplicate SYN-ACK: {sent:?}"
        );
    }

    /// A peer FIN closes only its direction. Our buffered and unacknowledged data
    /// must still drain and be acknowledged, and our own FIN follows once nothing
    /// remains in flight.
    #[test]
    fn a_remote_fin_keeps_our_unacknowledged_data_alive() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x32u8; 32], 0);
        unpaced(&mut stream);
        stream.status = StreamStatus::Open;
        stream.session_authenticated = true;
        stream.send_stream_id = 0x3333_3333;
        stream.recv_stream_id = 0x4444_4444;
        stream.last_received_seqn = 0;
        stream.window_size = 1.0;

        stream.send(b"chunk"); // Sequence 1 is in flight, holding the window.
        stream.send(b"more"); // The remaining data is buffered behind the full window.
        drain_outbox(&outbox);

        // The FIN carries `NO_ACK`, so the first data packet remains unacknowledged.
        let fin = Packet::new_header(
            0x3333_3333,
            0x4444_4444,
            1,
            0,
            &[],
            PACKET_FLAG_CLOSE | PACKET_FLAG_NO_ACK,
            0,
            &[],
        );
        stream.handle_next_packet(fin);
        assert!(stream.is_read_closed());
        assert_eq!(
            stream.status,
            StreamStatus::Closing,
            "our side keeps draining instead of jumping to Closed"
        );
        assert_eq!(stream.sent_packets.len(), 1, "the unacknowledged packet stays");
        assert!(!stream.fin_sent, "no FIN before the data is acknowledged");

        // The ACK for seq 1 releases the window, `more` goes out, and no FIN follows yet.
        let ack1 = Packet::new_header(0x3333_3333, 0x4444_4444, 0, 1, &[], 0, 0, &[]);
        stream.handle_next_packet(ack1);
        let sent = drain_outbox(&outbox);
        assert!(
            sent.iter().any(|b| {
                let p = Packet::from_bytes(b).unwrap();
                p.payload() == b"more"
            }),
            "the buffered data still had to drain: {sent:?}"
        );
        assert!(sent
            .iter()
            .all(|b| flags_of(b) & PACKET_FLAG_CLOSE == 0));
        assert_eq!(stream.status, StreamStatus::Closing);

        // Once its ACK arrives, the FIN follows, the stream still within the half-close.
        let more_seqn = *stream.sent_packets.keys().next().expect("data in flight");
        let ack_more = Packet::new_header(
            0x3333_3333,
            0x4444_4444,
            0,
            more_seqn,
            &[],
            0,
            0,
            &[],
        );
        stream.handle_next_packet(ack_more);
        assert!(stream.fin_sent, "the FIN follows the drained data");
        let sent = drain_outbox(&outbox);
        assert!(sent.iter().any(|b| flags_of(b) & PACKET_FLAG_CLOSE != 0));

        let fin_seqn = *stream.sent_packets.keys().next().expect("FIN tracked");
        let ack_fin = Packet::new_header(
            0x3333_3333,
            0x4444_4444,
            0,
            fin_seqn,
            &[],
            0,
            0,
            &[],
        );
        stream.handle_next_packet(ack_fin);
        assert_eq!(stream.status, StreamStatus::Closed);
    }

    /// The peer's `MAX_PACKET_SIZE` option is clamped from below at the reference
    /// `MIN_MESSAGE_SIZE`, so a one-byte advertisement cannot push one payload byte
    /// per gzip-wrapped message.
    #[test]
    fn the_peer_packet_size_option_is_clamped_from_below() {
        let outbox = new_outbox();
        let mut stream = Stream::new_incoming(outbox);
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 1;
        stream.recv_stream_id = 2;
        stream.last_received_seqn = 0;
        let options = 1u16.to_be_bytes();
        let p = Packet::new_header(
            1,
            2,
            1,
            0,
            &[],
            PACKET_FLAG_MAX_PACKET_SIZE_INCLUDED,
            0,
            &options,
        );
        stream.handle_next_packet(p);
        assert_eq!(stream.remote_max_packet_size, MIN_PEER_MAX_PACKET_SIZE);
        assert_eq!(stream.effective_mtu(), MIN_PEER_MAX_PACKET_SIZE);
    }

    /// `received - last_received` on a `Connecting` stream with
    /// `seqn = 0x7FFF_FFFF` overflowed `i32` and panicked the inbound worker in a
    /// debug build.
    #[test]
    fn a_far_future_sequence_number_does_not_overflow() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x35u8; 32], 0);
        unpaced(&mut stream);
        stream.send(b"syn");
        assert_eq!(stream.status, StreamStatus::Connecting);
        drain_outbox(&outbox);

        let p = Packet::new_header(
            0,
            stream.recv_stream_id,
            0x7FFF_FFFF,
            0,
            &[],
            0,
            0,
            &[],
        );
        stream.handle_next_packet(p); // The far-future sequence number is handled without a panic.
        assert_eq!(
            stream.last_received_seqn, -1,
            "a far-future packet is not delivered"
        );
        assert!(stream.is_choking2, "such a gap is advertised as a choke");
    }

    /// The receiver holds ACKs for 500 ms unless a packet asks for an immediate
    /// one, so the SYN always asks and data packets ask once every
    /// `min(8, window/4)` packets.
    #[test]
    fn the_syn_and_periodic_data_packets_request_immediate_acks() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x36u8; 32], 0);
        unpaced(&mut stream);
        stream.send(b"GET /");
        let sent = drain_outbox(&outbox);
        let syn = Packet::from_bytes(&sent[0]).unwrap();
        assert!(syn.is_syn());
        assert!(
            syn.flags() & PACKET_FLAG_DELAY_REQUESTED != 0,
            "the SYN asks the peer for an immediate ACK"
        );
        assert_eq!(syn.options(), 0u16.to_be_bytes());

        // With a window of 10, one request is made per `ceil(10/4)`, or 3 data packets.
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 0x5151;
        stream.recv_stream_id = 0x5252;
        stream.last_received_seqn = 0;
        stream.window_size = 10.0;
        stream.sent_packets.clear();
        stream.data_packets_since_ack_request = 0;
        for i in 0..4u8 {
            stream.send(&[b'a' + i; 8]);
        }
        let asked: Vec<bool> = drain_outbox(&outbox)
            .iter()
            .map(|b| flags_of(b) & PACKET_FLAG_DELAY_REQUESTED != 0)
            .collect();
        assert_eq!(
            asked,
            vec![false, false, true, false],
            "one request per three data packets: {asked:?}"
        );
    }

    /// `open()` holds the empty SYN for a short window so the first client write
    /// can ride inside it instead of costing a round trip.
    #[test]
    fn open_coalesces_the_first_write_into_the_syn() {
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x37u8; 32], 80);
        stream.open();
        assert!(
            drain_outbox(&outbox).is_empty(),
            "the SYN waits for the coalescing window"
        );

        let request = b"GET / HTTP/1.0\r\n\r\n";
        stream.send(request);
        let sent = drain_outbox(&outbox);
        assert_eq!(sent.len(), 1, "one packed SYN, not an empty one plus data");
        let syn = Packet::from_bytes(&sent[0]).unwrap();
        assert!(syn.is_syn());
        assert_eq!(syn.payload(), request);
        assert_eq!(stream.status, StreamStatus::Connecting);
    }

    /// A choke, a `DELAY_REQUESTED` above `MIN_DELAY_CHOKE`, pauses new data
    /// instead of letting it flow, and our own choke value is one that peers
    /// honour.
    #[test]
    fn a_peer_choke_pauses_new_data() {
        assert_eq!(DELAY_CHOKING, 60001, "Java MIN_DELAY_CHOKE");
        let outbox = new_outbox();
        let mut stream = Stream::new_outgoing(outbox.clone(), [0x38u8; 32], 0);
        unpaced(&mut stream);
        stream.status = StreamStatus::Open;
        stream.send_stream_id = 0x8888;
        stream.recv_stream_id = 0x9999;
        stream.last_received_seqn = 0;

        let options = DELAY_CHOKING.to_be_bytes();
        let choke = Packet::new_header(
            0x8888,
            0x9999,
            1,
            0,
            &[],
            PACKET_FLAG_DELAY_REQUESTED,
            0,
            &options,
        );
        stream.handle_next_packet(choke);
        assert!(stream.is_client_choked);
        unpaced(&mut stream);

        stream.send(b"data while choked");
        assert!(
            drain_outbox(&outbox).is_empty(),
            "no new data goes out during the choke"
        );
        assert!(stream.send_buffered_bytes() > 0);

        // After the bounded pause, the stream probes with a single packet.
        stream.choked_until_ms = 1;
        stream.send_buffer_flush();
        assert!(
            !drain_outbox(&outbox).is_empty(),
            "the choke pause expires and data resumes"
        );
    }

    /// A peer that vanishes without a FIN or RST must not pin its stream and
    /// buffers forever.
    #[test]
    fn an_idle_stream_is_reset_by_the_cleanup_pass() {
        let mut sd = StreamingDestination::new();
        let stream = sd.create_outgoing_stream([0x39u8; 32], 80);
        {
            let mut st = stream.lock().unwrap();
            st.status = StreamStatus::Open;
            st.send_stream_id = 7;
            st.last_activity_ms = now_ms();
        }
        sd.cleanup_at(now_ms() + STREAM_IDLE_TIMEOUT_MS / 2);
        assert!(
            !stream.lock().unwrap().status.is_terminal(),
            "half the timeout is not idle yet"
        );
        sd.cleanup_at(now_ms() + STREAM_IDLE_TIMEOUT_MS + 1);
        assert!(
            stream.lock().unwrap().status.is_terminal(),
            "the idle stream was reset"
        );
    }

    /// While every queued packet belongs to a paused peer, the drain must not pop
    /// and rebuild the whole outbox on every 5 ms pass.
    #[test]
    fn a_fully_paused_outbox_is_skipped_until_the_pause_expires() {
        let mut sd = StreamingDestination::new();
        let peer = [0x3Au8; 32];
        let now = now_ms();
        sd.requeue_outbound_at(vec![out_pkt(peer, vec![0u8; 64])], now);
        assert!(sd.drain_idle.is_none(), "nothing was skipped yet");

        assert!(sd.drain_outbound_at(now + 1).is_empty());
        assert!(sd.drain_idle.is_some(), "the paused queue is remembered");
        assert!(sd.drain_outbound_at(now + 2).is_empty());

        let later = now + MAX_REQUEUE_BACKOFF_MS + 1;
        assert_eq!(
            sd.drain_outbound_at(later).len(),
            1,
            "the pause expired and the packet left"
        );
    }
}

mod mtu_stats_tests {
    use super::*;
    use crate::STREAMING_MTU_RATCHETS;

    /// A destination with one full-MTU stream and one peer-limited stream reports
    /// the effective range together with the peer that limits it.
    #[test]
    fn streaming_mtu_stats_tracks_peer_limited_streams() {
        let mut endpoint = StreamingDestination::new();
        endpoint.set_mtu(STREAMING_MTU_RATCHETS);
        let full = endpoint.create_outgoing_stream([0x11u8; 32], 80);
        let limited = endpoint.create_outgoing_stream([0x22u8; 32], 80);
        assert_eq!(full.lock().unwrap().mtu, STREAMING_MTU_RATCHETS);
        limited.lock().unwrap().remote_max_packet_size = 1730;

        let stats = endpoint.mtu_stats();
        assert_eq!(stats.local_mtu, STREAMING_MTU_RATCHETS);
        assert_eq!(stats.open_streams, 2);
        assert_eq!(stats.effective_min, 1730);
        assert_eq!(stats.effective_max, STREAMING_MTU_RATCHETS);
        assert_eq!(stats.effective_avg, (1730 + STREAMING_MTU_RATCHETS) / 2);
        assert_eq!(stats.peer_limited_streams, 1);
        assert_eq!(stats.remote_min, Some(1730));
    }

    /// `open_streams` counts table entries. A stream still in its handshake and a
    /// closed one the sweep has not yet reaped are neither usable nor gone, so the
    /// state split must name them.
    #[test]
    fn streaming_mtu_stats_splits_open_into_states() {
        let mut endpoint = StreamingDestination::new();
        let _connecting = endpoint.create_outgoing_stream([0x31u8; 32], 80);
        let established = endpoint.create_outgoing_stream([0x32u8; 32], 80);
        {
            let mut st = established.lock().unwrap();
            st.send_stream_id = 7;
            st.status = StreamStatus::Open;
        }
        let closed = endpoint.create_outgoing_stream([0x33u8; 32], 80);
        closed.lock().unwrap().set_status(StreamStatus::Closed);

        let stats = endpoint.mtu_stats();
        assert_eq!(stats.open_streams, 3, "the table still holds all three");
        assert_eq!(stats.established_streams, 1);
        assert_eq!(stats.pending_streams, 1);
        assert_eq!(stats.terminating_streams, 1);
        assert_eq!(
            stats.established_streams
                + stats.pending_streams
                + stats.terminating_streams,
            stats.open_streams,
            "the split covers every entry, so nothing hides between the states"
        );
    }
}

/// Measurement stand: short transfers and one long transfer across a simulated
/// link, together with the initial-RTO series.
///
/// Two [`StreamingDestination`]s share a single set of endpoints, their outboxes
/// are drained by a tight driver loop, and every packet is delivered after a
/// configurable one-way delay, with optional loss. `Stream::tick` runs at the
/// router's 25 ms cadence. The links impose no bandwidth limit, so the numbers
/// isolate pacing and the SYN timer from transport queueing, while exercises the
/// full local path.
///
/// The switch is per process, like `I2P_STREAM_INITIAL_RTO_MS`, so each run
/// takes one mode:
///
/// ```text
/// cargo test --release --locked --offline -p i2p-streaming --lib p22_stand:: -- --ignored --nocapture --test-threads=1
/// $env:I2P_STREAM_PACING=0            # always unpaced (upper bound)
/// $env:I2P_STREAM_INITIAL_RTO_MS=9000 # the earlier 9 s start-up timer
/// $env:I2P_STREAM_INITIAL_RTO_MS=2000 # the rejected faster variant
/// ```
mod p22_stand {
    use super::*;
    use crate::STREAMING_MTU_RATCHETS;
    use i2p_core::destination::LocalDestination;
    use std::time::{Duration, Instant};

    const DEAD: [u8; 32] = [0xD4; 32];

    /// The router's `STREAM_TICK_INTERVAL`, the cadence at which pacing slots are consumed.
    const TICK: Duration = Duration::from_millis(25);
    /// The data-bearing packets whose send times are kept; the 11th is the first packet that the initial window could not carry.
    const TRACKED: usize = 24;

    fn mode() -> &'static str {
        if pacing_disabled() {
            "pacing-off"
        } else {
            "pacing-on"
        }
    }

    fn elapsed_us(start: Instant) -> u64 {
        start.elapsed().as_micros() as u64
    }

    struct Rng(u64);

    impl Rng {
        fn new(seed: u64) -> Self {
            Self(seed | 1)
        }

        fn next(&mut self) -> u64 {
            let mut x = self.0;
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            self.0 = x;
            x
        }

        fn lost(&mut self, permille: u32) -> bool {
            permille > 0 && self.next() % 1000 < permille as u64
        }
    }

    struct Side {
        dest: StreamingDestination,
        local: LocalDestination,
        sent: u32,
        syns: u32,
        data_times: Vec<Instant>,
    }

    impl Side {
        fn new() -> Self {
            let local = LocalDestination::generate();
            let mut dest = StreamingDestination::new();
            dest.set_mtu(STREAMING_MTU_RATCHETS);
            dest.set_local_identity(
                local.identity.to_bytes(),
                local.signing_key.to_bytes().to_vec(),
            );
            Self {
                dest,
                local,
                sent: 0,
                syns: 0,
                data_times: Vec::new(),
            }
        }

        fn addr(&self) -> [u8; 32] {
            *self.local.identity.ident_hash()
        }

        fn begin(&mut self) {
            self.sent = 0;
            self.syns = 0;
            self.data_times.clear();
        }

        /// Takes the queued packets into the simulated link through the real
        /// drain path, bounded per pass and with reservations released as packets
        /// are sent or dropped, so a long run cannot exhaust the outbox ledger. A
        /// SYN or SYN-ACK is never dropped: the series measures data-path loss, and
        /// the handshake timer has a series of its own.
        fn collect(&mut self, loss: u32, rng: &mut Rng, dropped: &mut u32) -> Vec<Bytes> {
            let mut kept = Vec::new();
            for p in self.dest.drain_outbound() {
                self.sent += 1;
                let parsed = Packet::from_bytes(&p.bytes).ok();
                let is_syn = parsed.as_ref().is_some_and(|pkt| pkt.is_syn());
                if is_syn {
                    self.syns += 1;
                }
                if self.data_times.len() < TRACKED
                    && parsed.as_ref().is_some_and(|pkt| pkt.payload_len() > 0)
                {
                    self.data_times.push(Instant::now());
                }
                if !is_syn && rng.lost(loss) {
                    *dropped += 1;
                    self.dest
                        .note_outbound_dropped(&p.dest, 1, p.bytes.len());
                } else {
                    self.dest.note_outbound_sent(&p.dest, 1, p.bytes.len());
                    kept.push(p.bytes);
                }
            }
            kept
        }

        fn gap_us(&self) -> Option<u64> {
            if self.data_times.len() > 10 {
                Some(
                    self.data_times[10]
                        .saturating_duration_since(self.data_times[9])
                        .as_micros() as u64,
                )
            } else {
                None
            }
        }

        /// Drops whatever the aborted streams left queued, releasing its reservation, so the next run sees no packet from this one.
        fn discard_queued(&mut self) {
            for p in self.dest.drain_outbound() {
                self.dest.note_outbound_sent(&p.dest, 1, p.bytes.len());
            }
        }
    }

    struct Wire {
        due: Instant,
        to_server: bool,
        bytes: Bytes,
    }

    struct Sim {
        client: Side,
        server: Side,
        wire: Vec<Wire>,
        rng: Rng,
        loss: u32,
        one_way: Duration,
        dropped: u32,
    }

    #[derive(Default)]
    struct Outcome {
        req_first_us: Option<u64>,
        req_done_us: Option<u64>,
        resp_first_us: Option<u64>,
        resp_half_us: Option<u64>,
        resp_done_us: Option<u64>,
        timed_out: bool,
        client_opened: bool,
        client_terminal: bool,
        client_sent: u32,
        server_sent: u32,
        dropped: u32,
        client_resent: u64,
        server_resent: u64,
        client_gap_us: Option<u64>,
        server_gap_us: Option<u64>,
        client: Option<StreamMetrics>,
        server: Option<StreamMetrics>,
        client_pacing_us: u64,
        server_pacing_us: u64,
        client_state: String,
        server_state: String,
    }

    impl Outcome {
        /// A series must not publish timings or speeds unless the stream truly opened and the receiving side accepted every byte.
        fn assert_completed(&self, req: usize, resp: usize) {
            assert!(!self.timed_out, "exchange timed out before completion");
            assert!(
                !self.client_terminal,
                "client stream ended before the exchange completed"
            );
            assert!(self.client_opened, "stream never reached Open");
            assert!(
                self.req_done_us.is_some(),
                "server did not receive all {req} request bytes"
            );
            if resp > 0 {
                assert!(
                    self.resp_done_us.is_some(),
                    "client did not receive all {resp} response bytes"
                );
            }
            let server = self.server.expect("server metrics captured");
            assert!(
                server.num_received_bytes >= req,
                "server accepted {} of {req} request bytes",
                server.num_received_bytes
            );
            assert!(
                server.num_sent_bytes >= resp,
                "server sent {} of {resp} response bytes",
                server.num_sent_bytes
            );
            let client = self.client.expect("client metrics captured");
            assert!(
                client.num_sent_bytes >= req,
                "client sent {} of {req} request bytes",
                client.num_sent_bytes
            );
            assert!(
                client.num_received_bytes >= resp,
                "client accepted {} of {resp} response bytes",
                client.num_received_bytes
            );
        }
    }

    impl Sim {
        fn new(one_way: Duration, loss: u32, seed: u64) -> Self {
            Self {
                client: Side::new(),
                server: Side::new(),
                wire: Vec::new(),
                rng: Rng::new(seed),
                loss,
                one_way,
                dropped: 0,
            }
        }

        fn tick(&mut self) {
            self.client.dest.tick();
            self.server.dest.tick();
        }

        fn pump(&mut self, now: Instant) {
            let mut dropped = self.dropped;
            let from_client = self.client.collect(self.loss, &mut self.rng, &mut dropped);
            let from_server = self.server.collect(self.loss, &mut self.rng, &mut dropped);
            self.dropped = dropped;
            let due = now + self.one_way;
            self.wire.extend(from_client.into_iter().map(|bytes| Wire {
                due,
                to_server: true,
                bytes,
            }));
            self.wire.extend(from_server.into_iter().map(|bytes| Wire {
                due,
                to_server: false,
                bytes,
            }));
        }

        fn deliver(&mut self, now: Instant) {
            let mut ready = Vec::new();
            self.wire.retain(|w| {
                if w.due <= now {
                    ready.push((w.to_server, w.bytes.clone()));
                    false
                } else {
                    true
                }
            });
            for (to_server, bytes) in ready {
                if to_server {
                    let from = self.client.addr();
                    self.server.dest.handle_data_message_payload(&bytes, &from);
                } else {
                    let from = self.server.addr();
                    self.client.dest.handle_data_message_payload(&bytes, &from);
                }
            }
        }

        /// Runs one request and response exchange on a fresh stream: the request
        /// is written once, bundled into the SYN as the pumps do, and the response
        /// goes out after the server has read the whole request.
        fn run(&mut self, req: usize, resp: usize, timeout: Duration) -> Outcome {
            self.client.begin();
            self.server.begin();
            self.wire.clear();
            self.dropped = 0;

            let start = Instant::now();
            let server_addr = self.server.addr();
            let client_stream = self.client.dest.create_outgoing_stream(server_addr, 80);
            client_stream
                .lock()
                .unwrap()
                .send(&vec![0x41u8; req]);
            let mut server_stream: Option<Arc<Mutex<Stream>>> = None;
            let mut req_read = 0usize;
            let mut resp_read = 0usize;
            let mut resp_sent = false;
            let mut buf = vec![0u8; 64 * 1024];
            let mut out = Outcome::default();
            let mut next_tick = start;

            loop {
                let now = Instant::now();
                if now >= next_tick {
                    self.tick();
                    next_tick += TICK;
                    if next_tick <= now {
                        next_tick = now + TICK;
                    }
                }
                self.pump(now);
                self.deliver(now);

                if server_stream.is_none() {
                    server_stream = self.server.dest.accept_incoming();
                }
                if let Some(s) = &server_stream {
                    let mut st = s.lock().unwrap();
                    if req_read < req {
                        let n = st.read_some(&mut buf);
                        if n > 0 {
                            let at = elapsed_us(start);
                            out.req_first_us.get_or_insert(at);
                            req_read += n;
                            if req_read >= req {
                                out.req_done_us = Some(elapsed_us(start));
                            }
                        }
                    }
                    if req_read >= req && resp > 0 && !resp_sent {
                        st.send(&vec![0x52u8; resp]);
                        resp_sent = true;
                    }
                }
                if resp > 0 {
                    let mut st = client_stream.lock().unwrap();
                    let n = st.read_some(&mut buf);
                    if n > 0 {
                        let at = elapsed_us(start);
                        out.resp_first_us.get_or_insert(at);
                        resp_read += n;
                        if out.resp_half_us.is_none() && resp_read >= resp / 2 {
                            out.resp_half_us = Some(at);
                        }
                        if resp_read >= resp {
                            out.resp_done_us = Some(elapsed_us(start));
                        }
                    }
                }

                let client_status = client_stream.lock().unwrap().status;
                if client_status == StreamStatus::Open {
                    out.client_opened = true;
                }
                if req_read >= req && resp_read >= resp {
                    break;
                }
                if client_status.is_terminal() {
                    out.client_terminal = true;
                    break;
                }
                if start.elapsed() > timeout {
                    out.timed_out = true;
                    break;
                }
                std::thread::yield_now();
            }

            {
                let st = client_stream.lock().unwrap();
                out.client = Some(st.metrics());
                out.client_pacing_us = st.pacing_time;
                out.client_state = format!(
                    "win_dropped={} first_rtt={} startup={} inc={} drops={} slow={:.0} fast={:.0} jitter={:.0} target={:.1} send_buf={} ack_ival={}",
                    st.is_win_dropped,
                    st.is_first_rtt_sample,
                    st.startup_pacing,
                    st.window_inc_counter,
                    st.num_window_drops,
                    st.slow_rtt,
                    st.fast_rtt,
                    st.jitter,
                    st.window_drop_target_size,
                    st.send_buffer.size(),
                    st.ack_receive_interval,
                );
            }
            if let Some(s) = &server_stream {
                let st = s.lock().unwrap();
                out.server = Some(st.metrics());
                out.server_pacing_us = st.pacing_time;
                out.server_state = format!(
                    "win_dropped={} first_rtt={} startup={} inc={} drops={} slow={:.0} fast={:.0} jitter={:.0} target={:.1} send_buf={} ack_ival={}",
                    st.is_win_dropped,
                    st.is_first_rtt_sample,
                    st.startup_pacing,
                    st.window_inc_counter,
                    st.num_window_drops,
                    st.slow_rtt,
                    st.fast_rtt,
                    st.jitter,
                    st.window_drop_target_size,
                    st.send_buffer.size(),
                    st.ack_receive_interval,
                );
            }
            out.client_sent = self.client.sent;
            out.server_sent = self.server.sent;
            out.client_resent = out.client.map(|m| m.num_resent_packets).unwrap_or(0);
            out.server_resent = out.server.map(|m| m.num_resent_packets).unwrap_or(0);
            out.client_gap_us = self.client.gap_us();
            out.server_gap_us = self.server.gap_us();
            out.dropped = self.dropped;

            // The exchange is over, so both streams are ended locally and reaped, letting the next run begin from the same empty tables and outboxes.
            client_stream.lock().unwrap().abort();
            if let Some(s) = &server_stream {
                s.lock().unwrap().abort();
            }
            let horizon = now_ms() + STREAM_TERMINAL_GRACE_MS + 1;
            self.client.dest.cleanup_at(horizon);
            self.server.dest.cleanup_at(horizon);
            self.client.discard_queued();
            self.server.discard_queued();
            self.wire.clear();
            out
        }
    }

    fn summary(mut v: Vec<u64>) -> String {
        if v.is_empty() {
            return "-".into();
        }
        v.sort_unstable();
        let at = |q: f64| v[((v.len() - 1) as f64 * q).round() as usize];
        format!(
            "min={} p50={} p95={} max={}",
            v[0],
            at(0.5),
            at(0.95),
            v[v.len() - 1]
        )
    }

    fn ms(v: Option<u64>) -> String {
        v.map(|u| format!("{:.1}", u as f64 / 1000.0))
            .unwrap_or_else(|| "-".into())
    }

    fn report(series: &str, dir: &str, runs: &[Outcome]) {
        let mut ttfb = Vec::new();
        let mut done = Vec::new();
        let mut gaps = Vec::new();
        let mut sent = 0u64;
        let mut resent = 0u64;
        let mut dropped = 0u64;
        let mut timeouts = 0u64;
        let mut terminals = 0u64;
        for o in runs {
            let (t, d, g, s, r) = match dir {
                "req" => (
                    o.req_first_us,
                    o.req_done_us,
                    o.client_gap_us,
                    o.client_sent as u64,
                    o.client_resent,
                ),
                _ => (
                    o.resp_first_us,
                    o.resp_done_us,
                    o.server_gap_us,
                    o.server_sent as u64,
                    o.server_resent,
                ),
            };
            ttfb.extend(t);
            done.extend(d);
            gaps.extend(g);
            sent += s;
            resent += r;
            dropped += o.dropped as u64;
            timeouts += o.timed_out as u64;
            terminals += o.client_terminal as u64;
        }
        println!(
            "P22 mode={} series={series} dir={dir} n={} ttfb_us[{}] done_us[{}] gap10_us[{}] sent={} resent={} dropped={} timeouts={} terminal={}",
            mode(),
            runs.len(),
            summary(ttfb),
            summary(done),
            summary(gaps),
            sent,
            resent,
            dropped,
            timeouts,
            terminals
        );
    }

    /// Regression test for the stand: both sides must carry their own local
    /// identity so the SYN includes FROM and the SYN-ACK is accepted, and traffic
    /// must be addressed by those identities' destination hashes.
    #[test]
    fn p22_authenticated_side_pair_opens_and_transfers() {
        let mut sim = Sim::new(Duration::from_millis(5), 0, 0x5EED_0601);
        assert_ne!(
            sim.client.addr(),
            sim.server.addr(),
            "each side needs its own destination"
        );
        let out = sim.run(128, 256, Duration::from_secs(5));
        out.assert_completed(128, 256);
    }

    /// Short transfers on one set of endpoints: a 32 KiB request and a 32 KiB
    /// response, each on a fresh stream, together with an RTT mix. Two runs of
    /// the process are compared, with and without `I2P_STREAM_PACING=0`.
    #[test]
    #[ignore = "P22 measurement stand: run in release with --ignored --nocapture"]
    fn p22_short_transfer_series() {
        let mut sim = Sim::new(Duration::from_millis(50), 0, 0x5EED_0001);
        for (name, one_way, loss) in [("fast", 50u64, 0u32), ("lossy", 150, 10)] {
            let mut req_runs = Vec::new();
            let mut resp_runs = Vec::new();
            for i in 0..10u64 {
                sim.one_way = Duration::from_millis(one_way);
                sim.loss = loss;
                // `Rng::new` forces the low bit, so only every second seed is distinct, and consecutive odd seeds are the distinct ones.
                sim.rng = Rng::new(0x5EED_0201 + 2 * i);
                req_runs.push(sim.run(32 * 1024, 0, Duration::from_secs(40)));
                sim.rng = Rng::new(0x5EED_0301 + 2 * i);
                resp_runs.push(sim.run(512, 32 * 1024, Duration::from_secs(40)));
            }
            for out in &req_runs {
                out.assert_completed(32 * 1024, 0);
            }
            for out in &resp_runs {
                out.assert_completed(512, 32 * 1024);
            }
            report(name, "req", &req_runs);
            report(name, "resp", &resp_runs);
        }

        let rtts = [40u64, 75, 150, 300, 450, 750];
        let mut req_runs = Vec::new();
        let mut resp_runs = Vec::new();
        for (i, one_way) in rtts.iter().cycle().take(12).enumerate() {
            sim.one_way = Duration::from_millis(*one_way);
            sim.loss = 0;
            sim.rng = Rng::new(0x5EED_0401 + 2 * i as u64);
            req_runs.push(sim.run(32 * 1024, 0, Duration::from_secs(60)));
            sim.rng = Rng::new(0x5EED_0501 + 2 * i as u64);
            resp_runs.push(sim.run(512, 32 * 1024, Duration::from_secs(60)));
        }
        for out in &req_runs {
            out.assert_completed(32 * 1024, 0);
        }
        for out in &resp_runs {
            out.assert_completed(512, 32 * 1024);
        }
        report("rtt-mix", "req", &req_runs);
        report("rtt-mix", "resp", &resp_runs);
    }

    /// One long response on a 100 ms RTT path: the achieved speed set beside the window-to-RTT bound, and the window that the stream actually reached.
    #[test]
    #[ignore = "P22 measurement stand: run in release with --ignored --nocapture"]
    fn p22_long_single_stream() {
        let mut sim = Sim::new(Duration::from_millis(50), 0, 0x5EED_3001);
        let bytes = 8 * 1024 * 1024;
        let out = sim.run(512, bytes, Duration::from_secs(300));
        out.assert_completed(512, bytes);
        let done = out.resp_done_us.expect("response completed");
        let half = out.resp_half_us.unwrap_or(0);
        let s = out.server.expect("server metrics");
        let payload = (STREAMING_MTU_RATCHETS - MIN_HEADER_SIZE) as f64;
        let bound_kib_s = if s.min_rtt > 0.0 {
            s.window_size as f64 * payload / 1024.0 / (s.min_rtt / 1000.0)
        } else {
            0.0
        };
        let kib_s = if done > 0 {
            bytes as f64 / 1024.0 / (done as f64 / 1_000_000.0)
        } else {
            0.0
        };
        let plateau_kib_s = if done > half && half > 0 {
            (bytes as f64 / 2.0) / 1024.0 / ((done - half) as f64 / 1_000_000.0)
        } else {
            0.0
        };
        println!(
            "P22 mode={} long bytes={bytes} ttfb_ms={} done_ms={} kib_s={:.1} plateau_kib_s={:.1} send_window={:.1} send_min_rtt_ms={:.1} send_rtt_ms={:.1} send_pacing_us={} bound_kib_s={:.1} resent={} dropped={} timed_out={} recv=[{}] send_state=[{}]",
            mode(),
            ms(out.resp_first_us),
            ms(out.resp_done_us),
            kib_s,
            plateau_kib_s,
            s.window_size,
            s.min_rtt,
            s.rtt,
            out.server_pacing_us,
            bound_kib_s,
            s.num_resent_packets,
            out.dropped,
            out.timed_out,
            out.client_state,
            out.server_state
        );
    }

    struct ConnectOutcome {
        open_us: Option<u64>,
        elapsed_us: u64,
        syns: u32,
        status: StreamStatus,
        timed_out: bool,
    }

    /// One outgoing connect to a live peer over a link with `one_way` latency, stopping when the SYN-ACK has opened the stream, when a terminal state arrives, or on timeout.
    fn connect_once(one_way: Duration, timeout: Duration) -> ConnectOutcome {
        let mut sim = Sim::new(one_way, 0, 0x5EED_4001);
        let start = Instant::now();
        let server_addr = sim.server.addr();
        let stream = sim.client.dest.create_outgoing_stream(server_addr, 80);
        stream
            .lock()
            .unwrap()
            .send(b"GET / HTTP/1.0\r\nHost: p22\r\n\r\n");
        let mut server_stream: Option<Arc<Mutex<Stream>>> = None;
        let mut buf = [0u8; 4096];
        let mut next_tick = start;
        let mut open_us = None;
        let mut timed_out = false;

        loop {
            let now = Instant::now();
            if now >= next_tick {
                sim.tick();
                next_tick += TICK;
                if next_tick <= now {
                    next_tick = now + TICK;
                }
            }
            sim.pump(now);
            sim.deliver(now);
            if server_stream.is_none() {
                server_stream = sim.server.dest.accept_incoming();
            }
            if let Some(s) = &server_stream {
                let _ = s.lock().unwrap().read_some(&mut buf);
            }
            let status = stream.lock().unwrap().status;
            if status == StreamStatus::Open {
                open_us = Some(elapsed_us(start));
                break;
            }
            if status.is_terminal() {
                break;
            }
            if start.elapsed() > timeout {
                timed_out = true;
                break;
            }
            std::thread::yield_now();
        }

        let status = stream.lock().unwrap().status;
        let out = ConnectOutcome {
            open_us,
            elapsed_us: elapsed_us(start),
            syns: sim.client.syns,
            status,
            timed_out,
        };
        stream.lock().unwrap().abort();
        if let Some(s) = &server_stream {
            s.lock().unwrap().abort();
        }
        let horizon = now_ms() + STREAM_TERMINAL_GRACE_MS + 1;
        sim.client.dest.cleanup_at(horizon);
        sim.server.dest.cleanup_at(horizon);
        out
    }

    /// A connect whose first lease is dead and whose second is alive, using the
    /// SYN timer the process started with: the dead lease costs four
    /// `I2P_STREAM_INITIAL_RTO_MS` intervals, the initial send plus three
    /// resends before the fifth timer firing abandons it.
    fn dead_lease_cost(rto_ms: i32) -> (u64, u32, StreamStatus) {
        let local = LocalDestination::generate();
        let mut dest = StreamingDestination::new();
        dest.set_mtu(STREAMING_MTU_RATCHETS);
        dest.set_local_identity(
            local.identity.to_bytes(),
            local.signing_key.to_bytes().to_vec(),
        );
        let stream = dest.create_outgoing_stream(DEAD, 80);
        stream.lock().unwrap().send(b"ping");
        let start = Instant::now();
        let mut next_tick = start;
        let mut syns = 0u32;
        let timeout = Duration::from_millis(4 * rto_ms as u64 + 10_000);

        let status = loop {
            let now = Instant::now();
            if now >= next_tick {
                dest.tick();
                for p in dest.drain_outbound() {
                    if Packet::from_bytes(&p.bytes).is_ok_and(|pkt| pkt.is_syn()) {
                        syns += 1;
                    }
                    dest.note_outbound_sent(&p.dest, 1, p.bytes.len());
                }
                next_tick += TICK;
                if next_tick <= now {
                    next_tick = now + TICK;
                }
            }
            let current = stream.lock().unwrap().status;
            if current.is_terminal() || start.elapsed() > timeout {
                break current;
            }
            std::thread::yield_now();
        };
        let elapsed = elapsed_us(start);
        dest.cleanup_at(now_ms() + STREAM_TERMINAL_GRACE_MS + 1);
        (elapsed, syns, status)
    }

    /// The initial-RTO comparison, run once per `I2P_STREAM_INITIAL_RTO_MS` value:
    /// the dead-lease cost, a fast live path, a distribution of live RTTs in
    /// which extra SYNs become visible, and one path beyond 4xRTO, the boundary
    /// where a slow SYN-ACK is abandoned.
    #[test]
    #[ignore = "P22 measurement stand: run in release with --ignored --nocapture"]
    fn p22_initial_rto_series() {
        let rto = initial_syn_rto_ms();
        let (dead_us, dead_syns, dead_status) = dead_lease_cost(rto);
        let fast = connect_once(Duration::from_millis(50), Duration::from_secs(20));

        println!(
            "P22 mode={} rto_ms={rto} dead_ms={:.1} dead_syns={dead_syns} dead_status={dead_status:?}",
            mode(),
            dead_us as f64 / 1000.0
        );
        println!(
            "P22 mode={} rto_ms={rto} fast_open_ms={} fast_syns={} fast_status={:?}",
            mode(),
            ms(fast.open_us),
            fast.syns,
            fast.status
        );

        for rtt_ms in [1_000u64, 2_000, 3_000, 4_000, 6_000] {
            let timeout = Duration::from_millis(rtt_ms + 4 * rto as u64 + 20_000);
            let c = connect_once(Duration::from_millis(rtt_ms / 2), timeout);
            println!(
                "P22 mode={} rto_ms={rto} slow_rtt_ms={rtt_ms} open_ms={} syns={} status={:?} timed_out={}",
                mode(),
                ms(c.open_us),
                c.syns,
                c.status,
                c.timed_out
            );
        }

        // The one-way delay is chosen so that the SYN-ACK would arrive one second after the 4xRTO abandonment deadline.
        let one_way = Duration::from_millis((2 * rto + 500) as u64);
        let boundary = connect_once(one_way, Duration::from_secs(90));
        println!(
            "P22 mode={} rto_ms={rto} boundary_rtt_ms={} boundary_open_ms={} boundary_elapsed_ms={} boundary_syns={} boundary_status={:?} boundary_timed_out={}",
            mode(),
            (4 * rto + 1000),
            ms(boundary.open_us),
            boundary.elapsed_us as f64 / 1000.0,
            boundary.syns,
            boundary.status,
            boundary.timed_out
        );
    }

    /// Proposal 171: sender-side RTO schedules `SWITCH_OUTBOUND_TUNNEL` with a
    /// jitter in `[0, min(T/4, 2000ms)]` and enforces the 10-second per-stream
    /// cooldown, while the receiver side requires duplicate, ACK, duplicate
    /// before arming the switch.
    #[test]
    fn prop171_streaming_triggers_jitter_and_10s_cooldown() {
        let outbox = Arc::new(Mutex::new(OutboxInner::new()));
        let mut s = Stream::new_outgoing(outbox.clone(), [0x77; 32], 80);
        s.send_stream_id = 10;
        s.recv_stream_id = 20;
        s.status = StreamStatus::Open;
        s.rto = 4_000; // Here `T/4 = 1000 ms`, which is within the 2000 ms cap.

        let t0 = 100_000u64;
        s.schedule_outbound_tunnel_switch(t0);
        let due = s
            .pending_tunnel_switch_due_ms
            .expect("pending switch must be scheduled");
        assert!(due >= t0 && due <= t0 + 1_000, "jitter out of [0, T/4]: {}", due - t0);

        // The due time is forced to be at or below `now_ms()`, so the next emit stamps the flag.
        s.pending_tunnel_switch_due_ms = Some(0);
        let pkt = Packet::new_header(s.send_stream_id, s.recv_stream_id, 1, 0, &[], 0, 0, &[]);
        assert!(s.emit(&pkt));
        let first = outbox.lock().unwrap().pop_front().expect("emitted");
        assert!(first.switch_outbound_tunnel, "first due packet must set flag");
        assert!(s.pending_tunnel_switch_due_ms.is_none());

        // Inside the 10-second cooldown window, scheduling must be refused.
        let t_soon = s.last_tunnel_switch_ms + SWITCH_OUTBOUND_TUNNEL_COOLDOWN_MS - 1;
        s.schedule_outbound_tunnel_switch(t_soon);
        assert!(
            s.pending_tunnel_switch_due_ms.is_none(),
            "cooldown must suppress switch within 10s"
        );

        // After 10 seconds, scheduling is permitted once more, with the jitter capped at 2000 ms.
        s.rto = 20_000; // Here `T/4 = 5000 ms`, which is capped at 2000 ms.
        let t_later = s.last_tunnel_switch_ms + SWITCH_OUTBOUND_TUNNEL_COOLDOWN_MS;
        s.schedule_outbound_tunnel_switch(t_later);
        let due2 = s.pending_tunnel_switch_due_ms.expect("switch allowed after 10s");
        assert!(
            due2 >= t_later && due2 <= t_later + SWITCH_OUTBOUND_TUNNEL_MAX_JITTER_MS,
            "jitter must be capped at 2000 ms: {}",
            due2 - t_later
        );

        // The receiver's three-step trigger runs from a duplicate, then an ACK sent, then another duplicate.
        s.last_tunnel_switch_ms = 0;
        s.pending_tunnel_switch_due_ms = None;
        s.last_received_seqn = 5;
        s.previous_received_seqn = 4;
        s.dup_recv_stage = 0;
        let dup = Packet::new_header(s.recv_stream_id, s.send_stream_id, 5, 0, &[], 0, 0, &[]);
        // At the first duplicate, stage becomes 1 and the quick ACK advances it to 2, yet the switch must not be armed at either step.
        s.handle_next_packet(dup.clone());
        assert!(
            s.pending_tunnel_switch_due_ms.is_none(),
            "single duplicate must not arm switch before remote retransmits again"
        );
        assert_eq!(s.dup_recv_stage, 2, "quick ACK advances receiver stage to 2");

        // At the third step, the remote retransmits after our ACK, and only then is the switch armed.
        s.handle_next_packet(dup);
        assert!(
            s.pending_tunnel_switch_due_ms.is_some(),
            "second duplicate after ACK must arm Proposal 171 switch"
        );
    }

    #[test]
    fn receive_queue_enforces_byte_cap_chokes_and_recovers_after_read() {
        let outbox = Arc::new(Mutex::new(OutboxInner::new()));
        let mut s = Stream::new_outgoing(outbox.clone(), [0x78; 32], 80);
        s.send_stream_id = 100;
        s.recv_stream_id = 200;
        s.status = StreamStatus::Open;
        s.last_received_seqn = 0;

        // Fill right up to MAX_RECEIVE_QUEUE_BYTES using 1024-byte payloads.
        let chunk = vec![0x5Au8; 1024];
        let max_chunks = (MAX_RECEIVE_QUEUE_BYTES / 1024) as u32;
        for seq in 1..=max_chunks {
            let mut pkt = Packet::new_header(200, 100, seq, 0, &[], 0, 0, &[]);
            pkt.append_bytes(&chunk);
            s.handle_next_packet(pkt);
        }
        assert_eq!(s.receive_queue_bytes, MAX_RECEIVE_QUEUE_BYTES);
        assert_eq!(s.last_received_seqn, max_chunks as i32);

        // Next data packet exceeds MAX_RECEIVE_QUEUE_BYTES: dropped without
        // advancing `last_received_seqn`, sets `is_choking3`, and emits a
        // choking ACK immediately when no ACK was already pending.
        while outbox.lock().unwrap().pop_front().is_some() {}
        s.is_ack_send_scheduled = false;
        let mut overflow = Packet::new_header(200, 100, max_chunks + 1, 0, &[], 0, 0, &[]);
        overflow.append_bytes(&chunk);
        s.handle_next_packet(overflow);
        assert_eq!(s.receive_queue_bytes, MAX_RECEIVE_QUEUE_BYTES);
        assert_eq!(
            s.last_received_seqn, max_chunks as i32,
            "dropped overflow packet must not advance ackThrough"
        );
        assert!(
            outbox.lock().unwrap().pop_front().is_some(),
            "choking ACK must be emitted on byte overflow"
        );

        // Once the application drains data, subsequent packets are accepted again.
        let mut read_buf = vec![0u8; 4096];
        let drained = s.concatenate_packets(&mut read_buf);
        assert_eq!(drained, 4096);
        let mut next_pkt = Packet::new_header(200, 100, max_chunks + 1, 0, &[], 0, 0, &[]);
        next_pkt.append_bytes(&chunk);
        s.handle_next_packet(next_pkt);
        assert_eq!(s.last_received_seqn, (max_chunks + 1) as i32);
    }

    #[test]
    fn process_ack_with_unsorted_duplicate_nacks_acknowledges_non_nacked_in_order() {
        let outbox = Arc::new(Mutex::new(OutboxInner::new()));
        let mut s = Stream::new_outgoing(outbox, [0x79; 32], 80);
        s.send_stream_id = 101;
        s.recv_stream_id = 201;
        s.status = StreamStatus::Open;
        s.sequence_number = 10;
        let now = now_ms();
        for seq in 1u32..=10 {
            let mut pkt = Packet::new_header(101, 201, seq, 0, &[], 0, 0, &[]);
            pkt.send_time = now.saturating_sub(200 - u64::from(seq) * 10);
            s.sent_packets.insert(seq, pkt);
        }

        // Unsorted + duplicate NACK list for 3 and 7 with ackThrough = 8.
        let ack = Packet::new_header(201, 101, 0, 8, &[7, 3, 7], 0, 0, &[]);
        s.process_ack(&ack);

        // Packets 1, 2, 4, 5, 6, 8 must be acknowledged and removed; 3, 7, 9, 10 remain.
        let remaining: Vec<u32> = s.sent_packets.keys().copied().collect();
        assert_eq!(remaining, vec![3, 7, 9, 10]);
        assert!(s.nacked_packets.contains(&3));
        assert!(s.nacked_packets.contains(&7));
        assert_eq!(s.sent_packets[&3].nack_count, 1);
        assert_eq!(s.sent_packets[&7].nack_count, 1);
    }
}
