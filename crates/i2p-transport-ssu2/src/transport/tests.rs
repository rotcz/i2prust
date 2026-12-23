#[allow(unused_imports)]
use super::*;

mod confirm_mtu_tests {
    use super::*;

    fn transport() -> SpecUdp {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let (t, _rx) = SpecUdp::new(
            Arc::new(UdpSocket::from_std(sock).unwrap()),
            StaticSecret::from([7u8; 32]),
            [8u8; 32],
            [9u8; 32],
            Vec::new(),
        );
        t
    }

    /// A tunnel cap belonging to IPv6 must not fragment IPv4 SessionConfirmed
    /// datagrams, and therefore the cap is kept separately for each address family.
    #[tokio::test]
    async fn confirm_mtu_is_independent_per_family() {
        let t = transport();
        assert_eq!(t.confirm_mtu_for(false), CONFIRM_MTU_DEFAULT);
        assert_eq!(t.confirm_mtu_for(true), CONFIRM_MTU_DEFAULT);
        t.set_confirm_mtu_pair(1436, 1216);
        assert_eq!(t.confirm_mtu_for(false), 1436);
        assert_eq!(t.confirm_mtu_for(true), 1216);
        // The legacy single-value setter still moves both address families together.
        t.set_confirm_mtu(1300);
        assert_eq!(t.confirm_mtu_for(false), 1300);
        assert_eq!(t.confirm_mtu_for(true), 1300);
    }

    /// Every IPv6 `SessionConfirmed`, whether classic or ML-KEM-768, is capped at
    /// the protocol minimum so that each fragment fits a full 1280-byte IPv6
    /// packet, whereas IPv4 keeps the configured or negotiated ceiling.
    #[test]
    fn ipv6_session_confirmed_stays_at_the_protocol_minimum() {
        assert_eq!(
            session_confirmed_mtu(CONFIRM_MTU_DEFAULT, 1500, true),
            SSU2_MIN_PACKET_SIZE
        );
        assert_eq!(
            session_confirmed_mtu(1436, 1500, true),
            SSU2_MIN_PACKET_SIZE
        );
        assert_eq!(
            session_confirmed_mtu(CONFIRM_MTU_DEFAULT, 1400, true),
            SSU2_MIN_PACKET_SIZE,
            "the negotiated ceiling cannot raise an IPv6 handshake above the minimum"
        );
        assert_eq!(session_confirmed_mtu(CONFIRM_MTU_DEFAULT, 1500, false), 1500);
        assert_eq!(session_confirmed_mtu(1436, 1500, false), 1436);
        assert_eq!(
            session_confirmed_mtu(1200, 1500, false),
            SSU2_MIN_PACKET_SIZE,
            "the handshake never goes below the protocol minimum"
        );
    }
}

mod hole_punch_tests {
    use super::*;

    /// A hole punch carries a small random padding tail of 0..=31 bytes instead of
    /// filling the configured MTU, so the whole IPv4 or IPv6 packet stays far below
    /// the 1280-byte protocol minimum.
    #[test]
    fn hole_punch_payload_uses_a_small_padding_tail() {
        let block = [0xEEu8; 130];
        for (addr, ip_udp) in [
            ("203.0.113.9:2082".parse::<SocketAddr>().unwrap(), 28usize),
            ("[2001:db8::9]:2082".parse::<SocketAddr>().unwrap(), 48usize),
        ] {
            let payload = build_hole_punch_payload(addr, &block, u64::MAX);
            let wire = payload.len() + 32 + ip_udp;
            assert!(
                wire <= crate::wire::SSU2_MIN_PACKET_SIZE,
                "{addr}: hole punch is {wire} bytes"
            );
            assert!(wire < 600, "{addr}: the padding filled the MTU budget");
            let zeros = (u64::MAX as usize) & 0x1F;
            let pad = &payload[payload.len() - (3 + zeros)..];
            assert_eq!(pad[0], BlockType::Padding as u8);
            assert_eq!(u16::from_be_bytes([pad[1], pad[2]]) as usize, zeros);
        }
    }
}

mod mtu_scan_budget_tests {
    use super::*;

    fn transport() -> SpecUdp {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let (t, _rx) = SpecUdp::new(
            Arc::new(UdpSocket::from_std(sock).unwrap()),
            StaticSecret::from([7u8; 32]),
            [8u8; 32],
            [9u8; 32],
            Vec::new(),
        );
        t
    }

    async fn insert_scanning_session(t: &SpecUdp, cid: u64, addr: SocketAddr) {
        let mut s = SpecSession::responder(
            StaticSecret::from([0x11u8; 32]),
            [0x22u8; 32],
            [0x33u8; 32],
            cid,
            StaticSecret::from([0x44u8; 32]),
            None,
        );
        s.test_make_established(addr);
        s.test_force_probe_due();
        let index = t.shard_index(cid);
        let mut g = t.shards[index].lock().await;
        g.registry.insert(cid, s);
        g.addr_of.insert(cid, addr);
        let now_i = Instant::now();
        g.activity.insert(cid, (now_i, now_i));
        g.congestion.entry(cid).or_default();
    }

    /// The MTU-ping budget belongs to the engine as a whole rather than to each
    /// shard, so twenty due sessions spread across all eight shards must still
    /// produce at most four probes in one tick, and four probes at the declared
    /// 1500-byte ceiling come to exactly the 6 kB byte budget.
    #[tokio::test]
    async fn global_mtu_ping_budget_caps_one_tick() {
        let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
            i2p_metrics::DiagGroup::Transport,
        );
        let t = transport();
        let addr: SocketAddr = "127.0.0.1:2082".parse().unwrap();
        let mut by_shard: Vec<Vec<u64>> = vec![Vec::new(); SHARDS];
        let mut id = 1u64;
        while by_shard.iter().map(Vec::len).sum::<usize>() < 20
            || by_shard.iter().any(|ids| ids.is_empty())
        {
            let index = t.shard_index(id);
            if by_shard[index].len() < 3 {
                by_shard[index].push(id);
            }
            id += 1;
        }
        assert_eq!(
            by_shard.iter().filter(|ids| !ids.is_empty()).count(),
            SHARDS,
            "the test needs sessions in every shard"
        );
        for ids in &by_shard {
            for &cid in ids {
                insert_scanning_session(&t, cid, addr).await;
            }
        }
        t.tick().await;
        assert_eq!(
            t.probe_counters().0,
            MAX_MTU_PINGS_PER_TICK as u64,
            "one tick must not exceed the global probe budget"
        );
        assert_eq!(
            MAX_MTU_PINGS_PER_TICK * 1500,
            MAX_MTU_PING_BYTES_PER_TICK,
            "the byte budget matches four full-size probes"
        );
    }

    /// Regression test for the FreeBSD outbound probe storm: once uplink consensus has
    /// been established for a family, idle background sessions that have not yet
    /// carried real outbound traffic (`packets_sent < 2`) no longer burn empty MTU
    /// probes, while active sessions (`packets_sent >= 2`) still probe.
    #[tokio::test]
    async fn idle_sessions_skip_mtu_probing_after_uplink_consensus() {
        let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
            i2p_metrics::DiagGroup::Transport,
        );
        let t = transport();
        for a in [10u8, 20, 30, 40] {
            t.test_observe_uplink_sample(
                false,
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, a, 1, 1)),
                1492,
            );
        }
        assert_eq!(t.probed_uplink(false), Some(1492));

        let addr: SocketAddr = "127.0.0.1:2082".parse().unwrap();
        insert_scanning_session(&t, 101, addr).await;
        insert_scanning_session(&t, 102, addr).await;
        {
            let index = t.shard_index(102);
            let mut g = t.shards[index].lock().await;
            g.registry.by_conn_mut(102).unwrap().packets_sent = 2;
        }

        t.tick().await;
        assert_eq!(
            t.probe_counters().0,
            1,
            "only the active session (packets_sent >= 2) may send an MTU probe"
        );
        assert!(
            t.session_probe_state(101).await.unwrap().0.is_none(),
            "idle session must not be probed after consensus"
        );
        assert!(
            t.session_probe_state(102).await.unwrap().0.is_some(),
            "active session must still be probed"
        );

        // The same stillness holds when 4 or more subnets prove the full `base_mtu`
        // (`probed_uplink == None`, as on a GCP `ens3` interface where
        // `local4 = 1460 == base_mtu`).
        let t_base = transport();
        t_base.set_mtu(1460, 1460);
        for a in [10u8, 20, 30, 40] {
            t_base.test_observe_uplink_sample(
                false,
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(198, a, 1, 1)),
                1460,
            );
        }
        assert_eq!(t_base.probed_uplink(false), None);
        insert_scanning_session(&t_base, 201, addr).await;
        t_base.tick().await;
        assert_eq!(
            t_base.probe_counters().0,
            0,
            "idle session must not be probed once full base_mtu consensus exists"
        );
    }

    /// A session holding real messages in its queue yields its probe slot, and once
    /// that queue is drained the scan resumes.
    #[tokio::test]
    async fn queued_traffic_holds_the_mtu_scan() {
        let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
            i2p_metrics::DiagGroup::Transport,
        );
        let t = transport();
        let addr: SocketAddr = "127.0.0.1:2082".parse().unwrap();
        let cid = 7u64;
        insert_scanning_session(&t, cid, addr).await;
        t.inject_send_queue(cid, 1, 100).await;
        t.tick().await;
        assert_eq!(t.probe_counters().0, 0, "queued data goes first");
        assert_eq!(
            t.session_probe_state(cid).await.map(|s| s.0),
            Some(None),
            "no probe was put in flight"
        );

        t.tick().await;
        assert_eq!(t.probe_counters().0, 1, "an idle session scans again");
    }
}

mod uplink_consensus_tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn transport() -> SpecUdp {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let (t, _rx) = SpecUdp::new(
            Arc::new(UdpSocket::from_std(sock).unwrap()),
            StaticSecret::from([7u8; 32]),
            [8u8; 32],
            [9u8; 32],
            Vec::new(),
        );
        t
    }

    fn session(cid: u64, addr: SocketAddr, path_mtu: usize) -> SpecSession {
        let mut s = SpecSession::responder(
            StaticSecret::from([0x11u8; 32]),
            [0x22u8; 32],
            [0x33u8; 32],
            cid,
            StaticSecret::from([0x44u8; 32]),
            None,
        );
        s.test_make_established(addr);
        s.set_path_mtu(path_mtu);
        s
    }

    /// Drives the binary scan to its end at `ceiling`, leaving the proven floor pending
    /// for `note_scan_sample`.
    fn prove_scan(s: &mut SpecSession, ceiling: usize) {
        s.test_force_probe_due();
        s.test_note_probe_sent(1, ceiling);
        assert_eq!(s.probe_acked(1, monotonic_ms()), Some(ceiling));
    }

    fn four_witnesses(t: &SpecUdp, mtu: usize) {
        let now = monotonic_ms();
        for subnet in 0..4u8 {
            let peer = IpAddr::V4(Ipv4Addr::new(10, subnet, 0, 1));
            t.observe_uplink_sample(false, peer, mtu, now);
        }
        assert_eq!(t.probed_uplink(false), Some(mtu));
    }

    /// A session already capped by consensus must not feed its capped floor back
    /// into the window and refresh the witness that capped it, whereas a result
    /// *above* the ceiling is genuine growth and always counts.
    #[tokio::test]
    async fn capped_sessions_do_not_self_extend_uplink_consensus() {
        let t = transport();
        let addr: SocketAddr = "127.0.0.1:2082".parse().unwrap();
        four_witnesses(&t, 1420);
        assert_eq!(t.uplink_peek(false, monotonic_ms()).1, 4);

        // A session created at the consensus ceiling scans no farther than that
        // ceiling.
        let mut capped = session(1, addr, 1420);
        assert!(!t.session_scans_full_base(&capped));
        prove_scan(&mut capped, 1420);
        t.note_scan_sample(&mut capped);
        assert_eq!(
            t.uplink_peek(false, monotonic_ms()).1,
            4,
            "a capped session must not refresh the witness that capped it"
        );
        assert_eq!(t.probed_uplink(false), Some(1420));

        // A session that proves more than the ceiling raises it, even though its own
        // path lies below the configured base.
        let mut better = session(2, addr, 1492);
        prove_scan(&mut better, 1492);
        t.note_scan_sample(&mut better);
        assert_eq!(t.probed_uplink(false), Some(1492), "positive growth counts");
        assert_eq!(t.uplink_peek(false, monotonic_ms()).1, 5);

        // A result that reaches the configured base removes the cap entirely.
        let mut full = session(3, addr, 1500);
        prove_scan(&mut full, 1500);
        t.note_scan_sample(&mut full);
        assert_eq!(t.probed_uplink(false), None, "base size lifts the ceiling");
    }

    /// The full-range ticket is claimed only when a session goes live, so repeated
    /// dials, or a handshake that never completes, do not burn it, and only one
    /// session per interval may re-probe the base.
    #[tokio::test]
    async fn failed_handshake_does_not_burn_the_uplink_full_scan_ticket() {
        let t = transport();
        let addr: SocketAddr = "127.0.0.1:2082".parse().unwrap();
        four_witnesses(&t, 1420);
        // Five dials in a row each start capped and spend nothing from the ticket.
        for _ in 0..5 {
            assert_eq!(t.test_new_session_mtu(false), 1420);
        }
        // The first session that actually establishes claims the ticket, and later
        // `apply_session_mtu_cap` calls along the tick and send paths must not clamp it
        // back to 1420 before its scan is finished.
        let mut first = session(1, addr, 1420);
        t.note_established(&mut first, monotonic_ms());
        t.apply_session_mtu_cap(&mut first);
        assert_eq!(first.path_mtu(), 1500, "the ticket survives live cap sync");
        assert!(first.has_reprobe_ticket());
        assert!(first.is_full_base_scan());
        // The next session waits out the re-probe interval.
        let mut second = session(2, addr, 1420);
        t.note_established(&mut second, monotonic_ms());
        t.apply_session_mtu_cap(&mut second);
        assert_eq!(second.path_mtu(), 1420);
        assert!(!second.is_full_base_scan());

        // When the ticketed session proves the base MTU, the cap lifts and the one-shot
        // ticket is spent.
        prove_scan(&mut first, 1500);
        t.note_scan_sample(&mut first);
        assert!(!first.has_reprobe_ticket());
        assert_eq!(t.probed_uplink(false), None);
    }

    /// A full-base scan narrowed mid-scan by a local `EMSGSIZE` still reports its
    /// proven floor, even when it is stepping down an existing consensus, whereas a
    /// session pre-capped by the per-peer PMTU cache before its scan was armed
    /// never pollutes an empty consensus window.
    #[tokio::test]
    async fn mid_scan_emsgsize_counts_as_full_scan_while_precached_cap_is_ignored() {
        let t = transport();
        // Pre-capped before the scan is armed (`probed_uplink` is still `None`), the
        // session must not enter the uplink window through `grows`.
        let mut precapped = session(1, "10.99.0.1:2082".parse().unwrap(), 1500);
        precapped.cap_ceiling(1360);
        prove_scan(&mut precapped, 1360);
        t.note_scan_sample(&mut precapped);
        assert_eq!(
            t.uplink_peek(false, monotonic_ms()),
            (None, 0),
            "a pre-cached peer ceiling is not a full-base uplink scan"
        );

        // Starting from an existing 1480 consensus, the estimate then shrinks to 1420
        // by way of mid-scan local `EMSGSIZE` on four full-base sessions.
        four_witnesses(&t, 1480);
        for subnet in 0..4u8 {
            let addr: SocketAddr = format!("10.{subnet}.0.1:2082").parse().unwrap();
            let mut s = session(10 + u64::from(subnet), addr, 1500);
            s.set_reprobe_ticket(true);
            s.test_force_probe_due();
            s.test_note_probe_sent(1, 1500);
            s.probe_refused(1, monotonic_ms());
            s.cap_ceiling(1499);
            s.test_note_probe_sent(2, 1440);
            s.probe_refused(2, monotonic_ms());
            s.cap_ceiling(1439);
            // The remaining binary steps are driven down to 1420.
            while let Some(step) = s.test_scan_target() {
                let pkt = 10 + step as u32;
                s.test_note_probe_sent(pkt, step);
                if step <= 1420 {
                    s.probe_acked(pkt, monotonic_ms());
                } else {
                    s.probe_refused(pkt, monotonic_ms());
                    s.cap_ceiling(step - 1);
                }
            }
            t.note_scan_sample(&mut s);
        }
        assert_eq!(
            t.probed_uplink(false),
            Some(1420),
            "full-base scans narrowed by local EMSGSIZE step the consensus down"
        );
    }

    /// Without Don't Fragment the kernel may fragment a large datagram itself, and
    /// an ACK then proves nothing about our own unfragmented uplink.
    #[tokio::test]
    async fn df_disabled_scans_never_cap_the_uplink_consensus() {
        let t = transport();
        // The session fills the configured base, so its scan may feed the consensus as
        // soon as DF is enabled again.
        t.set_mtu(1492, 1500);
        let addr: SocketAddr = "127.0.0.1:2082".parse().unwrap();
        let mut s = session(1, addr, 1492);
        prove_scan(&mut s, 1492);
        t.df_v4.store(false, Ordering::Relaxed);
        t.note_scan_sample(&mut s);
        assert_eq!(
            t.uplink_peek(false, monotonic_ms()),
            (None, 0),
            "a possibly fragmented datagram is no proof"
        );

        let mut s = session(2, addr, 1492);
        prove_scan(&mut s, 1492);
        t.df_v4.store(true, Ordering::Relaxed);
        t.note_scan_sample(&mut s);
        assert_eq!(t.uplink_peek(false, monotonic_ms()).1, 1);
    }
}

mod pmtu_cache_tests {
    use super::*;

    /// The peer PMTU cache hands back the confirmed value and any proven ceiling,
    /// forgets them once the TTL has passed, and never outgrows its bound.
    #[test]
    fn pmtu_cache_reuses_mtu_and_evicts_expired() {
        let mut cache = PmtuCache::default();
        let now = Instant::now();
        let peer: std::net::IpAddr = "203.0.113.5".parse().unwrap();
        cache.insert(peer, 1420, None, now);
        let entry = cache.get(&peer, now).expect("fresh entry");
        assert_eq!(entry.data_mtu, 1420);
        assert_eq!(entry.ceiling_cap, None);
        assert_eq!(cache.stats(now), (1, 1420, 1420));

        // Expired entries are neither handed out nor counted in the cache tally.
        let later = now + PMTU_CACHE_TTL + Duration::from_secs(1);
        assert!(cache.get(&peer, later).is_none());
        assert_eq!(cache.stats(later), (0, 0, 0));
        cache.prune(later);
        assert_eq!(cache.len(), 0);

        // A blackhole entry carries the proven ceiling forward for the next session.
        cache.insert(peer, 1344, Some(1344), later);
        let entry = cache.get(&peer, later).expect("fresh entry");
        assert_eq!((entry.data_mtu, entry.ceiling_cap), (1344, Some(1344)));

        // Capacity is fixed: inserting past the bound evicts an entry rather than
        // growing the cache, and increasing timestamps make the earlier entry
        // unambiguously the oldest.
        for i in 0..(PMTU_CACHE_CAPACITY + 64) {
            let ip: std::net::IpAddr = format!("10.{}.{}.1", (i / 250) % 250, i % 250)
                .parse()
                .unwrap();
            let at = later + Duration::from_millis(i as u64 + 1);
            cache.insert(ip, 1280, None, at);
        }
        assert_eq!(cache.len(), PMTU_CACHE_CAPACITY);
        assert!(cache.get(&peer, later).is_none(), "the oldest entry made room");
    }

    /// Closing a session that brought no evidence of its own must leave a
    /// previously proven ceiling intact in the cache.
    #[test]
    fn pmtu_cache_never_erases_a_proven_ceiling() {
        let mut cache = PmtuCache::default();
        let now = Instant::now();
        let peer: std::net::IpAddr = "203.0.113.7".parse().unwrap();
        cache.insert(peer, 1376, Some(1439), now);
        // A later session appears with a larger working MTU but no proof of its own.
        cache.insert(peer, 1420, None, now);
        let entry = cache.get(&peer, now).expect("fresh entry");
        assert_eq!(entry.ceiling_cap, Some(1439));
        assert_eq!(entry.data_mtu, 1420);

        // When two proofs meet, the tighter one is kept.
        cache.insert(peer, 1400, Some(1440), now);
        assert_eq!(cache.get(&peer, now).unwrap().ceiling_cap, Some(1439));

        // Only a fresh entry, once the old proof has expired, may raise the ceiling.
        let later = now + PMTU_CACHE_TTL + Duration::from_secs(1);
        cache.insert(peer, 1400, Some(1500), later);
        assert_eq!(cache.get(&peer, later).unwrap().ceiling_cap, Some(1500));
    }
}

mod rto_mtu_tests {
    use super::*;
    use i2p_i2np::msg::I2npMessageType;

    fn session() -> SpecSession {
        let mut s = SpecSession::responder(
            StaticSecret::from([0x11; 32]),
            [0x22; 32],
            [0x33; 32],
            1,
            StaticSecret::from([0x44; 32]),
            None,
        );
        s.set_peer_addr("127.0.0.1:8080".parse().unwrap());
        s.set_path_mtu(1500);
        s.packets_sent = 10;
        s.test_set_data_mtu(1500);
        s
    }

    /// One tracked datagram in the exact form `send_blocks_flags` stores it: the padded
    /// plaintext together with the original content blocks.
    fn unacked_for(s: &mut SpecSession, msg_id: u32, payload_len: usize) -> UnackedData {
        let frame = I2npMessage {
            msg_type: I2npMessageType::DatabaseStore,
            payload: vec![0x5A; payload_len],
        }
        .encode_ntcp2(msg_id, 0x6AA3_DD9F);
        let content = i2np_block(&frame);
        let max_payload = s.max_payload;
        let mut blocks = content.clone();
        let slack = max_payload.saturating_sub(
            s.header_overhead_for_budget(max_payload) + blocks.len(),
        );
        // A deterministic 31-byte padding tail, the maximum the padding rule allows.
        if let Some(pad) = padding_block_min(slack, 31) {
            blocks.extend_from_slice(&pad);
        } else if let Some(pad) = padding_block(slack) {
            blocks.extend_from_slice(&pad);
        }
        let payload = s.build_payload_with_ack_bounded(1_000, &blocks, max_payload);
        let len = payload.len();
        UnackedData {
            payload,
            content_blocks: content,
            pkts: vec![UnackedPkt { num: 7, len }],
            last_sent: Instant::now(),
            attempts: 0,
            session_gen: s.generation(),
            stuck_since: None,
        }
    }

    /// A stored padded datagram that still fits is resent verbatim, while once the
    /// path shrinks the padding is dropped first.
    #[test]
    fn rto_blackhole_strips_padding_and_refragments_oversized_i2np() {
        let mut s = session();
        // With 1190 payload bytes, 1210 bytes including the header fit the 1280-MTU
        // budget, but the padded datagram of 1244 bytes does not.
        let small = unacked_for(&mut s, 0x1234_5678, 1190);
        assert_eq!(plan_rto_retransmit(&mut s, &small), RtoAction::Verbatim);
        assert!(
            small.payload.len() > 1220,
            "the stored datagram carries padding ({} bytes)",
            small.payload.len()
        );

        // The path shrinks: the padded datagram no longer fits while the bare message
        // still does, so the padding must be dropped.
        s.test_set_data_mtu(SSU2_MIN_PACKET_SIZE);
        match plan_rto_retransmit(&mut s, &small) {
            RtoAction::Rebuilt(payload) => {
                assert!(small.payload.len() > payload.len(), "padding was dropped");
                assert!(s.datagram_size(payload.len()) <= s.data_mtu);
                assert!(
                    payload.ends_with(&small.content_blocks),
                    "the Ack header precedes the unchanged content blocks"
                );
            }
            other => panic!("expected a stripped rebuild, got {other:?}"),
        }

        // A message larger than the shrunken MTU cannot be sent again whole: it must
        // return as a re-fragmentation request carrying the peer-visible msgID, never
        // as an oversized datagram.
        let big = unacked_for(&mut s, 0x0BAD_F00D, 1300);
        match plan_rto_retransmit(&mut s, &big) {
            RtoAction::Refragment(frames) => {
                assert_eq!(frames.len(), 1);
                assert_eq!(frames[0].0, 0x0BAD_F00D, "the peer-visible msgID");
            }
            other => panic!("expected a re-fragmentation request, got {other:?}"),
        }

        // Content that is not a single I2NP block and no longer fits cannot be
        // re-fragmented, so it is skipped rather than allowed to violate the MTU.
        let odd = UnackedData {
            payload: vec![0xEE; s.max_payload + 1],
            content_blocks: vec![0xEE; 1400],
            pkts: vec![UnackedPkt {
                num: 9,
                len: s.max_payload + 1,
            }],
            last_sent: Instant::now(),
            attempts: 0,
            session_gen: s.generation(),
            stuck_since: None,
        };
        assert_eq!(plan_rto_retransmit(&mut s, &odd), RtoAction::Skip);
    }

    /// A `HolePunch` carries an extra 16-byte headerX, so its plaintext budget must
    /// be one headerX tighter than that of a Data packet, and the serialized
    /// datagram must stay within the 1280-byte minimum for both address families.
    #[test]
    fn out_of_session_hole_punch_stays_within_the_protocol_minimum() {
        let block = [0x5Au8; 64];
        for (target, ip_udp) in [
            ("127.0.0.1:2082".parse::<SocketAddr>().unwrap(), 28usize),
            ("[2001:db8::1]:2082".parse::<SocketAddr>().unwrap(), 48),
        ] {
            let payload = build_hole_punch_payload(target, &block, u64::MAX);
            let wire = payload.len()
                + crate::wire::SSU2_DATA_OVERHEAD
                + crate::wire::SSU2_HEADERX_SIZE
                + ip_udp;
            assert!(
                wire <= crate::wire::SSU2_MIN_PACKET_SIZE,
                "{target}: a hole punch is {wire} bytes on the wire"
            );
            // The padding remains a small tail and never fills the budget.
            assert!(
                wire < 400,
                "{target}: the padding must not fill the budget ({wire} bytes)"
            );
        }
    }

    /// A confirmed `PathChallenge` moves the session to another endpoint.
    /// Everything learned about the old route, namely the in-flight probe, the
    /// route cap, the blackhole flag and the re-arm timer, is dropped, the working
    /// MTU restarts at the protocol minimum, and the new family's ceiling decides
    /// the payload budget.
    #[test]
    fn a_confirmed_migration_drops_the_old_path_facts_and_refollows_the_family() {
        let mut s = session();
        s.set_path_mtu(1500);
        s.test_note_probe_sent(7, 1408);
        s.note_path_shrink();
        // The old path's handshake datagram proved a lower bound.
        s.note_handshake_mtu(1400, None);
        assert!(s.inflight_probe().is_some());
        assert!(s.was_mtu_blackholed());
        assert_eq!(
            s.inbound_mtu_hint(),
            Some(1428),
            "the inbound hint is informational"
        );
        assert_eq!(s.proven_out_mtu(), SSU2_MIN_PACKET_SIZE);
        let v4_payload = s.max_payload;
        assert_eq!(v4_payload, crate::wire::data_payload_for_mtu(1500, false));

        // The peer now rebinds to an endpoint that is native IPv6.
        s.set_peer_addr("[2001:db8::9]:29181".parse().unwrap());
        s.note_path_migrated(true);
        assert!(s.inflight_probe().is_none(), "the old probe is gone");
        assert!(
            !s.was_mtu_blackholed(),
            "the old shrink says nothing about the new route"
        );
        assert_eq!(s.inbound_mtu_hint(), None, "the old path hint is dropped");
        assert_eq!(s.next_probe_ms(), 0, "probing is re-armed for the path");
        let v6_payload = s.max_payload;
        assert_eq!(
            s.data_mtu,
            SSU2_MIN_PACKET_SIZE,
            "the new path starts at the protocol minimum, not the old route's size"
        );
        assert_eq!(
            v6_payload,
            crate::wire::data_payload_for_mtu(SSU2_MIN_PACKET_SIZE, true)
        );
        assert!(
            v6_payload < v4_payload,
            "the IPv6 header costs 20 more bytes"
        );
        // In both address families the ceiling counts the full IP packet.
        assert_eq!(s.large_mtu, 1500);
    }

    /// A *positive* ACK lowers the working MTU while the smoothed retransmission
    /// ratio is still high. The console counters used to miss precisely this
    /// transition, since only the RTO and `EMSGSIZE` paths counted a decrease, so a
    /// shrinking session could show `decreases = 0`; every adjustment site now
    /// reports its true before and after pair through one helper.
    #[test]
    fn a_positive_ack_can_lower_the_mtu_on_a_lossy_path() {
        let mut s = session();
        s.set_path_mtu(1500);
        s.packets_sent = 10;
        s.test_set_data_mtu(1408);
        // Three RTO-style failures lift the loss EWMA above the ramp threshold.
        for _ in 0..3 {
            s.adjust_mtu(1408, false);
            s.test_set_data_mtu(1408);
        }
        let before = s.data_mtu;
        assert_eq!(before, 1408);
        s.adjust_mtu(1400, true);
        assert!(
            s.data_mtu < before,
            "a lossy path must shed one step even on a positive ACK ({} -> {})",
            before,
            s.data_mtu
        );
    }

    /// A `FirstFragment`-shaped content block (type 5) is not a whole I2NP message and
    /// must not be re-fragmented, and coalesced datagrams yield every message they
    /// carry.
    #[test]
    fn i2np_message_frames_only_match_whole_messages() {
        let frame = I2npMessage {
            msg_type: I2npMessageType::DataMessage,
            payload: vec![0u8; 10],
        }
        .encode_ntcp2(0xABCD_1234, 0);
        let block = i2np_block(&frame);
        let frames = i2np_message_frames(&block).expect("one message");
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].0, 0xABCD_1234);
        assert_eq!(frames[0].1, frame);
        // Two coalesced messages are both recovered from the one datagram.
        let frame2 = I2npMessage {
            msg_type: I2npMessageType::DataMessage,
            payload: vec![0u8; 4],
        }
        .encode_ntcp2(0x0000_0002, 0);
        let mut two = block.clone();
        two.extend_from_slice(&i2np_block(&frame2));
        let frames = i2np_message_frames(&two).expect("two messages");
        assert_eq!(frames.len(), 2);
        assert_eq!(frames[1].0, 2);
        // A fragment block alone is not a whole message.
        assert_eq!(
            i2np_message_frames(&[BlockType::FirstFragment as u8, 0, 4, 1, 2, 3, 4]),
            None
        );
        assert_eq!(i2np_message_frames(&[]), None);
        // The length field must cover the entire payload.
        let mut truncated = block.clone();
        truncated.pop();
        assert_eq!(i2np_message_frames(&truncated), None);
    }
}

mod ack_resolution_tests {
    use super::*;

    fn entry(pkts: &[(u32, usize)], attempts: u8, age: Duration) -> UnackedData {
        UnackedData {
            payload: vec![0u8; pkts.first().map(|p| p.1).unwrap_or(0)],
            content_blocks: Vec::new(),
            pkts: pkts
                .iter()
                .map(|(num, len)| UnackedPkt { num: *num, len: *len })
                .collect(),
            last_sent: Instant::now() - age,
            attempts,
            session_gen: 1,
            stuck_since: None,
        }
    }

    fn acks(nums: &[u32]) -> Vec<AckRange> {
        nums.iter()
            .map(|&n| AckRange { low: n, high: n })
            .collect()
    }

    fn table(seq: u64, data: UnackedData) -> Unacked {
        let mut t = Unacked::default();
        t.insert(seq, data);
        t
    }

    /// The ACK of the original and the ACK of a resend release the same entry, in
    /// either order and only once, so a duplicate or reordered ACK for the other
    /// incarnation finds nothing left to release.
    #[test]
    fn either_incarnation_ack_releases_the_entry_exactly_once() {
        for first in [11u32, 12] {
            let mut map = table(
                1u64,
                entry(&[(11, 900), (12, 880)], 1, Duration::from_millis(50)),
            );
            let res = map.resolve(&acks(&[first]), Instant::now());
            assert_eq!(res.released, 1, "acked incarnation {first}");
            assert_eq!(
                res.max_acked_len,
                if first == 11 { 900 } else { 880 },
                "the acked incarnation's own payload length is credited"
            );
            assert!(map.is_empty(), "the entry is released");
            let other = if first == 11 { 12 } else { 11 };
            let again = map.resolve(&acks(&[other]), Instant::now());
            assert_eq!(again.released, 0, "an entry is released only once");
        }
    }

    /// Neither the MTU ramp nor the RTT estimate may use a sample that the
    /// retransmission has made ambiguous.
    #[test]
    fn resends_skip_the_rtt_sample_but_still_release_the_entry() {
        let mut map = table(
            1u64,
            entry(&[(11, 900), (12, 880)], 1, Duration::from_millis(50)),
        );
        let res = map.resolve(&acks(&[12]), Instant::now());
        assert_eq!(res.released, 1);
        assert!(
            res.rtt_age.is_none(),
            "a resent entry yields no unambiguous RTT sample"
        );

        // A single incarnation that was never resent does provide a usable sample.
        let mut map = table(1u64, entry(&[(21, 900)], 0, Duration::from_millis(40)));
        let res = map.resolve(&acks(&[21]), Instant::now());
        assert_eq!(res.released, 1);
        let age = res.rtt_age.expect("clean sample");
        assert!(age >= Duration::from_millis(40), "age {age:?}");
    }

    /// ACKs naming numbers this entry never used leave it in flight.
    #[test]
    fn unrelated_acks_release_nothing() {
        let mut map = table(1u64, entry(&[(31, 900)], 0, Duration::from_millis(10)));
        map.insert(2u64, entry(&[(41, 900)], 0, Duration::from_millis(10)));
        let res = map.resolve(&acks(&[99]), Instant::now());
        assert_eq!(res.released, 0);
        assert_eq!(res.max_acked_len, 0);
        assert_eq!(map.len(), 2);
        // A mixed set releases only those entries it names.
        let res = map.resolve(&acks(&[41, 99]), Instant::now());
        assert_eq!(res.released, 1);
        assert_eq!(res.max_acked_len, 900);
        assert_eq!(map.len(), 1);
    }
}

mod wire_header_tests {
    use super::*;

    /// The millisecond expiration carried by the API must survive conversion to the
    /// wire's seconds, an unset expiration falls back to the 10 s default, and a
    /// sub-second remainder rounds forward rather than producing a header that has
    /// already expired.
    #[test]
    fn wire_expiration_matches_the_sender() {
        let now_ms = 1_700_000_000_123u64;
        let now_secs = (now_ms / 1000) as u32;
        // Both an unset expiration and one already past yield a usable deadline in the
        // future.
        assert_eq!(wire_expiration(0, now_ms), now_secs + 10);
        assert_eq!(wire_expiration(now_ms - 5_000, now_ms), now_secs + 1);
        // Truncation to whole seconds still leaves a real deadline no shorter than the
        // next second.
        assert_eq!(
            wire_expiration(now_ms + 60_000, now_ms),
            now_secs + 60
        );
        assert_eq!(wire_expiration(now_ms + 50, now_ms), now_secs + 1);
    }
}

mod congestion_tests {
    use super::*;

    /// The RTO follows RFC 6298, taking `srtt + max(G, 4*rttvar)` and clamping it
    /// so that a jittery path is not retransmitted prematurely.
    #[test]
    fn rto_includes_the_rtt_variance() {
        let mut c = Congestion::default();
        assert_eq!(c.rto_ms, SSU2_INITIAL_RTO_MS);
        // From the first sample, rttvar = rtt / 2, giving 100 + 4 * 50 = 300 ms.
        c.sample_rtt(100.0);
        assert_eq!(c.rtt_ms, Some(100.0));
        assert_eq!(c.rttvar_ms, 50.0);
        assert_eq!(c.rto_ms, 300);
        // A second sample, larger than the first, raises both the mean and the
        // variance.
        c.sample_rtt(200.0);
        assert_eq!(c.rtt_ms, Some(112.5));
        assert_eq!(c.rttvar_ms, 62.5);
        assert_eq!(c.rto_ms, 362);
        // On loopback the floor of 100 ms prevails over the tiny variance.
        let mut fast = Congestion::default();
        fast.sample_rtt(0.2);
        assert_eq!(fast.rto_ms, SSU2_MIN_RTO_MS);
        // A huge sample, however extreme, still respects the ceiling.
        let mut slow = Congestion::default();
        slow.sample_rtt(10_000.0);
        assert_eq!(slow.rto_ms, SSU2_MAX_RTO_MS);
    }

    /// The window grows slowly below `ssthresh` and linearly above it, while a loss
    /// halves the window and enters congestion avoidance.
    #[test]
    fn window_is_slow_start_then_congestion_avoidance() {
        let mut c = Congestion {
            window: 32,
            ssthresh: 64,
            ..Congestion::default()
        };
        c.grow_window(8);
        assert_eq!(c.window, 40, "slow start grows by the acked count");
        c.window = 64;
        c.grow_window(8);
        assert_eq!(c.window, 65, "congestion avoidance is linear");
        c.window = 200;
        c.on_loss();
        assert_eq!(c.window, 100);
        assert_eq!(c.ssthresh, 100);
        c.window = SSU2_MIN_WINDOW_SIZE;
        c.grow_window(50);
        assert_eq!(c.window, SSU2_MIN_WINDOW_SIZE + 50, "below ssthresh: slow start");
        c.window = SSU2_MAX_WINDOW_SIZE;
        c.grow_window(100);
        assert_eq!(c.window, SSU2_MAX_WINDOW_SIZE, "the window is capped");
    }

    /// The handshake repeat schedule follows spec section 3.5, with 1.25, 2.5 and 5
    /// s for the initiator and 1, 2 and 4 s for the responder, and it keeps the
    /// last interval for all later attempts.
    #[test]
    fn handshake_retry_schedule_matches_the_spec() {
        assert_eq!(handshake_retry_delay(false, 0), Duration::from_millis(1250));
        assert_eq!(handshake_retry_delay(false, 1), Duration::from_millis(2500));
        assert_eq!(handshake_retry_delay(false, 2), Duration::from_millis(5000));
        assert_eq!(handshake_retry_delay(false, 9), Duration::from_millis(5000));
        assert_eq!(handshake_retry_delay(true, 0), Duration::from_millis(1000));
        assert_eq!(handshake_retry_delay(true, 1), Duration::from_millis(2000));
        assert_eq!(handshake_retry_delay(true, 2), Duration::from_millis(4000));
        assert_eq!(handshake_retry_delay(true, 7), Duration::from_millis(4000));
    }
}

mod padding_tests {
    use super::*;

    #[test]
    fn padding_block_respects_slack_and_i2pd_bounds() {
        // When too little room remains, no padding block is added at all.
        assert!(padding_block(0).is_none());
        assert!(padding_block(2).is_none());
        // With room to spare, a well-formed Padding block is returned that fits and
        // caps at 31 bytes.
        for slack in [3usize, 8, 16, 31, 34, 64] {
            let p = padding_block(slack).expect("slack >= 3 yields padding");
            assert!(p.len() <= slack, "padding must fit in {slack} bytes");
            assert_eq!(p[0], BlockType::Padding as u8);
            let size = u16::from_be_bytes([p[1], p[2]]) as usize;
            assert_eq!(p.len(), 3 + size);
            assert!(size <= 31, "i2pd caps padding at 31 bytes");
        }
    }
}

mod addr_tests {
    use super::*;

    /// Ingress from a v4-mapped address is normalized to plain IPv4, for the connection
    /// maps and the published-host checks compare against network database RouterInfos.
    #[test]
    fn canonical_addr_maps_v4_mapped() {
        let mapped: SocketAddr = "[::ffff:1.2.3.4]:9".parse().unwrap();
        assert_eq!(canonical_addr(mapped), "1.2.3.4:9".parse().unwrap());
        let v6: SocketAddr = "[::1]:9".parse().unwrap();
        assert_eq!(canonical_addr(v6), v6);
    }

    /// Windows dual-stack sockets reject plain IPv4 destinations (`WSAEINVAL` 10022,
    /// while 10014 is `WSAEFAULT`), so such destinations must be sent in v4-mapped
    /// form, whereas IPv4 sockets keep plain addresses.
    #[tokio::test]
    async fn udp_dest_maps_v4_on_v6_socket() {
        let v6sock = UdpSocket::bind("[::1]:0").await.unwrap();
        let v4: SocketAddr = "1.2.3.4:5555".parse().unwrap();
        let mapped = udp_dest(&v6sock, v4);
        assert!(mapped.is_ipv6(), "v4 dest on v6 socket must map: {mapped}");
        assert_eq!(mapped.port(), 5555);

        let v4sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        assert_eq!(udp_dest(&v4sock, v4), v4);
        let v6dest: SocketAddr = "[::1]:7".parse().unwrap();
        assert_eq!(udp_dest(&v6sock, v6dest), v6dest);
    }

    /// Reproduces the production bind path: a socket2 dual-stack IPv6 socket sending to
    /// a v4-mapped destination must not fail with `WSAEADDRNOTAVAIL` (10049), as the
    /// .NET dual-mode equivalent already works.
    #[tokio::test]
    async fn dual_stack_socket_sends_to_v4_mapped() {
        use socket2::{Domain, Protocol, Socket, Type};
        let socket = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        socket.set_only_v6(false).unwrap();
        // The platform split is the same as in `bind_udp_raw`.
        #[cfg(unix)]
        socket.set_reuse_address(true).unwrap();
        let addr: std::net::SocketAddr = "[::]:0".parse().unwrap();
        socket.bind(&addr.into()).unwrap();
        socket.set_nonblocking(true).unwrap();
        let sock = UdpSocket::from_std(socket.into()).unwrap();

        let dest: SocketAddr = "[::ffff:8.8.8.8]:53".parse().unwrap();
        let r = sock.send_to(&[1u8, 2, 3], dest).await;
        assert!(r.is_ok(), "dual-stack mapped send failed: {:?}", r.err());
    }

    fn spec_over(sock: UdpSocket) -> SpecUdp {
        let (spec, _rx) = SpecUdp::new(
            Arc::new(sock),
            StaticSecret::from([7u8; 32]),
            [8u8; 32],
            [9u8; 32],
            Vec::new(),
        );
        spec
    }

    /// Dial family gating follows the actual socket, so an IPv6-only socket
    /// (`[::1]` with `IPV6_V6ONLY=1`) must reject IPv4 through
    /// `supports_family(false)`, while a dual-stack wildcard accepts both families.
    #[tokio::test]
    async fn supports_family_rejects_ipv4_on_ipv6_only_socket() {
        use socket2::{Domain, Protocol, Socket, Type};

        let v4sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let v4 = spec_over(v4sock);
        assert!(v4.supports_family(false), "IPv4 socket carries IPv4");
        assert!(!v4.supports_family(true), "IPv4 socket cannot carry IPv6");

        let v6_only = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        v6_only.set_only_v6(true).unwrap();
        let loopback6: std::net::SocketAddr = "[::1]:0".parse().unwrap();
        v6_only.bind(&loopback6.into()).unwrap();
        v6_only.set_nonblocking(true).unwrap();
        let v6sock = UdpSocket::from_std(v6_only.into()).unwrap();
        let v6 = spec_over(v6sock);
        assert!(v6.supports_family(true), "IPv6 socket carries IPv6");
        assert!(
            !v6.supports_family(false),
            "IPv6-only socket must reject IPv4"
        );

        let dual = Socket::new(Domain::IPV6, Type::DGRAM, Some(Protocol::UDP)).unwrap();
        dual.set_only_v6(false).unwrap();
        #[cfg(unix)]
        dual.set_reuse_address(true).unwrap();
        let wildcard: std::net::SocketAddr = "[::]:0".parse().unwrap();
        dual.bind(&wildcard.into()).unwrap();
        dual.set_nonblocking(true).unwrap();
        let dualsock = UdpSocket::from_std(dual.into()).unwrap();
        let both = spec_over(dualsock);
        assert!(both.supports_family(false), "dual-stack carries IPv4");
        assert!(both.supports_family(true), "dual-stack carries IPv6");
    }
}

mod send_queue_tests {
    use super::*;
    use i2p_i2np::msg::I2npMessageType;

    fn transport() -> SpecUdp {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let (t, _rx) = SpecUdp::new(
            Arc::new(UdpSocket::from_std(sock).unwrap()),
            StaticSecret::from([7u8; 32]),
            [8u8; 32],
            [9u8; 32],
            Vec::new(),
        );
        t
    }

    fn msg(byte: u8) -> I2npMessage {
        I2npMessage {
            msg_type: I2npMessageType::DataMessage,
            payload: vec![byte; 32],
        }
    }

    fn queued(byte: u8) -> QueuedI2np {
        queued_len(byte, 32, epoch_ms())
    }

    fn queued_len(byte: u8, len: usize, queued_ms: u64) -> QueuedI2np {
        QueuedI2np {
            msg: I2npMessage {
                msg_type: I2npMessageType::DataMessage,
                payload: vec![byte; len],
            },
            header: None,
            queued_ms,
        }
    }

    /// The queue maintains its byte total as items move, so `SendBacklog::publish`
    /// is O(1) and cannot drift from the queue it describes.
    #[test]
    fn send_queue_bytes_follow_every_push_and_pop() {
        let mut q = SendQueue::default();
        assert_eq!((q.len(), q.bytes), (0, 0));
        q.push_back(queued(1));
        q.push_front(queued(2));
        assert_eq!((q.len(), q.bytes), (2, 64), "32 bytes each");
        assert_eq!(q.pop_front().map(|m| m.msg.payload[0]), Some(2));
        assert_eq!((q.len(), q.bytes), (1, 32));
        assert_eq!(q.pop_back().map(|m| m.msg.payload[0]), Some(1));
        assert_eq!((q.len(), q.bytes), (0, 0));
        assert!(q.pop_front().is_none());
        assert_eq!(q.bytes, 0, "an empty queue owes no bytes");
    }

    /// The cached minimum timestamp must remain exact across pushes, pops,
    /// non-monotonic returned batches and a full drain.
    #[test]
    fn send_queue_min_stamp_tracks_non_monotonic_operations() {
        let mut q = SendQueue::default();
        assert_eq!(q.oldest_queued_ms(), None);

        q.push_back(queued_len(1, 4, 100));
        q.push_back(queued_len(2, 5, 200));
        q.push_back(queued_len(3, 6, 50)); // The clock stepped backwards here.
        assert_eq!(q.oldest_queued_ms(), Some(50));
        assert_eq!(q.pop_front().unwrap().queued_ms, 100);
        assert_eq!(q.oldest_queued_ms(), Some(50), "the minimum is not at the head");

        // A returned batch keeps its original order even when its timestamps are not
        // monotonic, here `[300, 25]` atop `[200, 50]`.
        for item in [queued_len(5, 8, 300), queued_len(4, 7, 25)]
            .into_iter()
            .rev()
        {
            q.push_front(item);
        }
        assert_eq!(q.oldest_queued_ms(), Some(25));
        assert_eq!((q.len(), q.bytes), (4, 26));
        assert_eq!(q.pop_front().unwrap().queued_ms, 300);
        assert_eq!(q.oldest_queued_ms(), Some(25), "front is not the minimum");
        assert_eq!(q.pop_front().unwrap().queued_ms, 25);
        assert_eq!(
            q.oldest_queued_ms(),
            Some(50),
            "popping the minimum rescans the next larger front"
        );
        while q.pop_front().is_some() {}
        assert_eq!(q.oldest_queued_ms(), None);
        assert_eq!((q.len(), q.bytes), (0, 0));

        // The rescan finds a duplicate minimum waiting behind a larger head.
        q.push_back(queued_len(6, 1, 100));
        q.push_back(queued_len(7, 1, 200));
        q.push_back(queued_len(8, 1, 100));
        assert_eq!(q.pop_front().unwrap().queued_ms, 100);
        assert_eq!(q.oldest_queued_ms(), Some(100));
        assert_eq!(q.pop_front().unwrap().queued_ms, 200);
        assert_eq!(q.oldest_queued_ms(), Some(100));
        assert_eq!(q.pop_front().unwrap().queued_ms, 100);
        assert_eq!(q.oldest_queued_ms(), None);
    }

    /// `send_queue_stats` must match the exact message count, byte count and oldest
    /// age through ordinary pushes, pops, clock rollback, non-monotonic batch
    /// returns and a full drain.
    #[tokio::test]
    async fn send_queue_stats_match_cached_minimum_across_batches_and_drain() {
        let t = transport();
        let now = 1_000_000u64;
        let a = 0xA1;
        let b = 0xB2;

        // In queue a, a clock rollback leaves the later enqueue carrying the older
        // timestamp, so the minimum is not the head.
        {
            let mut g = t.shard(a).lock().await;
            let q = g.send_queue.entry(a).or_default();
            q.push_back(queued_len(1, 10, now - 1_000));
            q.push_back(queued_len(2, 20, now - 5_000));
        }
        assert_eq!(
            t.send_queue_stats_at(now).await,
            SendQueueStats {
                messages: 2,
                bytes: 30,
                oldest_age_ms: 5_000,
            }
        );

        // In queue b, a returned batch places non-monotonic timestamps ahead of the
        // queue, leaving the oldest entry hidden behind a larger head.
        {
            let mut g = t.shard(b).lock().await;
            let q = g.send_queue.entry(b).or_default();
            q.push_back(queued_len(3, 5, now - 2_000));
            let batch = [
                queued_len(4, 7, now - 300),
                queued_len(5, 11, now - 15_000),
            ];
            for item in batch.into_iter().rev() {
                q.push_front(item);
            }
        }
        assert_eq!(
            t.send_queue_stats_at(now).await,
            SendQueueStats {
                messages: 5,
                bytes: 10 + 20 + 5 + 7 + 11,
                oldest_age_ms: 15_000,
            }
        );

        // The non-minimum head is popped from b and then the minimum is popped; the
        // rescan must fall back to `now - 2_000`.
        {
            let mut g = t.shard(b).lock().await;
            let q = g.send_queue.get_mut(&b).unwrap();
            assert_eq!(q.pop_front().unwrap().queued_ms, now - 300);
            assert_eq!(q.pop_front().unwrap().queued_ms, now - 15_000);
            assert_eq!(q.oldest_queued_ms(), Some(now - 2_000));
        }
        assert_eq!(
            t.send_queue_stats_at(now).await,
            SendQueueStats {
                messages: 3,
                bytes: 35,
                oldest_age_ms: 5_000,
            }
        );

        // Popping a's head finds `now - 1_000` is not its minimum, since the clock
        // rollback placed `now - 5_000` behind it, and so the cached minimum stays put.
        {
            let mut g = t.shard(a).lock().await;
            let q = g.send_queue.get_mut(&a).unwrap();
            assert_eq!(q.pop_front().unwrap().queued_ms, now - 1_000);
            assert_eq!(q.oldest_queued_ms(), Some(now - 5_000));
        }
        assert_eq!(
            t.send_queue_stats_at(now).await,
            SendQueueStats {
                messages: 2,
                bytes: 25,
                oldest_age_ms: 5_000,
            }
        );

        // The remaining minimum is popped from a, leaving only b's `now - 2_000`.
        {
            let mut g = t.shard(a).lock().await;
            let q = g.send_queue.get_mut(&a).unwrap();
            assert_eq!(q.pop_front().unwrap().queued_ms, now - 5_000);
            assert_eq!(q.oldest_queued_ms(), None);
        }
        assert_eq!(
            t.send_queue_stats_at(now).await,
            SendQueueStats {
                messages: 1,
                bytes: 5,
                oldest_age_ms: 2_000,
            }
        );

        // Empty queues contribute nothing, and the aggregate resets to zero.
        {
            let mut g = t.shard(b).lock().await;
            let q = g.send_queue.get_mut(&b).unwrap();
            assert_eq!(q.pop_front().unwrap().queued_ms, now - 2_000);
            assert_eq!(q.oldest_queued_ms(), None);
        }
        assert_eq!(t.send_queue_stats_at(now).await, SendQueueStats::default());
    }

    /// The aggregate sampled by the resource report must count messages and bytes
    /// across sessions and report the age of the oldest queued message.
    #[tokio::test]
    async fn send_queue_stats_aggregate_across_sessions() {
        let t = transport();
        assert_eq!(t.send_queue_stats().await, SendQueueStats::default());
        let now = epoch_ms();
        {
            let mut g = t.shard(0xAA).lock().await;
            let mut old = queued(1);
            old.queued_ms = now.saturating_sub(4_000);
            g.send_queue.insert(0xAA, SendQueue::from(VecDeque::from(vec![old])));
        }
        {
            let mut g = t.shard(0xBB).lock().await;
            g.send_queue.insert(
                0xBB,
                SendQueue::from(VecDeque::from(vec![queued(2), queued(3)])),
            );
        }
        let stats = t.send_queue_stats().await;
        assert_eq!(stats.messages, 3);
        assert_eq!(stats.bytes, 3 * 32);
        assert!(
            stats.oldest_age_ms >= 4_000,
            "the oldest entry is the pre-dated one: {stats:?}"
        );
    }

    /// The aggregate once remembered the age of the first message met while walking
    /// the shards, so a fresh message in an early shard could hide a stalled queue
    /// in a later one; the stale entry must win wherever it lives.
    #[tokio::test]
    async fn send_queue_stats_shard_order_independent() {
        let t = transport();
        // The regression only bites when the fresh queue is walked first, so two
        // connIDs are chosen whose shards are visited in that order; because the
        // lane mapping is keyed, it is searched for rather than assumed.
        let mut fresh = 0u64;
        let mut stale = 1u64;
        'search: for a in 0u64..256 {
            for b in 0u64..256 {
                if t.shard_index(a) < t.shard_index(b) {
                    fresh = a;
                    stale = b;
                    break 'search;
                }
            }
        }
        assert!(t.shard_index(fresh) < t.shard_index(stale));
        let now = epoch_ms();
        {
            let mut g = t.shard(fresh).lock().await;
            g.send_queue.insert(
                fresh,
                SendQueue::from(VecDeque::from(vec![queued(1), queued(2), queued(3)])),
            );
        }
        {
            let mut g = t.shard(stale).lock().await;
            let mut old = queued(4);
            old.queued_ms = now.saturating_sub(9_000);
            g.send_queue.insert(stale, SendQueue::from(VecDeque::from(vec![old])));
        }
        let stats = t.send_queue_stats().await;
        assert_eq!(stats.messages, 4);
        assert_eq!(stats.bytes, 4 * 32);
        assert!(
            stats.oldest_age_ms >= 9_000,
            "the stale entry in the last-walked shard sets the age: {stats:?}"
        );
    }

    /// A queue whose session has vanished must not be left to rot; the drain clears
    /// it outright and counts the abandoned messages.
    #[tokio::test]
    async fn drain_clears_the_queue_of_a_vanished_session() {
        let t = transport();
        let conn = 0x5EED;
        {
            let mut g = t.shard(conn).lock().await;
            g.send_queue.insert(
                conn,
                SendQueue::from(VecDeque::from(vec![queued(1), queued(2)])),
            );
        }
        t.drain_send_queue(conn).await;
        assert_eq!(t.queued_send_messages(conn).await, 0);
        assert_eq!(t.send_queue_dropped(), 2);
        let g = t.shard(conn).lock().await;
        assert!(
            !g.send_queue.contains_key(&conn),
            "the empty queue itself must not stay behind"
        );
    }

    /// The queue no longer grows without bound, for at the message cap a new
    /// message is refused and counted instead of queued, and it is accepted again
    /// one slot below the cap.
    #[tokio::test]
    async fn send_queue_cap_refuses_new_messages() {
        let t = transport();
        let conn = 0x1234;
        let own_static = StaticSecret::from([3u8; 32]);
        let peer_static = PublicKey::from(&StaticSecret::from([4u8; 32]));
        {
            let mut g = t.shard(conn).lock().await;
            g.registry.insert(
                conn,
                SpecSession::initiator(
                    own_static,
                    [8u8; 32],
                    [9u8; 32],
                    conn,
                    peer_static,
                    [5u8; 32],
                    [6u8; 32],
                    StaticSecret::from([1u8; 32]),
                    StaticSecret::from([2u8; 32]),
                ),
            );
            let q: SendQueue = (0..SSU2_MAX_SEND_QUEUE_MESSAGES)
                .map(|i| queued(i as u8))
                .collect::<VecDeque<QueuedI2np>>()
                .into();
            g.send_queue.insert(conn, q);
        }
        let err = t
            .send(conn, msg(0xFF))
            .await
            .expect_err("the cap must reject a new message");
        assert!(err.to_string().contains("send queue full"), "{err}");
        assert_eq!(
            t.queued_send_messages(conn).await,
            SSU2_MAX_SEND_QUEUE_MESSAGES
        );
        assert_eq!(t.send_queue_dropped(), 1);

        {
            let mut g = t.shard(conn).lock().await;
            g.send_queue.get_mut(&conn).unwrap().pop_back();
        }
        t.send(conn, msg(0xFE))
            .await
            .expect("one slot below the cap still accepts");
        assert_eq!(
            t.queued_send_messages(conn).await,
            SSU2_MAX_SEND_QUEUE_MESSAGES
        );
    }

    /// A `QueueFull` refusal is a *confirmed local refusal*, since nothing was
    /// accepted and nothing reached the wire, so the ownership-preserving API hands
    /// the original message back, counts no drop, and the retry lands exactly once.
    #[tokio::test]
    async fn a_refused_message_is_handed_back_and_retried_once() {
        let t = transport();
        let conn = 0x1313;
        {
            let mut g = t.shard(conn).lock().await;
            register_session(&mut g, conn);
            let q: SendQueue = (0..SSU2_MAX_SEND_QUEUE_MESSAGES)
                .map(|i| queued(i as u8))
                .collect::<VecDeque<QueuedI2np>>()
                .into();
            g.send_queue.insert(conn, q);
        }
        let attempt = t
            .send_with_header_or_return(conn, msg(0xAB), Some((7, 0)))
            .await
            .expect("a full queue is not a session failure");
        let (returned, header) = match attempt {
            SendAttempt::Refused(m, h) => (m, h),
            SendAttempt::Accepted => panic!("the queue is at its bound"),
        };
        assert_eq!(header, Some((7, 0)), "the caller's header survives");
        assert_eq!(returned.payload, msg(0xAB).payload, "the same message");
        assert_eq!(
            t.send_queue_dropped(),
            0,
            "a refusal handed back to the caller is not a drop"
        );
        assert_eq!(
            t.queued_send_messages(conn).await,
            SSU2_MAX_SEND_QUEUE_MESSAGES
        );

        // A single freed slot lets the retry of the returned message be accepted.
        {
            let mut g = t.shard(conn).lock().await;
            g.send_queue.get_mut(&conn).unwrap().pop_back();
        }
        match t
            .send_with_header_or_return(conn, returned, header)
            .await
            .expect("the retry is not a session failure")
        {
            SendAttempt::Accepted => {}
            SendAttempt::Refused(..) => panic!("the retry must fit the freed slot"),
        }
        assert_eq!(
            t.queued_send_messages(conn).await,
            SSU2_MAX_SEND_QUEUE_MESSAGES,
            "exactly one accepted record for the refused+retried message"
        );
        assert_eq!(t.send_queue_dropped(), 0);
    }

    /// A failure *after* the transport has taken ownership, as when the session is
    /// closing, is reported without the message, for there is no second instance,
    /// and it is not counted as a queue drop.
    #[tokio::test]
    async fn a_closed_session_consumes_the_message_without_handing_it_back() {
        let t = transport();
        let conn = 0x1414;
        {
            let mut g = t.shard(conn).lock().await;
            register_session(&mut g, conn);
            g.registry.by_conn_mut(conn).unwrap().state = SpecState::Closing;
        }
        let err = t
            .send_with_header_or_return(conn, msg(0xCD), None)
            .await
            .expect_err("a closing session refuses");
        assert!(err.to_string().contains("session gone"), "{err}");
        assert_eq!(t.queued_send_messages(conn).await, 0);
        assert_eq!(t.send_queue_dropped(), 0);
    }

    #[tokio::test]
    async fn reaped_terminated_session_counts_queued_messages_in_send_queue_dropped() {
        let t = transport();
        let conn = 0x1515;
        {
            let mut g = t.shard(conn).lock().await;
            register_session(&mut g, conn);
            let q = g.send_queue.entry(conn).or_default();
            q.push_back(QueuedI2np {
                msg: msg(0xE1),
                header: None,
                queued_ms: epoch_ms(),
            });
            q.push_back(QueuedI2np {
                msg: msg(0xE2),
                header: None,
                queued_ms: epoch_ms(),
            });
            g.publish_backlog(conn);
        }
        assert_eq!(t.queued_send_messages(conn).await, 2);
        assert_eq!(t.send_queue_dropped(), 0);

        {
            let mut g = t.shard(conn).lock().await;
            t.drop_send_queue_for_reaped(&mut g, conn);
            if let Some(b) = g.backlog.remove(&conn) {
                b.publish(None);
            }
        }
        assert_eq!(t.queued_send_messages(conn).await, 0);
        assert_eq!(t.send_queue_dropped(), 2);
    }

    fn register_session(g: &mut Sessions, conn: u64) {
        g.registry.insert(
            conn,
            SpecSession::initiator(
                StaticSecret::from([3u8; 32]),
                [8u8; 32],
                [9u8; 32],
                conn,
                PublicKey::from(&StaticSecret::from([4u8; 32])),
                [5u8; 32],
                [6u8; 32],
                StaticSecret::from([1u8; 32]),
                StaticSecret::from([2u8; 32]),
            ),
        );
    }

    /// The published backlog follows the queue, in messages, bytes and the head's
    /// age, through `send`, the drain and the reaper, while a queue at its high
    /// watermark refuses the pump (`is_full`) and wakes it again once it has
    /// drained.
    #[tokio::test]
    async fn the_send_backlog_follows_the_queue() {
        let t = transport();
        let conn = 0x77;
        {
            let mut g = t.shard(conn).lock().await;
            register_session(&mut g, conn);
            // A single waiting message holds every later send behind it in FIFO order.
            let mut head = queued(0);
            head.queued_ms = epoch_ms() - 100;
            g.send_queue.insert(conn, SendQueue::from(VecDeque::from(vec![head])));
        }
        let backlog = t.send_backlog(conn).await;
        assert_eq!(backlog.messages(), 1);
        assert!(!backlog.is_backlogged(), "one young message is no backlog");

        for i in 1..SSU2_MAX_SEND_QUEUE_MESSAGES / 2 {
            t.send(conn, msg(i as u8)).await.expect("queued");
        }
        assert_eq!(backlog.messages(), SSU2_MAX_SEND_QUEUE_MESSAGES / 2);
        assert_eq!(backlog.bytes(), SSU2_MAX_SEND_QUEUE_MESSAGES / 2 * 32);
        assert!(backlog.is_backlogged(), "a half-full queue is backlogged");
        assert!(!backlog.is_full());

        for i in 0..SSU2_MAX_SEND_QUEUE_MESSAGES / 4 {
            t.send(conn, msg(i as u8)).await.expect("queued");
        }
        assert!(backlog.is_full(), "three quarters is the pump's watermark");

        // A head stuck for two RTOs counts as a backlog whatever the queue's depth.
        {
            let mut g = t.shard(conn).lock().await;
            let mut stuck = queued(9);
            stuck.queued_ms = epoch_ms() - SSU2_BACKLOG_AGE_MS - 10;
            g.send_queue.insert(conn, SendQueue::from(VecDeque::from(vec![stuck])));
            g.publish_backlog(conn);
        }
        assert_eq!(backlog.messages(), 1);
        assert!(!backlog.is_full());
        assert!(backlog.is_backlogged(), "a stuck head is a backlog");
        // A drain that could not send returns the message to the head with its original
        // age, and it is still a backlog.
        t.drain_send_queue(conn).await;
        assert_eq!(backlog.messages(), 1, "requeued, not lost");
        assert!(backlog.is_backlogged(), "the requeued head keeps its age");
        // When the session goes away, the drain clears the queue, waking a waiting pump
        // and clearing the signal.
        t.shard(conn).lock().await.registry.remove_by_conn(conn);
        t.drain_send_queue(conn).await;
        tokio::time::timeout(Duration::from_secs(1), backlog.space())
            .await
            .expect("a drained queue wakes the pump");
        assert_eq!(backlog.messages(), 0);
        assert!(!backlog.is_backlogged());
    }

    /// A full worker queue never stalls the receive loop, for the datagram meant
    /// for the full worker is dropped and counted while the next one, meant for
    /// another worker, is queued and arrives.
    #[tokio::test]
    async fn a_full_worker_queue_does_not_block_another_shard() {
        let dropped = Arc::new(AtomicUsize::new(0));
        let (dispatch, mut workers) =
            DatagramDispatch::new(4, 2, dropped.clone(), [0x5A; 32]);
        let addr: SocketAddr = "127.0.0.1:1".parse().unwrap();
        // The worker of a connID is chosen by a keyed hash, so ids are picked that
        // land where the test needs them rather than assuming `% workers`.
        let pick = |worker: usize, used: &[u64]| {
            (0u64..10_000)
                .find(|c| dispatch.worker_of(*c) == worker && !used.contains(c))
                .expect("every worker has connIDs")
        };
        let stuck0 = pick(0, &[]);
        let stuck1 = pick(0, &[stuck0]);
        let other = pick(1, &[stuck0, stuck1]);
        let closed = pick(2, &[stuck0, stuck1, other]);
        // Worker 0 is stuck, and nobody reads its queue.
        for i in 0..2u8 {
            assert!(matches!(
                dispatch.dispatch(stuck0, addr, vec![i]),
                Dispatched::Queued
            ));
        }
        // Dispatch is synchronous, so a full queue cannot make it wait.
        assert!(matches!(
            dispatch.dispatch(stuck1, addr, vec![0xEE]),
            Dispatched::Dropped
        ));
        assert_eq!(dropped.load(Ordering::Relaxed), 1);
        // The other worker still receives its datagram at once.
        assert!(matches!(
            dispatch.dispatch(other, addr, vec![0x11]),
            Dispatched::Queued
        ));
        let (_, _, got) = tokio::time::timeout(Duration::from_secs(1), workers[1].recv())
            .await
            .expect("delivered without waiting")
            .expect("worker 1 open");
        assert_eq!(got, vec![0x11]);
        // Per-session order is preserved, and the stuck connection's datagrams remain
        // in sequence.
        assert_eq!(workers[0].recv().await.unwrap().2, vec![0]);
        assert_eq!(workers[0].recv().await.unwrap().2, vec![1]);
        // When a worker is closed, it hands the datagram back so that it may be handled
        // inline.
        drop(workers.remove(2));
        assert!(matches!(
            dispatch.dispatch(closed, addr, vec![0x22]),
            Dispatched::Closed(d) if d == vec![0x22]
        ));
    }

    /// The sizing rule keeps 200 ms of the bandwidth limit, bounded between 128 KiB and
    /// 4 MiB.
    #[test]
    fn socket_buffer_follows_the_bandwidth_within_i2pd_bounds() {
        use crate::{socket_buffer_for_bandwidth, SSU2_SOCKET_MAX_BUFFER_SIZE, SSU2_SOCKET_MIN_BUFFER_SIZE};
        assert_eq!(socket_buffer_for_bandwidth(60), SSU2_SOCKET_MIN_BUFFER_SIZE);
        assert_eq!(socket_buffer_for_bandwidth(5_000), 5_000 * 1024 / 5);
        assert_eq!(socket_buffer_for_bandwidth(100_000), SSU2_SOCKET_MAX_BUFFER_SIZE);
        assert_eq!(socket_buffer_for_bandwidth(0), SSU2_SOCKET_MAX_BUFFER_SIZE);
    }

    /// On Windows, with `SIO_UDP_CONNRESET` off, the ICMP "port unreachable" provoked
    /// by an earlier `send_to` no longer surfaces as `WSAECONNRESET` on the next read;
    /// the next datagram is simply received.
    #[cfg(windows)]
    #[tokio::test]
    async fn an_icmp_reset_does_not_surface_on_the_next_read() {
        let sock = crate::bind_udp_for_bandwidth("127.0.0.1", 0, 300).await.unwrap();
        // On a port where nobody listens, the loopback answers with ICMP unreachable.
        let dead = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        let dead_addr = dead.local_addr().unwrap();
        drop(dead);
        sock.send_to(b"x", dead_addr).await.unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        peer.send_to(b"hello", sock.local_addr().unwrap()).await.unwrap();
        let mut buf = [0u8; 16];
        let (n, _) = tokio::time::timeout(Duration::from_secs(2), sock.recv_from(&mut buf))
            .await
            .expect("datagram")
            .expect("no WSAECONNRESET after SIO_UDP_CONNRESET is off");
        assert_eq!(&buf[..n], b"hello");
    }
}

mod inbound_drop_tests {
    use super::*;

    fn transport() -> (SpecUdp, mpsc::Receiver<InboundMessage>) {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        SpecUdp::new(
            Arc::new(UdpSocket::from_std(sock).unwrap()),
            StaticSecret::from([7u8; 32]),
            [8u8; 32],
            [9u8; 32],
            Vec::new(),
        )
    }

    fn event() -> InboundMessage {
        InboundMessage {
            conn_id: 1,
            msg: I2npMessage {
                msg_type: i2p_i2np::msg::I2npMessageType::TunnelData,
                payload: vec![1u8; 1028],
            },
            msg_id: 1,
            exp: 0,
        }
    }

    /// An already-decoded I2NP event lost because the router did not drain the
    /// completed-inbound channel is counted at precisely that point, apart from a
    /// datagram dropped before processing (`recv_dropped`), so the bounded channel
    /// never hides a loss.
    #[tokio::test]
    async fn a_full_completed_inbound_channel_counts_the_ready_i2np_drop() {
        let (t, mut rx) = transport();
        for _ in 0..INBOUND_QUEUE_LEN {
            t.emit(event());
        }
        assert_eq!(t.inbound_dropped(), 0, "the channel accepts its bound");
        t.emit(event());
        assert_eq!(t.inbound_dropped(), 1, "the overflow is counted");
        assert_eq!(
            t.recv_dropped(),
            0,
            "no datagram was dropped before processing"
        );
        let mut delivered = 0;
        while rx.try_recv().is_ok() {
            delivered += 1;
        }
        assert_eq!(delivered, INBOUND_QUEUE_LEN);
    }
}

mod token_request_tests {
    use super::*;
    use crate::handshake_spec::{build_token_request, parse_retry, SSU2_VERSION_CLASSIC};

    const OWN_INTRO: [u8; 32] = [8u8; 32];

    fn transport() -> SpecUdp {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let (t, _rx) = SpecUdp::new(
            Arc::new(UdpSocket::from_std(sock).unwrap()),
            StaticSecret::from([7u8; 32]),
            OWN_INTRO,
            [9u8; 32],
            Vec::new(),
        );
        t
    }

    /// A TokenRequest whose AEAD tag fails to verify must neither allocate a token
    /// nor draw a Retry; the old code answered about 95 bytes of Retry to any 32
    /// bytes of garbage.
    #[tokio::test]
    async fn forged_token_request_is_dropped_silently() {
        let t = transport();
        let alice = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let alice_addr = alice.local_addr().unwrap();
        let now_ms = 1_789_123_456_789u64;
        let bob_conn = 0x99aa_bbcc_ddee_ff00u64;
        let mut req = build_token_request(
            &OWN_INTRO,
            0x1122_3344_5566_7788,
            bob_conn,
            7,
            SSU2_VERSION_CLASSIC,
            now_ms,
        );
        // A bit is flipped in the first 4 bytes of the Poly1305 tag, outside the
        // header's second mask window, so the unmasked type and version stay valid and
        // only the AEAD open fails.
        let tag_start = req.len() - 16;
        req[tag_start] ^= 0x01;

        t.responder_token_request(alice_addr, bob_conn, &req, now_ms)
            .await;

        let mut buf = [0u8; 256];
        assert!(
            tokio::time::timeout(Duration::from_millis(300), alice.recv_from(&mut buf))
                .await
                .is_err(),
            "forged TokenRequest must not draw a Retry"
        );
        assert!(
            !t.global.lock().await.tokens.contains_key(&alice_addr),
            "forged TokenRequest must not allocate a token"
        );
    }

    /// A verified TokenRequest produces a Retry addressed to Alice's source
    /// connection identifier and carrying Bob's request-header connection
    /// identifier as its own source.
    #[tokio::test]
    async fn token_request_retry_echoes_both_conn_ids() {
        let t = transport();
        let alice = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let alice_addr = alice.local_addr().unwrap();
        let bob_addr = t.local_addr().unwrap();
        let now_ms = 1_789_123_456_789u64;
        let alice_conn: u64 = 0x1122_3344_5566_7788;
        let bob_conn: u64 = 0x99aa_bbcc_ddee_ff00;
        let req = build_token_request(
            &OWN_INTRO,
            alice_conn,
            bob_conn,
            7,
            SSU2_VERSION_CLASSIC,
            now_ms,
        );

        t.responder_token_request(alice_addr, bob_conn, &req, now_ms)
            .await;

        let mut buf = [0u8; 256];
        let (n, from) = tokio::time::timeout(Duration::from_secs(2), alice.recv_from(&mut buf))
            .await
            .expect("Retry datagram")
            .expect("recv");
        assert_eq!(from, bob_addr);
        let info = parse_retry(&OWN_INTRO, &buf[..n]).expect("Retry must parse");
        assert_eq!(info.dest_conn_id, alice_conn);
        assert_eq!(info.source_conn_id, bob_conn);
        assert_ne!(info.token, 0);
        assert_eq!(info.now_secs, ((now_ms + 500) / 1000) as u32);
        assert_eq!(info.address, Some(alice_addr));
    }
}

mod stateless_token_tests {
    use super::*;
    use crate::handshake_spec::{parse_retry, InitiatorHandshake};

    const OWN_INTRO: [u8; 32] = [0x28u8; 32];
    const BOB_STATIC: [u8; 32] = [0x27u8; 32];
    /// Supplies a fresh timestamp in milliseconds, the reference against which Bob
    /// rejects a handshake whose DateTime is skewed.
    fn now_ms() -> u64 {
        epoch_ms()
    }

    fn bob_engine() -> SpecUdp {
        let sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        sock.set_nonblocking(true).unwrap();
        let (t, _rx) = SpecUdp::new(
            Arc::new(UdpSocket::from_std(sock).unwrap()),
            StaticSecret::from(BOB_STATIC),
            OWN_INTRO,
            [0x29u8; 32],
            Vec::new(),
        );
        t
    }

    fn alice_handshake(bob_static: [u8; 32], source: u64) -> InitiatorHandshake {
        let own = StaticSecret::from([0x31u8; 32]);
        InitiatorHandshake::new(
            own.clone(),
            PublicKey::from(&own),
            PublicKey::from(&StaticSecret::from(bob_static)),
            OWN_INTRO,
            source,
        )
    }

    async fn recv(alice: &UdpSocket, wait: Duration) -> Option<Vec<u8>> {
        let mut buf = [0u8; 512];
        match tokio::time::timeout(wait, alice.recv_from(&mut buf)).await {
            Ok(Ok((n, _))) => Some(buf[..n].to_vec()),
            _ => None,
        }
    }

    /// A `SessionRequest` carrying a token we never issued is answered with a Retry
    /// bearing a stateless address token, before the payload is decrypted and
    /// before any DH, with not a single token-table write; one extra Retry is
    /// allowed per IP per second, and that stateless token then opens a real
    /// handshake.
    #[tokio::test]
    async fn a_bad_token_buys_one_stateless_retry_and_nothing_else() {
        let bob = bob_engine();
        let alice = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let alice_addr = alice.local_addr().unwrap();
        let dest_conn = 0x0102_0304_0506_0708u64;

        // A request that can never authenticate is sealed to a static key Bob does not
        // own, so the AD path would fail it as `BadAead` and the old code dropped it
        // without a Retry; because the token is read from the header with ChaCha20
        // under the public intro key, Bob still challenges.
        let mut hs = alice_handshake([0x99u8; 32], 0xAABB_CCDD_EEFF_0011);
        let forged = hs
            .build_session_request(StaticSecret::from([0x32u8; 32]), dest_conn, 7, 0, now_ms(), 29)
            .unwrap();
        bob.handle_datagram(alice_addr, &forged).await;

        let reply = recv(&alice, Duration::from_secs(1))
            .await
            .expect("a Retry is drawn before any DH or AEAD");
        let retry = parse_retry(&OWN_INTRO, &reply).expect("Retry parses");
        assert_ne!(retry.token, 0, "the Retry carries a stateless token");
        assert_eq!(
            bob.next_token_count().await,
            0,
            "a challenge must not write the next-token table (audit SSU-07)"
        );
        assert_eq!(bob.state(dest_conn).await, None, "no session state at all");

        // An address asking again within the limiter window is suppressed, for the
        // rule is one challenge per IP per second.
        bob.handle_datagram(alice_addr, &forged).await;
        assert!(
            recv(&alice, Duration::from_millis(300)).await.is_none(),
            "the second Retry from one IP within a second is suppressed"
        );

        // The stateless token is a keyed hash of the address, and it opens the
        // handshake for a genuine request without any table lookup.
        let mut hs = alice_handshake(BOB_STATIC, 0xAABB_CCDD_EEFF_0011);
        let good = hs
            .build_session_request(
                StaticSecret::from([0x33u8; 32]),
                dest_conn,
                8,
                retry.token,
                now_ms(),
                29,
            )
            .unwrap();
        bob.handle_datagram(alice_addr, &good).await;
        assert!(recv(&alice, Duration::from_secs(1)).await.is_some());
        assert_eq!(bob.state(dest_conn).await, Some(SpecState::CreatedSent));
        assert_eq!(
            bob.next_token_count().await,
            1,
            "the session promises exactly one Next Token"
        );
    }

    /// The inbound half-open quotas are independent of the outbound pool; two
    /// unconfirmed handshakes from one IP fill its quota, a third is dropped before
    /// any state exists, and our own dial still goes out.
    #[tokio::test]
    async fn inbound_quotas_never_block_our_own_dials() {
        let bob = bob_engine();
        let mut sockets = Vec::new();
        let mut conns = Vec::new();
        for (index, port_hint) in [0xA1u64, 0xA2u64, 0xA3u64].into_iter().enumerate() {
            let alice = UdpSocket::bind("127.0.0.1:0").await.unwrap();
            let addr = alice.local_addr().unwrap();
            let token = bob.incoming_token_for(addr).await;
            let mut hs = alice_handshake(BOB_STATIC, 0x1000 + port_hint);
            let request = hs
                .build_session_request(
                    StaticSecret::from([0x40u8 + index as u8; 32]),
                    port_hint,
                    9,
                    token,
                    now_ms(),
                    29,
                )
                .unwrap();
            bob.handle_datagram(addr, &request).await;
            conns.push(port_hint);
            sockets.push(alice);
        }
        assert_eq!(
            bob.inbound_pending_count().await,
            INBOUND_HALF_OPEN_PER_IP,
            "only the per-IP quota is admitted"
        );
        assert_eq!(
            bob.state(conns[2]).await,
            None,
            "the third handshake from one IP is dropped"
        );

        // A full inbound pool leaves our own dial untouched.
        let peer = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let peer_addr = peer.local_addr().unwrap();
        bob.connect(
            peer_addr,
            PublicKey::from(&StaticSecret::from([0x51u8; 32])),
            [0x52u8; 32],
            [0x53u8; 32],
        )
        .await
        .expect("an inbound flood must not refuse our own connect");
        assert_eq!(bob.inbound_pending_count().await, INBOUND_HALF_OPEN_PER_IP);
        assert!(recv(&peer, Duration::from_secs(1)).await.is_some());
    }

    /// The token in headerX is not authenticated, so a forged or corrupted
    /// `SessionRequest` presenting a valid NewToken must not burn it; only the
    /// AEAD-verified request retires the token and installs the next one.
    #[tokio::test]
    async fn forged_request_does_not_burn_the_new_token() {
        let bob = bob_engine();
        let alice = UdpSocket::bind("127.0.0.1:0").await.unwrap();
        let alice_addr = alice.local_addr().unwrap();
        let dest_conn = 0x0F0E_0D0C_0B0A_0908u64;
        let token = 0x1122_3344_5566_7788u64;
        {
            let mut g = bob.global.lock().await;
            let now = std::time::Instant::now();
            g.tokens.insert(
                alice_addr,
                TokenEntry {
                    value: token,
                    expires: now + Duration::from_secs(600),
                    created: now,
                },
            );
        }

        // The token travels in the cleartext headerX, so only the AEAD tag is broken
        // here.
        let mut hs = alice_handshake(BOB_STATIC, 0xAABB_CCDD_EEFF_0011);
        let mut forged = hs
            .build_session_request(
                StaticSecret::from([0x34u8; 32]),
                dest_conn,
                11,
                token,
                now_ms(),
                29,
            )
            .unwrap();
        let tag_start = forged.len() - 16;
        forged[tag_start] ^= 0x01;
        bob.handle_datagram(alice_addr, &forged).await;

        assert!(
            recv(&alice, Duration::from_millis(300)).await.is_none(),
            "a bad AEAD draws no answer"
        );
        assert_eq!(
            bob.global
                .lock()
                .await
                .tokens
                .get(&alice_addr)
                .map(|e| e.value),
            Some(token),
            "the forged packet must not consume the NewToken"
        );

        // The intact request carrying the same token still establishes the session.
        let mut hs = alice_handshake(BOB_STATIC, 0xAABB_CCDD_EEFF_0011);
        let good = hs
            .build_session_request(
                StaticSecret::from([0x35u8; 32]),
                dest_conn,
                12,
                token,
                now_ms(),
                29,
            )
            .unwrap();
        bob.handle_datagram(alice_addr, &good).await;
        assert!(recv(&alice, Duration::from_secs(1)).await.is_some());
        assert_eq!(bob.state(dest_conn).await, Some(SpecState::CreatedSent));
    }

    /// The authenticated `SessionCreated` handshake carries an `Address` block
    /// reporting Alice's external endpoint; `take_observed_address` must surface it
    /// immediately after establishment without waiting for any Data-phase `Address`
    /// block, and return `None` on a second drain.
    #[tokio::test]
    async fn session_created_surfaces_observed_address_immediately() {
        let make_peer = |seed: u8| {
            let static_sk = StaticSecret::from([seed; 32]);
            let static_pk = PublicKey::from(&static_sk);
            let intro = [seed + 1; 32];
            let sig_sk = ed25519_dalek::SigningKey::from_bytes(&[seed + 2; 32]);
            let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(
                &static_pk.to_bytes(),
                &sig_sk.verifying_key().to_bytes(),
            );
            let ident_hash = *identity.ident_hash();
            let mut ri = i2p_core::RouterInfo::with_ssu2(
                identity,
                "127.0.0.1".into(),
                29181,
                i2p_core::i2p_base64::encode(static_pk.to_bytes()),
                i2p_core::i2p_base64::encode(intro),
                String::new(),
            );
            ri.signature =
                i2p_crypto::sign::sign_bytes(&sig_sk, &ri.canonical_bytes_without_sig());
            (static_sk, static_pk, intro, ident_hash, ri.serialize())
        };

        let (bob_static, bob_pub, bob_intro, bob_hash, bob_ri) = make_peer(0x61);
        let (alice_static, _alice_pub, alice_intro, alice_hash, alice_ri) = make_peer(0x71);

        let bob_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let bob_addr = bob_sock.local_addr().unwrap();
        let (bob, _bob_rx) = SpecUdp::new(bob_sock, bob_static, bob_intro, bob_hash, bob_ri);

        let alice_sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let alice_addr = alice_sock.local_addr().unwrap();
        let (alice, _alice_rx) =
            SpecUdp::new(alice_sock, alice_static, alice_intro, alice_hash, alice_ri);

        let bob_task = tokio::spawn({
            let b = bob.clone();
            async move { b.run().await }
        });
        let alice_task = tokio::spawn({
            let a = alice.clone();
            async move { a.run().await }
        });

        let conn_id = alice
            .connect(bob_addr, bob_pub, bob_intro, bob_hash)
            .await
            .expect("connect");

        let mut established = false;
        for _ in 0..250 {
            if alice.state(conn_id).await == Some(SpecState::Established) {
                established = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert!(established, "session must establish via SessionCreated");
        assert_eq!(
            alice.take_observed_address(conn_id).await,
            Some(alice_addr),
            "SessionCreated Address block must be surfaced via take_observed_address"
        );
        assert_eq!(
            alice.take_observed_address(conn_id).await,
            None,
            "take_observed_address must drain the entry once"
        );

        alice_task.abort();
        bob_task.abort();
    }

    #[tokio::test]
    async fn abort_pending_handshake_releases_half_open_and_typed_limit_error_downcasts() {
        let sock = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let static_sk = StaticSecret::random();
        let (alice, _rx) = SpecUdp::new(sock, static_sk, [0x21u8; 32], [0x22u8; 32], vec![1, 2, 3]);
        // Clamp half-open limit to the minimum of 4 and open 4 blackholed handshakes.
        alice.set_tuning(60, 600, 4);

        let blackhole = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
        let bh_addr = blackhole.local_addr().unwrap();
        let peer_pub = PublicKey::from(&StaticSecret::random());
        let mut conns = Vec::new();
        for i in 0..4u8 {
            let cid = alice
                .connect(bh_addr, peer_pub, [0x30 + i; 32], [0x40 + i; 32])
                .await
                .expect("within limit");
            let _watch = alice.watch_state(cid).await.expect("watcher installed");
            conns.push(cid);
        }
        assert_eq!(alice.outbound_half_open_stats(), (4, 4));

        // 5th attempt must return typed `HalfOpenLimitReached`.
        let err = alice
            .connect(bh_addr, peer_pub, [0x99u8; 32], [0x88u8; 32])
            .await
            .expect_err("5th outbound handshake must hit half-open limit");
        let typed = err
            .downcast_ref::<HalfOpenLimitReached>()
            .expect("error must downcast to HalfOpenLimitReached");
        assert_eq!(typed.limit, 4);

        // Aborting all 4 pending handshakes must release half-open back to 0 cleanly.
        for cid in conns {
            assert!(
                !alice.abort_pending_handshake(cid).await,
                "unestablished handshake must abort cleanly"
            );
            assert!(alice.state(cid).await.is_none());
        }
        assert_eq!(alice.outbound_half_open_stats(), (0, 4));
    }

    #[test]
    fn fast_retransmit_selects_skipped_packets_and_recovery_epoch_halves_cwnd_once() {
        let mut unacked = Unacked::default();
        let old = Instant::now() - Duration::from_millis(80);
        let fresh = Instant::now();
        for pkt in 1u32..=6 {
            unacked.insert(
                u64::from(pkt),
                UnackedData {
                    payload: vec![pkt as u8; 16],
                    content_blocks: vec![pkt as u8; 8],
                    pkts: vec![UnackedPkt { num: pkt, len: 16 }],
                    last_sent: if pkt <= 3 { old } else { fresh },
                    attempts: 0,
                    session_gen: 1,
                    stuck_since: None,
                },
            );
        }

        // Peer acknowledges packets 4..=6, skipping 1..=3.
        let now = Instant::now();
        let res = unacked.resolve(&[AckRange { low: 4, high: 6 }], now);
        assert_eq!(res.released, 3);
        assert_eq!(res.highest_acked, Some(6));

        // Packets 1, 2, 3 are all >= 3 behind highest_acked=6 (6 - 3 = 3) and older than 20 ms.
        let cands = unacked.fast_retransmit_candidates(6, now, Duration::from_millis(20), 4);
        assert_eq!(cands, vec![1, 2, 3]);

        // Cap limit is respected.
        let capped = unacked.fast_retransmit_candidates(6, now, Duration::from_millis(20), 2);
        assert_eq!(capped, vec![1, 2]);

        // Recovery epoch ensures cwnd is halved at most once per flight.
        let mut c = Congestion {
            window: 64,
            ..Default::default()
        };
        assert!(c.on_fast_loss(6, 10));
        assert_eq!(c.window, 32);
        assert!(
            !c.on_fast_loss(8, 12),
            "second loss inside same recovery flight must not halve cwnd again"
        );
        assert_eq!(c.window, 32);
        assert!(
            c.on_fast_loss(11, 15),
            "loss after recovery_end_pkt starts a new recovery epoch"
        );
        assert_eq!(c.window, 16);
    }
}
