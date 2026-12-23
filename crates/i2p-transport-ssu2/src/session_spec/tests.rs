#[allow(unused_imports)]
use super::*;

mod i2np_dedup_tests {
    use super::*;

    fn test_session() -> SpecSession {
        SpecSession::responder(
            StaticSecret::from([0x11; 32]),
            [0x22; 32],
            [0x33; 32],
            1,
            StaticSecret::from([0x44; 32]),
            None,
        )
    }

    /// The deduplication behaviour of a session mirrors the reference rule: a
    /// repeated `msgID` is a duplicate within the cleanup window, the entry
    /// expires after `SSU2_RECEIVED_I2NP_MSGIDS_CLEANUP_TIMEOUT`, the whole map
    /// decays after `SSU2_DECAY_INTERVAL`, and it is cleared once
    /// `SSU2_MAX_NUM_RECEIVED_I2NP_MSGIDS` entries are passed.
    #[test]
    fn i2np_dedup_matches_i2pd() {
        let mut s = test_session();
        assert!(s.accept_i2np_msg_id(1000, 100), "first ID is new");
        assert!(!s.accept_i2np_msg_id(1000, 105), "same ID within 10 s");
        assert!(s.accept_i2np_msg_id(1001, 105), "different ID");

        // Once the 10 s cleanup timeout has passed, the entry is pruned, so that a
        // very late resend counts as new again; the reference behaviour reaches the
        // same state during its periodic cleanup.
        assert!(s.accept_i2np_msg_id(1000, 100 + SSU2_RECEIVED_I2NP_MSGIDS_CLEANUP_TIMEOUT + 1));

        // When more than `SSU2_DECAY_INTERVAL` seconds have passed since the
        // previous check, the decay clears the whole map.
        assert!(s.accept_i2np_msg_id(2000, 500));
        assert!(s.accept_i2np_msg_id(2000, 500 + SSU2_DECAY_INTERVAL + 1));

        // Growing past the reference limit clears the map at the next check, so
        // that an old ID is accepted once more.
        for id in 0..(SSU2_MAX_NUM_RECEIVED_I2NP_MSGIDS as u32 + 1) {
            assert!(s.accept_i2np_msg_id(id, 600));
        }
        assert!(s.accept_i2np_msg_id(1000, 601), "map cleared past the cap");
        assert!(s.received_i2np_msg_ids.len() <= 2);
    }
}

mod path_mtu_tests {
    use super::*;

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
        s
    }

    /// An established IPv4 session on a 1500-byte path that is able to build real
    /// data datagrams, MTU scan tests require.
    fn scanner_session() -> SpecSession {
        let mut s = session();
        s.set_path_mtu(1500);
        s.test_set_data_mtu(SSU2_MIN_PACKET_SIZE);
        s.state = SpecState::Established;
        s.send_material = Some(std::sync::Arc::new(SendMaterial::new(&[0x5A; 64])));
        s.peer_intro = Some([0x66; 32]);
        s.peer_conn_id = Some(0x1234);
        s
    }

    /// The reference peer state starts the data path at the protocol minimum,
    /// ramps it towards the ceiling by `MTU_STEP` for each qualifying
    /// acknowledgement, backs off by the same step on a retransmission, and never
    /// moves for small datagrams.
    #[test]
    fn data_mtu_ramps_up_and_backs_off() {
        let mut s = session();
        s.set_path_mtu(1500);
        // Because the ramp only recovers within a size the path has already proved,
        // a proven 1500-byte floor stands in for the scan here.
        s.note_cached_pmtu(1500);
        s.data_mtu = SSU2_MIN_PACKET_SIZE;
        s.refresh_payload();
        assert_eq!(s.path_mtu, 1500);
        assert_eq!(s.large_mtu, 1500);
        assert_eq!(s.data_mtu, SSU2_MIN_PACKET_SIZE);
        assert_eq!(
            s.max_payload,
            crate::wire::data_payload_for_mtu(SSU2_MIN_PACKET_SIZE, false)
        );

        // Only a datagram that fills the *current* MTU qualifies, the reference
        // test being `maxPktSz > _mtu - MTU_STEP*2`, and our fragments grow along
        // with it.
        s.packets_sent = 10;
        for step in 1..=3u32 {
            let full = s.data_mtu;
            s.adjust_mtu(full, true);
            assert_eq!(s.data_mtu, SSU2_MIN_PACKET_SIZE + step as usize * MTU_STEP);
        }
        // The fourth step would reach 1536, and so it is clamped at the 1500
        // ceiling.
        s.adjust_mtu(1500, true);
        assert_eq!(s.data_mtu, 1500);
        assert_eq!(
            s.max_payload,
            crate::wire::data_payload_for_mtu(1500, false)
        );

        // A retransmission near the current size lowers the MTU by one step.
        s.adjust_mtu(1500, false);
        assert_eq!(s.data_mtu, 1500 - MTU_STEP);

        // Small datagrams never move the MTU in either direction.
        let before = s.data_mtu;
        s.adjust_mtu(300, true);
        assert_eq!(s.data_mtu, before);
        s.adjust_mtu(300, false);
        assert_eq!(s.data_mtu, before);

        // A lossy path, one whose EWMA retransmission ratio has reached 10 %, never
        // grows: when the reference `wantLarge` test is false the flow falls
        // through to the decrease branch, so a qualifying acknowledgement there
        // shrinks the MTU as well.
        s.packets_sent = 10;
        let before = s.data_mtu;
        while s.loss_ewma < 0.10 {
            s.adjust_mtu(0, false);
        }
        s.adjust_mtu(1500, true);
        assert_eq!(s.data_mtu, before - MTU_STEP);
    }

    /// An authenticated inbound handshake datagram fills only the informational
    /// `inbound_mtu_hint`. Routes are asymmetric and our own handshakes leave at
    /// the protocol minimum, so that size must never raise `data_mtu` nor move the
    /// ceiling.
    #[test]
    fn inbound_handshake_size_only_fills_the_hint() {
        let mut s = session();
        s.set_path_mtu(1500);
        s.note_handshake_mtu(120, Some(crate::handshake_spec::SSU2_VERSION_CLASSIC));
        assert_eq!(s.large_mtu, 1500);
        assert_eq!(s.data_mtu, SSU2_MIN_PACKET_SIZE);
        assert_eq!(s.inbound_mtu_hint(), Some(148));
        assert_eq!(s.proven_out_mtu(), SSU2_MIN_PACKET_SIZE);

        s.note_handshake_mtu(1450, Some(crate::handshake_spec::SSU2_VERSION_CLASSIC));
        assert_eq!(s.large_mtu, 1500, "an inbound packet never caps the ceiling");
        assert_eq!(
            s.data_mtu, SSU2_MIN_PACKET_SIZE,
            "an inbound packet never raises the outbound data MTU"
        );
        assert_eq!(s.inbound_mtu_hint(), Some(1478), "larger values are kept");
        assert_eq!(s.proven_out_mtu(), SSU2_MIN_PACKET_SIZE);

        // A smaller inbound datagram never lowers the hint already recorded.
        s.note_handshake_mtu(200, None);
        assert_eq!(s.inbound_mtu_hint(), Some(1478));
    }

    /// A multi-fragment `SessionConfirmed` whose fragments fit inside the 1280-byte
    /// protocol minimum is what every router sends, so it must not lock the
    /// responder's outbound direction at 1280 on a clean 1500-byte path; the first
    /// padding probe still proves the real ceiling.
    #[test]
    fn multi_fragment_session_confirmed_does_not_cap_outbound_mtu() {
        let mut s = scanner_session();
        s.note_confirmed_fragment_mtu(1200, true);
        assert_eq!(s.large_mtu, 1500, "the peer's fragment size is not a cap");
        assert_eq!(s.data_mtu, SSU2_MIN_PACKET_SIZE);
        assert_eq!(s.route_ceiling_cap(), None);
        assert_eq!(s.inbound_mtu_hint(), Some(1228));
        // A fragment other than the first changes nothing at all.
        s.note_confirmed_fragment_mtu(100, false);
        assert_eq!(s.inbound_mtu_hint(), Some(1228));

        // The probe at the ceiling proves the path and lifts the working MTU.
        assert_eq!(s.next_mtu_ping_target(1_000), None);
        assert_eq!(s.next_mtu_ping_target(3_000), Some(1500));
        let (pkt, _) = s.build_mtu_ping(1500, 3_000).expect("ping");
        assert_eq!(s.probe_acked(pkt, 3_200), Some(1500));
        assert_eq!(s.data_mtu, 1500);
    }

    /// Rule 2d holds that an acknowledgement proves only the size that was sent, so
    /// a data ack raises `proven_out_mtu` to that size and no further; on its own
    /// it can never lift the working MTU or the ceiling.
    #[test]
    fn data_ack_only_proves_the_sent_size() {
        let mut s = session();
        s.set_path_mtu(1500);
        assert_eq!(s.proven_out_mtu(), SSU2_MIN_PACKET_SIZE);
        s.note_data_acked(1428);
        assert_eq!(s.proven_out_mtu(), 1428);
        assert_eq!(s.large_mtu, 1500, "an ack never moves the ceiling");
        assert_eq!(
            s.data_mtu, SSU2_MIN_PACKET_SIZE,
            "an ack alone never lifts the working MTU"
        );
        s.note_data_acked(1000);
        assert_eq!(s.proven_out_mtu(), 1428, "proven never decreases");
        s.note_data_acked(1600);
        assert_eq!(s.proven_out_mtu(), 1500, "clamped to the ceiling");
    }

    /// A `SessionRequest` that the peer authenticated with a `SessionCreated` or a
    /// `Retry` is an outbound proof of its full IP size, so a hybrid `1318`-byte
    /// IPv4 request lifts `proven_out_mtu` without any padding probe.
    #[test]
    fn delivered_session_request_raises_the_proven_outbound_mtu() {
        let mut s = session();
        s.set_path_mtu(1500);
        assert_eq!(s.proven_out_mtu(), SSU2_MIN_PACKET_SIZE);
        s.sent_request_ip_size = 1318;
        s.note_request_delivered();
        assert_eq!(s.proven_out_mtu(), 1318);
        assert_eq!(s.data_mtu, 1318, "the proven size is usable at once");
        assert_eq!(s.large_mtu, 1500, "the ceiling is untouched");

        // The proven size never rises above the ceiling.
        let mut s = session();
        s.set_path_mtu(1300);
        s.sent_request_ip_size = 1318;
        s.note_request_delivered();
        assert_eq!(s.proven_out_mtu(), 1300);
    }

    /// An IPv6 session must derive its payload budget from the IPv6 header
    /// overhead the moment the peer address is set, before the MTU ramp begins;
    /// `set_peer_addr` once left the IPv4-sized budget behind.
    #[test]
    fn ipv6_session_starts_with_ipv6_max_payload() {
        let mut s = session();
        s.set_path_mtu(1280);
        assert_eq!(
            s.max_payload,
            crate::wire::data_payload_for_mtu(1280, false),
            "IPv4 default before the peer is known"
        );
        s.set_peer_addr("[2001:db8::1]:2082".parse().unwrap());
        assert_eq!(s.max_payload, 1200);
        assert_ne!(
            s.max_payload,
            crate::wire::data_payload_for_mtu(1280, false),
            "the IPv4 budget left the IPv6 session 20 bytes over its MTU"
        );
        // Switching back to an IPv4 peer restores the IPv4 budget.
        s.set_peer_addr("127.0.0.1:8080".parse().unwrap());
        assert_eq!(
            s.max_payload,
            crate::wire::data_payload_for_mtu(1280, false)
        );
    }

    /// The loss ratio must be able to forget: a long clean session that suddenly
    /// loses packets has to see the EWMA cross 10 % within a handful of losses,
    /// and the ramp resumes after a clean streak, something which a lifetime
    /// ratio could never do.
    #[test]
    fn ewma_loss_recovers_after_burst_and_reacts_on_long_session() {
        let mut s = session();
        s.set_path_mtu(1500);
        // The ramp recovers only within the proven outbound size, so a cached
        // 1500-byte floor stands in for a finished scan.
        s.note_cached_pmtu(1500);
        s.data_mtu = SSU2_MIN_PACKET_SIZE;
        s.refresh_payload();
        s.packets_sent = 10;
        for _ in 0..10_000 {
            s.adjust_mtu(300, true);
        }
        assert!(s.loss_ewma < 0.10, "a clean session is not lossy");

        for _ in 0..5 {
            s.adjust_mtu(0, false);
        }
        assert!(
            s.loss_ewma >= 0.10,
            "a 5-packet loss burst must move the estimate"
        );
        // While the path is lossy, a qualifying acknowledgement can no longer grow
        // the MTU.
        let before = s.data_mtu;
        s.adjust_mtu(1500, true);
        assert_eq!(s.data_mtu, before, "growth is blocked by the loss burst");

        // Clean acknowledgements carry the estimate back below the threshold.
        let mut safe = 0;
        while s.loss_ewma >= 0.10 {
            s.adjust_mtu(0, true);
            safe += 1;
            assert!(safe < 100, "the EWMA must decay");
        }
        // The ramp resumes, and enough qualifying acknowledgements lift the MTU past
        // its starting point again.
        let floor = s.data_mtu;
        for _ in 0..6 {
            let full = s.data_mtu;
            s.adjust_mtu(full, true);
        }
        assert!(
            s.data_mtu > floor,
            "a recovered path must grow again ({} -> {})",
            floor,
            s.data_mtu
        );
    }

    /// A peer that publishes a smaller `mtu` caps the ceiling, as the reference
    /// adjustment does with the remote address MTU; a larger value is
    /// irrelevant, and nothing exceeds our own path MTU.
    #[test]
    fn advertised_peer_mtu_caps_the_ceiling() {
        let mut s = session();
        s.set_path_mtu(1500);
        s.set_peer_mtu(1400);
        assert_eq!(s.large_mtu, 1400);
        s.set_peer_mtu(1490);
        assert_eq!(s.large_mtu, 1400, "a later larger value must not raise it");
        s.set_peer_mtu(1280);
        assert_eq!(s.large_mtu, 1280, "the published floor is honoured");

        let mut s = session();
        s.set_path_mtu(1300);
        s.set_peer_mtu(1480);
        assert_eq!(s.large_mtu, 1300, "never above our own path MTU");
    }

    /// The binary scanner arms itself two seconds after establishment, probes the
    /// ceiling first, and then probes the median step of the remaining range; an
    /// acknowledgement lifts `data_mtu`, while a lost step is retried once and only
    /// then declared unreachable.
    #[test]
    fn mtu_scan_arms_probes_the_ceiling_and_narrows_binary() {
        let mut s = scanner_session();
        // The first check arms the initial delay instead of sending a probe.
        assert_eq!(s.next_mtu_ping_target(1_000), None);
        assert_eq!(s.next_probe_ms(), 3_000);
        assert_eq!(s.next_mtu_ping_target(2_999), None);
        assert_eq!(
            s.next_mtu_ping_target(3_000),
            Some(1500),
            "the first ping probes the declared ceiling"
        );
        let (pkt, datagram) = s.build_mtu_ping(1500, 3_000).expect("ping");
        assert_eq!(s.inflight_probe(), Some((pkt, 1500)));
        // The IP packet on the wire is exactly the probed MTU, and an empty Data
        // ping is acknowledged only because it carries the immediate-ack flag.
        assert_eq!(datagram.len() + 28, 1500);
        assert_eq!(s.next_mtu_ping_target(3_100), None, "one ping in flight");

        // Only the packet number of the ping moves the MTU; on a clean 1500-byte
        // path its acknowledgement ends the scan.
        assert_eq!(s.probe_acked(pkt.wrapping_add(1), 3_200), None);
        assert_eq!(s.probe_acked(pkt, 3_200), Some(1500));
        assert_eq!(s.data_mtu, 1500);
        assert_eq!(s.scan_bounds(), (1500, 1500));
        assert_eq!(s.next_mtu_ping_target(400_000), None, "scan finished");

        // On a narrow path, 1500 times out twice, whereupon the bound narrows and
        // the median step of the remaining range is probed.
        let mut s = scanner_session();
        assert_eq!(s.next_mtu_ping_target(1_000), None);
        assert_eq!(s.next_mtu_ping_target(3_000), Some(1500));
        let (pkt, _) = s.build_mtu_ping(1500, 3_000).expect("ping");
        let before = s.data_mtu;
        assert_eq!(s.probe_lost(pkt, 4_000), ProbeLoss::Retry);
        assert_eq!(s.data_mtu, before, "a lost ping never shrinks the working MTU");
        assert_eq!(s.next_mtu_ping_target(4_500), Some(1500), "same step retried");
        let (pkt, _) = s.build_mtu_ping(1500, 4_500).expect("ping");
        assert_eq!(s.probe_lost(pkt, 5_000), ProbeLoss::Unreachable(1500));
        assert_eq!(s.scan_bounds().1, 1499);
        assert_eq!(s.probe_lost(pkt, 5_200), ProbeLoss::Ignored, "stale ping");
        assert_eq!(
            s.next_mtu_ping_target(5_500),
            Some(1420),
            "the median step of the remaining range"
        );

        // An `EMSGSIZE` refusal is authoritative: there is no retry, and the step
        // dies at once.
        let (pkt, _) = s.build_mtu_ping(1440, 5_500).expect("ping");
        assert_eq!(s.probe_refused(pkt, 5_600), ProbeLoss::Unreachable(1440));
        assert_eq!(s.next_mtu_ping_target(6_100), Some(1360));

        // A silent peer brings the scan to its end without touching the path
        // bounds.
        for i in 0..u64::from(MTU_PING_MAX_SILENT) {
            let now = 6_100 + i * 1_000;
            assert_eq!(s.next_mtu_ping_target(now), Some(1360));
            let (pkt, _) = s.build_mtu_ping(1360, now).expect("ping");
            assert!(s.ping_peer_silent(pkt, now + 1));
        }
        assert_eq!(s.next_mtu_ping_target(400_000), None, "scan abandoned");
        assert_eq!(
            s.scan_bounds(),
            (1280, 1439),
            "silence never narrows the scan"
        );

        // A lossy path pauses pinging altogether.
        let mut s = scanner_session();
        assert_eq!(s.next_mtu_ping_target(1_000), None);
        s.loss_ewma = PLPMTUD_MAX_LOSS_EWMA;
        assert_eq!(s.next_mtu_ping_target(3_000), None);
    }

    /// Silence pauses the scan instead of ending it for good. Three unanswered
    /// pings prove nothing about the path, so the bounds remain; the next
    /// authenticated datagram from the peer resumes the scan after the initial
    /// quiet period, and the scan still finishes with a report.
    #[test]
    fn silent_then_active_resumes_mtu_scan() {
        let mut s = scanner_session();
        assert_eq!(s.next_mtu_ping_target(1_000), None);
        assert_eq!(s.next_mtu_ping_target(3_000), Some(1500));
        let (pkt, _) = s.build_mtu_ping(1500, 3_000).expect("ping");
        assert_eq!(s.probe_refused(pkt, 3_100), ProbeLoss::Unreachable(1500));
        let bounds_after_refusal = s.scan_bounds();

        let mut now = 3_600;
        for _ in 0..u64::from(MTU_PING_MAX_SILENT) {
            let target = s.next_mtu_ping_target(now).expect("a step to probe");
            let (pkt, _) = s.build_mtu_ping(target, now).expect("ping");
            assert!(s.ping_peer_silent(pkt, now + 1));
            now += 1_000;
        }
        assert!(s.scan_paused_silent(), "the scan pauses on peer silence");
        assert_eq!(
            s.scan_bounds(),
            bounds_after_refusal,
            "silence never narrows the scan"
        );
        assert_eq!(
            s.next_mtu_ping_target(now + 600_000),
            None,
            "a paused scan sends nothing, however long the peer stays quiet"
        );

        // The peer answers again, in the form of an authenticated Data packet, and
        // the scan resumes one initial delay later.
        let resumed_at = now + 600_000;
        s.note_peer_traffic(resumed_at);
        assert!(!s.scan_paused_silent());
        assert_eq!(
            s.next_mtu_ping_target(resumed_at + MTU_PING_INITIAL_DELAY_MS - 1),
            None,
            "the resumed scan keeps the initial quiet period"
        );
        let mut resume_now = resumed_at + MTU_PING_INITIAL_DELAY_MS;
        while let Some(target) = s.next_mtu_ping_target(resume_now) {
            let (pkt, _) = s.build_mtu_ping(target, resume_now).expect("ping");
            assert_eq!(s.probe_acked(pkt, resume_now + 1), Some(target));
            resume_now += 1_000;
        }
        assert!(!s.scan_paused_silent());
        assert!(
            s.take_scan_sample().is_some(),
            "the resumed scan still reports its measured floor"
        );
    }

    /// A regression test for the FreeBSD 3:1 outbound SSU2 probe storm: an idle
    /// peer whose path carries `1472` but drops `1480` and `1492` proves `1420`
    /// and `1472`, then narrows `1492` on its second timeout and `1480` after
    /// `MTU_PING_MAX_TRIES`, six probes in all with no loops of silent pause and
    /// resume, so that the scan converges on `1472` and stops cleanly.
    #[test]
    fn silent_resume_on_blackholed_step_narrows_and_finishes() {
        let mut s = scanner_session();
        s.set_path_mtu(1492);
        assert_eq!(s.next_mtu_ping_target(1_000), None);
        let mut now = 3_000u64;

        // The first probe tests the 1492 ceiling and is dropped silently on the
        // first attempt.
        assert_eq!(s.next_mtu_ping_target(now), Some(1492));
        let (pkt, _) = s.build_mtu_ping(1492, now).expect("ping");
        assert!(s.ping_peer_silent(pkt, now + 1));
        now += 1_000;

        // The binary search proves `1420` and `1472`, which also proves that the
        // peer answers probes.
        for step in [1420usize, 1472] {
            assert_eq!(s.next_mtu_ping_target(now), Some(step));
            let (pkt, _) = s.build_mtu_ping(step, now).expect("ping");
            assert_eq!(s.probe_acked(pkt, now + 1), Some(step));
            now += 1_000;
        }
        assert_eq!(s.data_mtu, 1472);

        // Retrying 1492 fails once more, the second failure of that size on a peer
        // that has just answered `1420` and `1472`, and the bound is narrowed at
        // once without a pause.
        assert_eq!(s.next_mtu_ping_target(now), Some(1492));
        let (pkt, _) = s.build_mtu_ping(1492, now).expect("ping");
        assert!(s.ping_peer_silent(pkt, now + 1));
        now += 1_000;
        assert!(!s.scan_paused_silent());
        assert_eq!(s.scan_bounds(), (1472, 1491));

        // The step `1480` fails `MTU_PING_MAX_TRIES` times, two in all, and is
        // narrowed at once; the scan finishes at `1472`, after six probes instead
        // of thirteen.
        for _ in 0..u64::from(MTU_PING_MAX_TRIES) {
            assert_eq!(s.next_mtu_ping_target(now), Some(1480));
            let (pkt, _) = s.build_mtu_ping(1480, now).expect("ping");
            assert!(s.ping_peer_silent(pkt, now + 1));
            now += 1_000;
        }
        assert!(!s.scan_paused_silent());
        assert_eq!(s.scan_bounds(), (1472, 1479));
        assert_eq!(
            s.next_mtu_ping_target(now + 10_000),
            None,
            "scan must finish at 1472 and stop sending probes"
        );
    }

    /// A confirmed migration to an endpoint of the other address family drops the
    /// old route cap together with the peer's `mtu=` for the family left behind, so
    /// that an IPv4 session capped at 1320 does not drag that ceiling onto a clean
    /// 1500-byte IPv6 path.
    #[test]
    fn migrate_away_from_old_cap_lifts_ceiling() {
        let mut s = session();
        s.set_path_mtu(1500);
        s.set_peer_mtu(1320);
        s.cap_ceiling(1320);
        s.test_set_data_mtu(1320);
        assert_eq!(s.large_mtu, 1320);
        assert_eq!(s.route_ceiling_cap(), Some(1320));
        assert_eq!(s.peer_mtu(), Some(1320));

        // Moving from IPv4 to IPv6, the peer's `mtu=` option and the route cap are
        // facts about a particular family and a particular route, and so both are
        // gone.
        s.set_peer_addr("[2001:db8::1]:2082".parse().unwrap());
        s.note_path_migrated(true);
        s.set_path_mtu(1500);
        assert_eq!(s.route_ceiling_cap(), None, "the old route cap is gone");
        assert_eq!(s.peer_mtu(), None, "the peer's IPv4 mtu= is gone");
        assert_eq!(s.large_mtu, 1500, "the new path starts from its own base");
        assert_eq!(s.data_mtu, SSU2_MIN_PACKET_SIZE);

        // A move within one family keeps the peer's advertised MTU, for it remains a
        // fact about that peer on that family.
        let mut s = session();
        s.set_path_mtu(1500);
        s.set_peer_mtu(1320);
        s.note_path_migrated(false);
        s.set_path_mtu(1500);
        assert_eq!(s.peer_mtu(), Some(1320));
        assert_eq!(s.large_mtu, 1320);
    }

    /// A completed scan re-checks the ceiling once the re-check interval has
    /// elapsed and the working MTU still lies below it.
    #[test]
    fn mtu_scan_rechecks_the_ceiling_after_the_interval() {
        let mut s = scanner_session();
        assert_eq!(s.next_mtu_ping_target(1_000), None);
        assert_eq!(s.next_mtu_ping_target(3_000), Some(1500));
        let (pkt, _) = s.build_mtu_ping(1500, 3_000).expect("ping");
        // When the ceiling itself is refused, the scan ends one step below it.
        assert_eq!(s.probe_refused(pkt, 3_100), ProbeLoss::Unreachable(1500));
        assert_eq!(s.scan_bounds().1, 1499);
        // Every step above 1280 keeps failing, so the scan comes to rest at the
        // floor.
        let mut now = 3_600;
        while let Some(target) = s.next_mtu_ping_target(now) {
            let (pkt, _) = s.build_mtu_ping(target, now).expect("ping");
            assert_eq!(
                s.probe_refused(pkt, now + 1),
                ProbeLoss::Unreachable(target)
            );
            now += 1_000;
        }
        assert_eq!(s.data_mtu, SSU2_MIN_PACKET_SIZE);
        assert!(
            s.next_mtu_ping_target(now - 999 + MTU_SCAN_RECHECK_MS - 1).is_none(),
            "no re-check before the interval"
        );
        assert_eq!(
            s.next_mtu_ping_target(now - 999 + MTU_SCAN_RECHECK_MS),
            Some(1500),
            "the first re-check still runs at MTU_SCAN_RECHECK_MS (600 s)"
        );
        // Fail the entire second scan with zero MTU gain -> next re-check backs
        // off to 3 * MTU_SCAN_RECHECK_MS (30 min), and after a third fruitless
        // scan to MTU_SCAN_RECHECK_MAX_MS (60 min).
        let mut t2 = now - 999 + MTU_SCAN_RECHECK_MS;
        while let Some(target) = s.next_mtu_ping_target(t2) {
            let (pkt, _) = s.build_mtu_ping(target, t2).expect("ping");
            assert_eq!(s.probe_refused(pkt, t2 + 1), ProbeLoss::Unreachable(target));
            t2 += 1_000;
        }
        let done2 = t2 - 999;
        assert!(
            s.next_mtu_ping_target(done2 + MTU_SCAN_RECHECK_MS).is_none(),
            "second fruitless scan must back off beyond 600 s"
        );
        assert!(
            s.next_mtu_ping_target(done2 + 3 * MTU_SCAN_RECHECK_MS - 1).is_none(),
            "second fruitless scan waits full 3x interval"
        );
        assert_eq!(
            s.next_mtu_ping_target(done2 + 3 * MTU_SCAN_RECHECK_MS),
            Some(1500),
            "re-arms at 3x interval"
        );
        // Fail the third scan -> caps at MTU_SCAN_RECHECK_MAX_MS (60 min).
        let mut t3 = done2 + 3 * MTU_SCAN_RECHECK_MS;
        while let Some(target) = s.next_mtu_ping_target(t3) {
            let (pkt, _) = s.build_mtu_ping(target, t3).expect("ping");
            assert_eq!(s.probe_refused(pkt, t3 + 1), ProbeLoss::Unreachable(target));
            t3 += 1_000;
        }
        let done3 = t3 - 999;
        assert!(s.next_mtu_ping_target(done3 + MTU_SCAN_RECHECK_MAX_MS - 1).is_none());
        assert_eq!(
            s.next_mtu_ping_target(done3 + MTU_SCAN_RECHECK_MAX_MS),
            Some(1500)
        );
    }

    /// The discrete steps include the floors of the hybrid handshakes, so an IPv6
    /// path whose real MTU is 1340 converges on 1338, the ML-KEM-768 IPv6 minimum,
    /// instead of stopping at 1320 and wrongly declaring `pq=4` unreachable.
    #[test]
    fn mtu_scan_finds_the_mlkem768_ipv6_floor() {
        assert!(MTU_PROBE_STEPS.contains(&1318));
        assert!(MTU_PROBE_STEPS.contains(&1338));
        let mut s = scanner_session();
        s.set_peer_addr("[2001:db8::1]:2082".parse().unwrap());
        s.set_path_mtu(1340);

        assert_eq!(s.next_mtu_ping_target(1_000), None);
        assert_eq!(
            s.next_mtu_ping_target(3_000),
            Some(1340),
            "the declared ceiling is probed first"
        );
        let (pkt, _) = s.build_mtu_ping(1340, 3_000).expect("ping");
        assert_eq!(s.probe_refused(pkt, 3_001), ProbeLoss::Unreachable(1340));
        assert_eq!(
            s.next_mtu_ping_target(3_600),
            Some(1320),
            "the median of the remaining range"
        );
        let (pkt, _) = s.build_mtu_ping(1320, 3_600).expect("ping");
        assert_eq!(s.probe_acked(pkt, 3_601), Some(1320));
        assert_eq!(
            s.next_mtu_ping_target(4_200),
            Some(1338),
            "the ML-KEM-768 IPv6 floor is the last step below a 1340 path"
        );
        let (pkt, _) = s.build_mtu_ping(1338, 4_200).expect("ping");
        assert_eq!(s.probe_acked(pkt, 4_201), Some(1338));
        assert_eq!(s.scan_bounds(), (1338, 1339));
        assert_eq!(
            s.take_scan_sample(),
            Some(1338),
            "the measured floor feeds the uplink consensus"
        );
        assert_eq!(s.take_scan_sample(), None, "reported once");
    }

    /// A scan that never measured anything, every probe having been lost, must not
    /// report a value to the uplink consensus.
    #[test]
    fn a_scan_without_a_measured_step_reports_nothing() {
        let mut s = scanner_session();
        assert_eq!(s.next_mtu_ping_target(1_000), None);
        assert_eq!(s.next_mtu_ping_target(3_000), Some(1500));
        let (pkt, _) = s.build_mtu_ping(1500, 3_000).expect("ping");
        assert_eq!(s.probe_refused(pkt, 3_100), ProbeLoss::Unreachable(1500));
        let mut now = 3_600;
        while let Some(target) = s.next_mtu_ping_target(now) {
            let (pkt, _) = s.build_mtu_ping(target, now).expect("ping");
            assert_eq!(
                s.probe_refused(pkt, now + 1),
                ProbeLoss::Unreachable(target)
            );
            now += 1_000;
        }
        assert_eq!(s.scan_bounds().0, SSU2_MIN_PACKET_SIZE);
        assert!(
            s.scan_bounds().1 < 1338,
            "every step above the minimum was refused"
        );
        assert_eq!(
            s.take_scan_sample(),
            None,
            "nothing above the protocol minimum was ever proven"
        );
    }

    /// The path-challenge cap is transient in the reference model: it drops the
    /// current MTU to the minimum without touching the ceiling, and the ramp
    /// recovers it.
    #[test]
    fn path_challenge_cap_is_recovered_by_the_ramp() {
        let mut s = session();
        s.set_path_mtu(1500);
        s.note_cached_pmtu(1500);
        s.data_mtu = 1500;
        s.force_data_mtu(SSU2_MIN_PACKET_SIZE);
        assert_eq!(s.data_mtu, SSU2_MIN_PACKET_SIZE);
        assert_eq!(s.large_mtu, 1500, "the ceiling is untouched");
        s.packets_sent = 10;
        s.adjust_mtu(1280, true);
        assert_eq!(s.data_mtu, SSU2_MIN_PACKET_SIZE + MTU_STEP);
    }

    /// A path scanned to `1492`, as a PPPoE path is, stays there. A large data
    /// packet and its acknowledgement may recover the working MTU only up to the
    /// proven outbound size, whereas the old `+64` ramp pushed it back to the 1500
    /// ceiling.
    #[test]
    fn adjust_mtu_never_grows_past_the_proven_outbound_size() {
        let mut s = session();
        s.set_path_mtu(1500);
        s.packets_sent = 10;
        // The scan proved 1492 and then a `PathChallenge` dropped the working MTU,
        // while the refusal ceiling sits one byte lower.
        s.note_cached_pmtu(1492);
        assert_eq!(s.proven_out_mtu(), 1492);
        s.force_data_mtu(SSU2_MIN_PACKET_SIZE);
        for _ in 0..8 {
            let full = s.data_mtu;
            s.adjust_mtu(full, true);
        }
        assert_eq!(
            s.data_mtu, 1492,
            "growth stops at the proven size, never at the 1500 ceiling"
        );
        s.adjust_mtu(1500, true);
        assert_eq!(s.data_mtu, 1492);
    }

    /// An Ack block that spans the entire 256-packet window, with 32
    /// `(nacks, acks)` ranges occupying 72 bytes, must never push a full datagram
    /// past `max_payload`; the tail ranges are dropped instead, and the newest
    /// `ackThrough` is kept.
    #[test]
    fn ack_with_32_ranges_never_exceeds_max_payload() {
        let mut s = session();
        s.set_path_mtu(SSU2_MIN_PACKET_SIZE);
        s.next_data_packet_num = 1;
        s.last_datetime_sent_pn = 0; // No DateTime block is due at this point.
        let mut w = AckWindow256::new();
        // Every third packet over the last 256 numbers is marked received, so each
        // pair of received packets is separated by a two-packet gap.
        for seq in (1..=511u64).rev().filter(|n| (511 - n) % 3 == 0) {
            w.on_receive(seq);
        }
        s.recv_window = w;

        let max_payload = s.max_payload;
        assert_eq!(max_payload, 1220, "1280 - 20 IP - 8 UDP - 32 SSU2");
        assert_eq!(
            ack_from_window(&s.recv_window, true).ranges.len(),
            32,
            "the window must saturate the range cap"
        );
        assert_eq!(
            s.header_overhead_for_budget(max_payload),
            8 + 32 * 2,
            "the full Ack alone is 72 bytes"
        );

        // The payload block fits only if it shares the datagram with nothing beyond
        // the 8-byte Ack header, so the builder must truncate the ranges rather
        // than overflow the MTU.
        let blocks = vec![0xAAu8; max_payload - 8];
        let payload = s.build_payload_with_ack_bounded(1_000, &blocks, max_payload);
        assert_eq!(payload.len(), max_payload, "exactly the payload budget");
        assert_eq!(payload[0], crate::wire::BlockType::Ack as u8);
        let ack_len = u16::from_be_bytes([payload[1], payload[2]]) as usize;
        assert_eq!(ack_len, 5, "only the mandatory Ack fields are left");
        let ack = crate::wire::parse_ack_block(&payload[3..3 + ack_len]).unwrap();
        assert_eq!(ack.ack_through, 511, "the newest packet stays acknowledged");

        // With room for ten ranges, exactly ten survive.
        let blocks = vec![0xAAu8; max_payload - 8 - 10 * 2];
        let payload = s.build_payload_with_ack_bounded(2_000, &blocks, max_payload);
        assert_eq!(payload.len(), max_payload);
        let ack_len = u16::from_be_bytes([payload[1], payload[2]]) as usize;
        assert_eq!(ack_len, 5 + 10 * 2);
        let ack = crate::wire::parse_ack_block(&payload[3..3 + ack_len]).unwrap();
        assert_eq!(ack.ack_through, 511);
        assert_eq!(ack.ranges.len(), 10);
    }

    /// MTU-5a: a burst of expired packets must shrink the path MTU by exactly
    /// one step, not once for every packet in the burst, and never more often
    /// than once per `max(RTT, 200 ms)` in a session.
    #[test]
    fn rto_burst_shrinks_mtu_at_most_once_per_tick() {
        let mut s = session();
        s.set_path_mtu(1500);
        s.packets_sent = 10;
        s.test_set_data_mtu(1500);
        let tick = Instant::now();
        let applied = (0..5)
            .filter(|_| s.note_rto_shrink(1490, tick, None))
            .count();
        assert_eq!(applied, 1, "one decrease per tick, not one per packet");
        assert_eq!(s.data_mtu, 1500 - MTU_STEP);
        assert_eq!(s.mtu_decreases, 1);

        // Within the RTT window nothing further happens.
        let soon = tick + Duration::from_millis(100);
        assert!(!s.note_rto_shrink(1436, soon, Some(50.0)));
        assert_eq!(s.data_mtu, 1500 - MTU_STEP);

        // After `max(RTT, 200 ms)` the next burst counts once again.
        let later = tick + Duration::from_millis(250);
        assert!(s.note_rto_shrink(1436, later, Some(50.0)));
        assert_eq!(s.data_mtu, 1500 - MTU_STEP * 2);
    }
}

mod termination_timeout_tests {
    use super::*;

    /// A peer that publishes `eRejectAll` receives half of
    /// `SSU2_TERMINATION_TIMEOUT`, which is 165 s, floored at
    /// `SSU2_CONNECT_TIMEOUT`, which is 5 s, as the reference termination rule
    /// prescribes.
    #[test]
    fn reject_all_halves_termination_timeout() {
        assert_eq!(reject_all_termination_timeout_secs(), 82);
    }
}

mod ssu2_address_selection_tests {
    use super::*;

    fn addr_with_host(host: &str) -> i2p_core::router_info::Address {
        let mut options = HashMap::new();
        options.insert("host".to_string(), host.to_string());
        options.insert("port".to_string(), "2082".to_string());
        i2p_core::router_info::Address {
            cost: 0,
            date: 0,
            transport: Transport::SSU2,
            options,
        }
    }

    /// The SSU2 address is selected according to the family of the endpoint, as
    /// the reference rule does; an earlier first-match choice rejected
    /// dual-address peers reached over the other family with a host mismatch.
    /// IPv4-mapped endpoints count as IPv4 and match the published v4 host.
    #[test]
    fn address_follows_endpoint_family() {
        let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&[1u8; 32], &[2u8; 32]);
        let ri = RouterInfo {
            identity,
            timestamp: 0,
            addresses: vec![addr_with_host("2001:db8::1"), addr_with_host("1.2.3.4")],
            properties: HashMap::new(),
            signature: Vec::new(),
            raw_canonical: None,
        };
        let v4: SocketAddr = "1.2.3.4:9999".parse().unwrap();
        let v6: SocketAddr = "[2001:db8::2]:9999".parse().unwrap();
        let mapped: SocketAddr = "[::ffff:1.2.3.4]:9999".parse().unwrap();
        assert_eq!(
            select_ssu2_address(&ri, Some(v4)).unwrap().host(),
            Some("1.2.3.4")
        );
        assert_eq!(
            select_ssu2_address(&ri, Some(v6)).unwrap().host(),
            Some("2001:db8::1")
        );
        assert_eq!(
            select_ssu2_address(&ri, Some(mapped)).unwrap().host(),
            Some("1.2.3.4")
        );
    }
}

mod packet_number_tests {
    use super::*;

    fn ready_session() -> SpecSession {
        let mut s = SpecSession::responder(
            StaticSecret::from([0x11; 32]),
            [0x22; 32],
            [0x33; 32],
            1,
            StaticSecret::from([0x44; 32]),
            None,
        );
        s.state = SpecState::Established;
        s.send_material = Some(std::sync::Arc::new(SendMaterial::new(&[0x5A; 64])));
        s.peer_intro = Some([0x66; 32]);
        s.peer_conn_id = Some(0x1234);
        s.set_peer_addr("127.0.0.1:8080".parse().unwrap());
        s
    }

    /// Ordinary sends stop sixteen numbers before the limit of the specification
    /// instead of wrapping, since a wrap would reuse an AEAD nonce and a debug
    /// build would panic, and the Termination still fits inside the reserved tail.
    #[test]
    fn packet_numbers_never_wrap_and_leave_room_for_the_termination() {
        let mut s = ready_session();
        s.next_data_packet_num = u32::MAX - 17;
        let ticket = s.reserve_data_send().unwrap();
        assert_eq!(ticket.packet_num, u32::MAX - 17);
        assert_eq!(
            s.reserve_data_send().unwrap_err(),
            SpecError::PacketNumberExhausted
        );
        assert_eq!(s.next_data_packet_num(), u32::MAX - 16, "no wraparound");
        assert_eq!(
            s.reserve_data_send().unwrap_err(),
            SpecError::PacketNumberExhausted,
            "the guard keeps refusing, it never rolls over"
        );

        // The graceful close makes use of the reserved tail.
        s.next_data_packet_num = u32::MAX - 1;
        let term = s.send_termination(0).unwrap();
        assert!(!term.is_empty());
        assert_eq!(s.state, SpecState::Closing);
        assert_eq!(s.next_data_packet_num(), u32::MAX, "last usable number spent");

        // At the very last number even a Termination is refused, because the
        // counter must never reach `u32::MAX`, let alone wrap.
        let mut t = ready_session();
        t.next_data_packet_num = u32::MAX;
        assert_eq!(
            t.send_termination(0).unwrap_err(),
            SpecError::PacketNumberExhausted
        );
        assert_eq!(t.next_data_packet_num(), u32::MAX);
    }

    /// A validation that is cancelled restores the previous working MTU, and never
    /// lowers a shrink that happened in the meantime.
    #[test]
    fn restore_data_mtu_only_raises() {
        let mut s = ready_session();
        s.set_path_mtu(1500);
        s.data_mtu = 1280;
        s.restore_data_mtu(1450);
        assert_eq!(s.data_mtu, 1450);
        s.restore_data_mtu(1400);
        assert_eq!(s.data_mtu, 1450, "never lowered by a restore");
        s.restore_data_mtu(1600);
        assert_eq!(s.data_mtu, 1500, "bounded by the ceiling");
    }
}

mod session_request_mtu_tests {
    use super::*;

    /// The `SessionRequest` rebuilt after a `Retry` obeys the ML-KEM-768 MTU floor
    /// as well. The wire layout is 16 bytes of header, 48 of headerX, 1200 of `e1`,
    /// 10 of payload and 16 of MAC, totalling 1290 bytes of UDP payload whether or
    /// not a RelayTagRequest is present, which becomes exactly 1318 bytes on IPv4
    /// or 1338 bytes on IPv6 once the IP and UDP headers are added.
    #[test]
    fn retried_pq768_request_keeps_the_mtu_floor() {
        const OWN_INTRO: [u8; 32] = [0x33; 32];
        const PEER_INTRO: [u8; 32] = [0x44; 32];
        const SOURCE_CONN: u64 = 0x1122_3344_5566_7788;
        const PEER_CONN: u64 = 0x8877_6655_4433_2211;
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as u64;

        for (ipv6, relay_tag) in [(false, false), (false, true), (true, false), (true, true)] {
            let peer = StaticSecret::from([0x22; 32]);
            let mut alice = SpecSession::initiator(
                StaticSecret::from([0x11; 32]),
                OWN_INTRO,
                [0x12; 32],
                SOURCE_CONN,
                PublicKey::from(&peer),
                PEER_INTRO,
                [0x23; 32],
                StaticSecret::from([0x13; 32]),
                StaticSecret::from([0x14; 32]),
            );
            alice.set_peer_addr(if ipv6 {
                "[::1]:29000".parse().unwrap()
            } else {
                "127.0.0.1:29000".parse().unwrap()
            });
            alice.set_path_mtu(1500);
            alice.enable_pq768(1500, ipv6);
            if relay_tag {
                alice.set_relay_tag_request();
            }
            let first = alice.start_request(PEER_CONN, 1, 0, now_ms, 29).unwrap();
            assert_eq!(
                first.len(),
                1290,
                "first request (ipv6={ipv6}, relay_tag={relay_tag})"
            );

            let retry = build_retry(
                &PEER_INTRO,
                PEER_CONN,
                SOURCE_CONN,
                2,
                crate::handshake_spec::SSU2_VERSION_MLKEM768,
                now_ms,
                "127.0.0.1:29000".parse().unwrap(),
                None,
                Some(0xABCD_EF01_2345_6789),
                37,
            );
            let replies = alice.on_datagram(&retry, now_ms).unwrap();
            assert_eq!(replies.len(), 1, "the Retry draws exactly one request");
            assert_eq!(
                replies[0].len(),
                1290,
                "retried request (ipv6={ipv6}, relay_tag={relay_tag})"
            );
            let ip_udp = if ipv6 { 48 } else { 28 };
            assert_eq!(replies[0].len() + ip_udp, if ipv6 { 1338 } else { 1318 });
        }
    }
}

mod handshake_packet_size_tests {
    use super::*;

    /// An ML-KEM-768 `SessionCreated` carrying the compact 1..=8-byte padding, and
    /// every IPv6 fragment of a `SessionConfirmed`, fit the 1280-byte protocol
    /// minimum as full IPv6 packets.
    #[test]
    fn pq768_ipv6_handshake_packets_fit_the_protocol_minimum() {
        const OWN_INTRO: [u8; 32] = [0x33; 32];
        const PEER_INTRO: [u8; 32] = [0x44; 32];
        const SOURCE_CONN: u64 = 0x1122_3344_5566_7788;
        const PEER_CONN: u64 = 0x8877_6655_4433_2211;
        const BOB_HASH: [u8; 32] = [0x23; 32];
        const TOKEN: u64 = 0xABCD_EF01_2345_6789;
        const IPV6_IP_UDP: usize = 48;

        let peer = StaticSecret::from([0x22; 32]);
        let mut alice = SpecSession::initiator(
            StaticSecret::from([0x11; 32]),
            OWN_INTRO,
            [0x12; 32],
            SOURCE_CONN,
            PublicKey::from(&peer),
            PEER_INTRO,
            BOB_HASH,
            StaticSecret::from([0x13; 32]),
            StaticSecret::from([0x14; 32]),
        );
        alice.set_peer_addr("[2001:db8::1]:29000".parse().unwrap());
        alice.set_path_mtu(1500);
        alice.enable_pq768(1500, true);

        let mut bob = SpecSession::responder(
            peer,
            PEER_INTRO,
            BOB_HASH,
            PEER_CONN,
            StaticSecret::from([0x24; 32]),
            Some(TOKEN),
        );
        bob.set_peer_addr("[2001:db8::2]:29001".parse().unwrap());
        bob.set_path_mtu(1500);
        bob.enable_pq768(1500, true);

        let now_ms = 1_700_000_000_000;
        let req = alice
            .start_request(PEER_CONN, 1, TOKEN, now_ms, 29)
            .unwrap();
        let created = bob.on_datagram(&req, now_ms).unwrap();
        assert_eq!(created.len(), 1);
        let wire = created[0].len() + IPV6_IP_UDP;
        assert!(
            wire <= crate::wire::SSU2_MIN_PACKET_SIZE,
            "ML-KEM-768 SessionCreated is {wire} bytes on IPv6"
        );

        assert!(alice.on_datagram(&created[0], now_ms).unwrap().is_empty());

        // A deterministic, incompressible RouterInfo ensures that the confirmation
        // is really fragmented rather than gzipped into a single packet.
        let mut seed = 0x1234_5678_9ABC_DEF0u64;
        let ri: Vec<u8> = (0..1300)
            .map(|_| {
                seed = seed
                    .wrapping_mul(6_364_136_223_846_793_005)
                    .wrapping_add(1_442_695_040_888_963_407);
                (seed >> 33) as u8
            })
            .collect();
        let frags = alice
            .build_session_confirmed(&ri, now_ms, 1500, 0)
            .unwrap();
        assert!(frags.len() > 1, "the confirmation should fragment");
        for (idx, frag) in frags.iter().enumerate() {
            let wire = frag.len() + IPV6_IP_UDP;
            assert!(
                wire <= crate::wire::SSU2_MIN_PACKET_SIZE,
                "SessionConfirmed fragment {idx} is {wire} bytes on IPv6"
            );
        }
    }

    /// The padding selector keeps classic messages within 16..=61 bytes and holds
    /// the hybrid response to the compact range 1..=8.
    #[test]
    fn session_created_padding_ranges() {
        for _ in 0..64 {
            let pq = session_created_padding(crate::handshake_spec::SSU2_VERSION_MLKEM768);
            assert!((1..=8).contains(&pq), "ML-KEM-768 padding {pq}");
            let classic = session_created_padding(crate::handshake_spec::SSU2_VERSION_CLASSIC);
            assert!((16..=61).contains(&classic), "classic padding {classic}");
        }
    }
}
