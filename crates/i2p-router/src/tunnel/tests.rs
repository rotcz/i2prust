#[allow(unused_imports)]
use super::*;

mod congestion_tests {
    use super::*;

    #[test]
    fn congestion_level_scales_with_transit_count() {
        assert_eq!(congestion_level(0, 25_000), 0);
        assert_eq!(congestion_level(17_500, 25_000), 70);
        assert_eq!(congestion_level(25_000, 25_000), 100);
        // When the limit is disabled the level stays at FULL, as the wire
        // convention has it: with no ceiling to compare against, the congestion
        // verdict is simply taken at its gravest.
        assert_eq!(congestion_level(0, 0), CONGESTION_LEVEL_FULL);
    }

    #[test]
    fn effective_congestion_level_counts_forward_queue_fill() {
        // A router with only 2.5 % of its transit tunnel cap in use, yet with
        // its forward queue filled to 85 % of the item budget, yields to the
        // queue's pressure: the queue dominates the published level, and since
        // 85 lies at or above MEDIUM, the probabilistic rejection of new
        // transit builds is armed.
        let level = effective_congestion_level(50, 2_000, 436, FORWARD_QUEUE_MAX_TOTAL);
        assert_eq!(level, 85);
        assert!(level >= CONGESTION_LEVEL_MEDIUM);
        assert!(
            congestion_rejects(level, 0),
            "a level of 85 rejects draws below it"
        );
        assert!(!congestion_rejects(level - 1, 14), "84 stays below the draw");

        // An empty queue contributes nothing to the sum, and the classic ratio
        // of tunnels to their cap alone decides the level.
        assert_eq!(effective_congestion_level(50, 2_000, 0, FORWARD_QUEUE_MAX_TOTAL), 2);
        // A forward queue filled to its limit while no transit tunnels exist at
        // all saturates the verdict to FULL.
        assert_eq!(
            effective_congestion_level(0, 2_000, FORWARD_QUEUE_MAX_TOTAL, FORWARD_QUEUE_MAX_TOTAL),
            CONGESTION_LEVEL_FULL
        );
        // Disabling the limit preserves the wire convention of reporting FULL.
        assert_eq!(
            effective_congestion_level(0, 0, 0, FORWARD_QUEUE_MAX_TOTAL),
            CONGESTION_LEVEL_FULL
        );
        // An item budget of zero has no room to report pressure, so it
        // contributes no queue component to the level.
        assert_eq!(effective_congestion_level(50, 2_000, 512, 0), 2);
    }

    #[test]
    fn congestion_reject_thresholds_follow_i2pd() {
        // Below MEDIUM, a new transit build is never rejected, whatever value
        // the draw takes.
        for roll in [0u32, 12, 999] {
            assert!(!congestion_rejects(69, roll));
        }
        // At FULL, every new transit build is rejected without drawing a random
        // number at all.
        for roll in [0u32, 12, 999] {
            assert!(congestion_rejects(100, roll));
        }
        // Between MEDIUM and FULL, the build is rejected only when the
        // congestion level exceeds the freshly drawn roll.
        assert!(!congestion_rejects(70, 0)); // Level 70 with a draw of 70 is still accepted.
        assert!(congestion_rejects(71, 0)); // At level 71 the same draw is exceeded, so the build is rejected.
        assert!(!congestion_rejects(79, 999)); // The draw evaluates to 70 + 999 % 30 = 79.
        assert!(congestion_rejects(80, 999));
    }
}

#[cfg(feature = "spec-tunnels")]
mod core_tests {
    use super::*;

    #[tokio::test]
    async fn zero_hop_inbound_is_stable() {
        let m = TunnelManager::new();
        let a = m.create_zero_hop_inbound().await;
        let b = m.create_zero_hop_inbound().await;
        assert_eq!(a, b);
        assert_ne!(a, 0);
    }

    /// The `zero_hop_inbound` identifier remains stable while the record is still
    /// fresh or while a `LocalZeroHop` build is in flight, and only once it has
    /// expired and fallen idle does it rotate to a fresh, non-zero identifier.
    #[tokio::test]
    async fn sec11_zero_hop_inbound_rotates_when_expired_and_idle() {
        let m = TunnelManager::new();
        let first = m.create_zero_hop_inbound().await;
        // The monotonic creation stamp is pushed back beyond
        // `DEFAULT_ACTIVE_TUNNEL_MAX_AGE_MS`, so the record is already old.
        {
            let mut g = m.inner.lock().await;
            g.zero_hop_inbound_created_mono_ms =
                monotonic_ms().saturating_sub(DEFAULT_ACTIVE_TUNNEL_MAX_AGE_MS + 1_000);
            // While a `LocalZeroHop` build is in flight, the identifier must
            // not rotate yet, however old the record has grown.
            g.builds_in_flight.insert(
                99,
                BuildAttempt {
                    token: 1,
                    stage: BuildStage::HandedToTransport,
                    is_inbound: false,
                    short: true,
                    created_ms: now_ms(),
                    deadline_ms: now_ms() + 10_000,
                    reply_kind: Some(ReplyPathKind::LocalZeroHop),
                    garlic_tag: None,
                },
            );
        }
        assert_eq!(
            m.create_zero_hop_inbound().await,
            first,
            "in-flight LocalZeroHop build must pin the current id"
        );

        // Once the attempt is gone and the record sits idle, `prune_expired`
        // retires it, and the next allocation receives a new identifier.
        m.inner.lock().await.builds_in_flight.clear();
        let _ = m
            .prune_expired(10_000, 660_000, &crate::profiles::PeerProfiles::default())
            .await;
        assert!(m.inner.lock().await.zero_hop_inbound.is_none());
        let rotated = m.create_zero_hop_inbound().await;
        assert_ne!(rotated, 0);
        assert_ne!(rotated, first, "expired idle zero_hop_inbound must rotate");
    }

    /// The zero-hop inbound identifier accepts nothing but a build reply, and then
    /// only while an outbound `LocalZeroHop` build attempt is in flight; a
    /// `DatabaseStore`, a `TunnelTest`, or even a build reply arriving outside that
    /// window falls through to the stray-gateway verdict.
    #[tokio::test]
    async fn zero_hop_inbound_gate_accepts_only_inflight_build_replies() {
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pub_key, sign_key) = keys.router_identity();
        let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
        let ctx = crate::context::RouterContext::new(
            identity,
            keys,
            i2p_config::ConfigBuilder::default().build(),
        );
        let m = TunnelManager::new();
        let tid = m.create_zero_hop_inbound().await;
        let encode = |ty: I2npMessageType, id: u32| {
            I2npMessage {
                msg_type: ty,
                payload: vec![0x33u8; 24],
            }
            .encode_full(id, i2p_i2np::msg::default_expiration())
            .to_vec()
        };

        // With no build in flight, every message is rejected.
        let store = encode(I2npMessageType::DatabaseStore, 0x41);
        let probe = encode(I2npMessageType::TunnelTest, 0x42);
        let reply = encode(I2npMessageType::TunnelBuildReply, 0x43);
        let garlic = encode(I2npMessageType::Garlic, 0x44);
        for contents in [&store, &probe, &reply, &garlic] {
            assert_eq!(
                m.process_transit_gateway(&ctx, tid, contents).await,
                (false, Vec::new()),
                "no build in flight: type must not enter the zero-hop id"
            );
        }

        // While a `LocalZeroHop` attempt is in flight, only build replies are
        // allowed through.
        m.add_zero_hop_build_attempt_for_test(0x43).await;
        let (handled, local) = m.process_transit_gateway(&ctx, tid, &reply).await;
        assert!(handled);
        assert_eq!(local, vec![reply.clone()]);
        for contents in [&store, &probe, &garlic] {
            assert_eq!(
                m.process_transit_gateway(&ctx, tid, contents).await,
                (false, Vec::new()),
                "non-reply types stay out even while a build is in flight"
            );
        }

        // A tag garlic is admitted only when a `LocalZeroHop` one-time key has
        // been registered for it.
        m.submit_short_reply_key(
            [0x1Au8; 8],
            [0x2Bu8; 32],
            [0x3Cu8; 32],
            0x43,
            1,
            ReplyPathKind::LocalZeroHop,
        )
        .await;
        let (handled, local) = m.process_transit_gateway(&ctx, tid, &garlic).await;
        assert!(handled);
        assert_eq!(local, vec![garlic]);

        // Once the attempt has been removed, the identifier becomes inert
        // again.
        m.inner.lock().await.builds_in_flight.clear();
        assert_eq!(
            m.process_transit_gateway(&ctx, tid, &reply).await,
            (false, Vec::new()),
            "after the attempt completes the zero-hop id closes again"
        );
    }

    /// A transit outbound endpoint that meets a `DELIVERY_TUNNEL` instruction
    /// addressed to this router once dropped the message, though the local gateway
    /// path already exists in `process_transit_gateway`; for a zero-hop inbound
    /// tunnel that path yields the payload as a local delivery, while for one of
    /// our transit gateway tunnels it encrypts and forwards, and our own inbound
    /// endpoints (`allow_remote == false`) must keep dropping the message because
    /// of the possible leakage.
    #[tokio::test]
    async fn own_hash_tunnel_delivery_enters_the_local_gateway() {
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pub_key, sign_key) = keys.router_identity();
        let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
        let ctx = crate::context::RouterContext::new(
            identity,
            keys,
            i2p_config::ConfigBuilder::default().build(),
        );
        let netdb = NetDb::new();
        let m = TunnelManager::new();
        let own = *ctx.identity().ident_hash();
        let tid = m.create_zero_hop_inbound().await;
        let payload = I2npMessage {
            msg_type: I2npMessageType::TunnelBuildReply,
            payload: vec![0x11u8; 16],
        }
        .encode_full(0x0B0B, i2p_i2np::msg::default_expiration())
        .to_vec();
        let msg = i2p_crypto::tunnel_crypto::TunnelMessage {
            delivery_type: i2p_crypto::tunnel_crypto::DELIVERY_TUNNEL,
            dest_hash: Some(own),
            dest_tunnel_id: tid,
            data: payload.clone(),
        };

        // With no `LocalZeroHop` build in flight, the zero-hop identifier is inert,
        // so the re-entered delivery is dropped.
        assert!(m
            .deliver_messages(&ctx, &netdb, vec![msg.clone()], true)
            .await
            .is_empty());

        // For a transit outbound endpoint (`allow_remote = true`) with the
        // build in flight, the message re-enters the local gateway, which on
        // the zero-hop tunnel turns the build reply into a local delivery.
        m.add_zero_hop_build_attempt_for_test(0x0B0B).await;
        let local = m
            .deliver_messages(&ctx, &netdb, vec![msg.clone()], true)
            .await;
        assert_eq!(local, vec![payload]);

        // Our own inbound endpoint continues to refuse remote tunnel
        // deliveries.
        let dropped = m.deliver_messages(&ctx, &netdb, vec![msg], false).await;
        assert!(dropped.is_empty());

        // An identifier that we do not recognise has no gateway to re-enter, so
        // the message is still dropped.
        let unknown = i2p_crypto::tunnel_crypto::TunnelMessage {
            delivery_type: i2p_crypto::tunnel_crypto::DELIVERY_TUNNEL,
            dest_hash: Some(own),
            dest_tunnel_id: tid ^ 0xFFFF,
            data: vec![0x01u8; 8],
        };
        assert!(m
            .deliver_messages(&ctx, &netdb, vec![unknown], true)
            .await
            .is_empty());
    }

    /// A transit endpoint that meets an unknown next router once warned on every
    /// cell and let the whole tunnel's traffic fall away; the miss now registers a
    /// deduplicated `RouterInfo` request whose answer arrives through the ordinary
    /// `DatabaseStore` path, and a burst of such misses can start at most
    /// `MAX_ROUTERS_PER_PERIOD` lookups in each 10 s window.
    #[tokio::test]
    async fn router_delivery_for_an_unknown_router_starts_a_paced_lookup() {
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pub_key, sign_key) = keys.router_identity();
        let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
        let ctx = crate::context::RouterContext::new(
            identity,
            keys,
            i2p_config::ConfigBuilder::default().build(),
        );
        let netdb = NetDb::new();
        let m = TunnelManager::new();
        let own = *ctx.identity().ident_hash();
        let msg = |hash: [u8; 32], id: u32| i2p_crypto::tunnel_crypto::TunnelMessage {
            delivery_type: i2p_crypto::tunnel_crypto::DELIVERY_ROUTER,
            dest_hash: Some(hash),
            dest_tunnel_id: 0,
            data: I2npMessage {
                msg_type: I2npMessageType::DeliveryStatus,
                payload: id.to_be_bytes().to_vec(),
            }
            .encode_full(id, i2p_i2np::msg::now_ms() + 60_000)
            .to_vec(),
        };

        let unknown = [0xEEu8; 32];
        let delivered = m
            .deliver_messages(&ctx, &netdb, vec![msg(unknown, 1)], true)
            .await;
        assert!(delivered.is_empty(), "an unknown next hop cannot deliver");
        // Network database resolution now runs in the forward-queue drain task, so
        // the test waits for the miss to be counted and for the queue to drain.
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while m.obep_netdb_misses() < 1 || m.forward_queue_stats().items != 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the drain never counted the NetDB miss"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert!(
            ctx.router_request_pending(&unknown),
            "the miss must register a RouterInfo request"
        );

        // Two hundred distinct unknown next hops arrive in a single burst, and
        // the window admits at most `MAX_ROUTERS_PER_PERIOD` lookups, of which
        // the first miss has already taken one.
        let burst: Vec<_> = (1..=200u8)
            .filter(|i| [*i; 32] != own)
            .map(|i| msg([i; 32], i as u32))
            .collect();
        let delivered = m.deliver_messages(&ctx, &netdb, burst, true).await;
        assert!(delivered.is_empty());
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while m.obep_netdb_misses() < 201 || m.forward_queue_stats().items != 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the drain never counted the burst misses"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let registered = (1..=200u8)
            .filter(|i| [*i; 32] != own && ctx.router_request_pending(&[*i; 32]))
            .count();
        assert!(
            registered <= MAX_ROUTERS_PER_PERIOD,
            "registered {registered} lookups in one window"
        );
        assert_eq!(m.obep_netdb_misses(), 201);
    }

    /// The reply-tunnel identifiers that we advertise are remembered, so an inbound
    /// cell for an identifier we no longer own can be recognised as an answer
    /// returning home rather than being counted as generic noise.
    #[tokio::test]
    async fn advertised_reply_leases_are_remembered_and_capped() {
        let m = TunnelManager::new();
        assert!(!m.is_reply_lease_advertised(7).await);
        m.note_reply_lease(7).await;
        assert!(m.is_reply_lease_advertised(7).await);
        // The ring keeps only its newest entries, so an old advertisement ages
        // out; otherwise every stale identifier would look like a live answer.
        for tid in 1_000..1_000 + TunnelManager::REPLY_LEASE_MEMORY as u32 + 8 {
            m.note_reply_lease(tid).await;
        }
        assert!(!m.is_reply_lease_advertised(7).await);
        let newest = 1_000 + TunnelManager::REPLY_LEASE_MEMORY as u32 + 7;
        assert!(m.is_reply_lease_advertised(newest).await);
        assert_eq!(m.unknown_reply_lease_hits().await, 0);
    }

    /// Of 2026-10-09 notes that build reply keys are single-use under the
    /// specification's replay filter: the same key presented twice is a replay,
    /// while a different key is accepted.
    #[tokio::test]
    async fn build_reply_key_is_single_use() {
        let t = TunnelManager::new();
        let key = [7u8; 32];
        assert!(!t.build_reply_key_is_replay(&key).await);
        assert!(t.build_reply_key_is_replay(&key).await);
        assert!(!t.build_reply_key_is_replay(&[8u8; 32]).await);
    }

    /// The console snapshot for transit, or participating, tunnels exposes the
    /// roles, the previous and next hops where they may be shown, and the
    /// hidden endpoint columns that the published rendering convention lays
    /// out.
    #[tokio::test]
    async fn transit_snapshot_reports_role_and_hops() {
        let m = TunnelManager::new();
        let prev = [0x11u8; 32];
        let next = [0x22u8; 32];
        // A participant hop has both the previous and next hops known.
        assert!(m
            .register_transit(
                0xA1, Some(prev), next, 0x1234, [0u8; 32], [0u8; 32], false, false
            )
            .await);
        // An inbound gateway has no previous hop, since any leaseholder may
        // send to it.
        assert!(m
            .register_transit(
                0xA2, None, next, 0x1235, [0u8; 32], [0u8; 32], true, false
            )
            .await);
        // An outbound endpoint has no forward hop left to show.
        assert!(m
            .register_transit(
                0xA3, Some(prev), prev, 0x1236, [0u8; 32], [0u8; 32], false, true
            )
            .await);
        let snap = m.transit_snapshot().await;
        assert_eq!(snap.len(), 3);
        let p = snap.iter().find(|t| t.tunnel_id == 0xA1).unwrap();
        assert_eq!(p.recv_from, Some(prev));
        assert_eq!(p.next_peer, Some(next));
        assert_eq!(p.next_tunnel_id, 0x1234);
        assert!(!p.is_gateway && !p.is_endpoint);
        let g = snap.iter().find(|t| t.tunnel_id == 0xA2).unwrap();
        assert_eq!(g.recv_from, None);
        assert!(g.is_gateway);
        let e = snap.iter().find(|t| t.tunnel_id == 0xA3).unwrap();
        assert_eq!(e.next_peer, None);
        assert_eq!(e.next_tunnel_id, 0);
        assert!(e.is_endpoint);
        assert!(e.expires_ms > e.created_ms);
    }

    /// Cells belonging to different transit tunnels are processed concurrently
    /// across the 32 shards, each tunnel keeps its own forward counters, a replayed
    /// IV is dropped by the sharded filter, and `prune_expired` empties every
    /// shard.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn transit_cells_use_sharded_storage() {
        const BLOCK: usize = i2p_crypto::tunnel_crypto::TUNNEL_DATA_BLOCK_SIZE;
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pub_key, sign_key) = keys.router_identity();
        let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
        let ctx = crate::context::RouterContext::new(
            identity,
            keys,
            i2p_config::ConfigBuilder::default().build(),
        );
        let netdb = NetDb::new();
        let m = std::sync::Arc::new(TunnelManager::new());
        let ids: [u32; 8] = [
            0x1001, 0x1002, 0x1003, 0x1004, 0x1005, 0x1006, 0x1007, 0x1008,
        ];
        for (i, id) in ids.iter().enumerate() {
            assert!(m
                .register_transit(
                    *id,
                    Some([0x01u8; 32]),
                    [0x30 + i as u8; 32],
                    *id + 1,
                    [0x10 + i as u8; 32],
                    [0x20 + i as u8; 32],
                    false,
                    false,
                )
                .await);
        }
        assert_eq!(m.transit_count().await, ids.len());

        let mut tasks = Vec::new();
        for (i, id) in ids.iter().enumerate() {
            let m = m.clone();
            let ctx = ctx.clone();
            let netdb = netdb.clone();
            let id = *id;
            tasks.push(tokio::spawn(async move {
                let mut data = vec![0u8; BLOCK];
                // Every cell carries its own IV, so the sharded replay filter
                // lets each of them through.
                data[..4].copy_from_slice(&id.to_be_bytes());
                data[4..12].copy_from_slice(&(i as u64 + 1).to_be_bytes());
                let (handled, local) = m
                    .process_incoming_tunnel_data(
                        &ctx,
                        &netdb,
                        [0x01u8; 32], // This 32-byte identity is the registered previous hop.
                        TunnelDataMsg::new(id, data.clone()),
                    )
                    .await;
                assert!(handled, "a transit cell is always handled");
                assert!(local.messages.is_empty(), "a participant forwards, never delivers");
                (id, data)
            }));
        }
        let mut cells = Vec::new();
        for task in tasks {
            cells.push(task.await.expect("parallel transit cell"));
        }

        let snap = m.transit_snapshot().await;
        assert_eq!(snap.len(), ids.len());
        for row in &snap {
            assert_eq!(row.messages, 1, "tunnel {:x}", row.tunnel_id);
            assert_eq!(row.bytes, BLOCK as u64, "tunnel {:x}", row.tunnel_id);
        }

        // When the same cell arrives again, the sharded IV filter drops it
        // before any forwarding work begins.
        let (id, data) = cells[0].clone();
        let (handled, local) = m
            .process_incoming_tunnel_data(
                &ctx,
                &netdb,
                [0x01u8; 32],
                TunnelDataMsg::new(id, data),
            )
            .await;
        assert!(handled && local.messages.is_empty());
        assert_eq!(
            m.transit_snapshot()
                .await
                .iter()
                .find(|t| t.tunnel_id == id)
                .unwrap()
                .messages,
            1,
            "a replayed IV must not be forwarded twice"
        );

        // Each shard lets its own stale entries go.
        assert_eq!(
            m.transit
                .prune_expired(monotonic_ms() + TRANSIT_TUNNEL_MAX_AGE_MS + 1),
            ids.len()
        );
        assert_eq!(m.transit_count().await, 0);
        assert!(m.transit_snapshot().await.is_empty());
    }

    /// A `TunnelData` cell is accepted only from the peer that sent the build; a
    /// cell from any other peer is dropped before any layer transform, so nothing
    /// is enqueued and nothing counts as forwarded, while the registered previous
    /// hop passes through normally for both participant and endpoint.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn transit_participant_and_endpoint_reject_wrong_previous_hop() {
        const BLOCK: usize = i2p_crypto::tunnel_crypto::TUNNEL_DATA_BLOCK_SIZE;
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pub_key, sign_key) = keys.router_identity();
        let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
        let ctx = crate::context::RouterContext::new(
            identity,
            keys,
            i2p_config::ConfigBuilder::default().build(),
        );
        let netdb = NetDb::new();
        let m = TunnelManager::new();
        let prev = [0x11u8; 32];
        let next = [0x22u8; 32];
        let wrong = [0x99u8; 32];

        // On a participant hop, a cell from a stranger is dropped untouched.
        assert!(m
            .register_transit(
                0xA101,
                Some(prev),
                next,
                0xA102,
                [0x41u8; 32],
                [0x51u8; 32],
                false,
                false,
            )
            .await);
        let mut data = vec![0u8; BLOCK];
        data[..4].copy_from_slice(&[0xA1, 0xB1, 0xC1, 0xD1]);
        let (handled, local) = m
            .process_incoming_tunnel_data(
                &ctx,
                &netdb,
                wrong,
                TunnelDataMsg::new(0xA101, data.clone()),
            )
            .await;
        assert!(handled && local.messages.is_empty(), "a spoofed cell is handled and dropped");
        assert_eq!(
            m.transit_snapshot()
                .await
                .iter()
                .find(|t| t.tunnel_id == 0xA101)
                .unwrap()
                .messages,
            0,
            "a wrong previous hop must not count as forwarded"
        );
        assert_eq!(m.forward_queue_stats().enqueued, 0, "nothing enters the queue");

        // The registered previous hop passes through; its cell carries a fresh
        // IV, so the replay filter does not mistake it for a duplicate of the
        // spoofed cell.
        let mut data = vec![0u8; BLOCK];
        data[..4].copy_from_slice(&[0xA2, 0xB2, 0xC2, 0xD2]);
        let (handled, local) = m
            .process_incoming_tunnel_data(
                &ctx,
                &netdb,
                prev,
                TunnelDataMsg::new(0xA101, data),
            )
            .await;
        assert!(handled && local.messages.is_empty());
        assert_eq!(
            m.transit_snapshot()
                .await
                .iter()
                .find(|t| t.tunnel_id == 0xA101)
                .unwrap()
                .messages,
            1,
            "the previous hop's cell is forwarded"
        );
        assert_eq!(m.forward_queue_stats().enqueued, 1);

        // At the endpoint, a valid local fragment proves that the wrong peer
        // never even reached decryption, while the previous hop's cell is
        // delivered.
        let layer_key = [0x42u8; 32];
        let layer_iv_key = [0x52u8; 32];
        assert!(m
            .register_transit(
                0xA201,
                Some(prev),
                prev,
                0,
                layer_key,
                layer_iv_key,
                false,
                true,
            )
            .await);
        let frag = i2p_crypto::tunnel_crypto::encode_local_fragment(b"endpoint payload");
        // Two independently layered cells each carry a different IV, so the
        // replay filter does not take the previous-hop cell for a duplicate of
        // the spoofed one; the tunnel creator layers with the Decrypt
        // direction, and the endpoint hop undoes that layer with `encrypt`.
        let layered = |plain: &[u8]| {
            i2p_crypto::tunnel_crypto::tunnel_layer_decrypt(&layer_key, &layer_iv_key, plain)
                .expect("one layer")
        };
        let spoofed = layered(&i2p_crypto::tunnel_crypto::build_tunnel_inner_payload(
            &frag,
            &mut rand::rng(),
        ));
        let genuine = layered(&i2p_crypto::tunnel_crypto::build_tunnel_inner_payload(
            &frag,
            &mut rand::rng(),
        ));
        let (handled, local) = m
            .process_incoming_tunnel_data(
                &ctx,
                &netdb,
                wrong,
                TunnelDataMsg::new(0xA201, spoofed),
            )
            .await;
        assert!(handled && local.messages.is_empty(), "a spoofed endpoint cell is dropped");
        let (handled, local) = m
            .process_incoming_tunnel_data(
                &ctx,
                &netdb,
                prev,
                TunnelDataMsg::new(0xA201, genuine),
            )
            .await;
        assert!(handled);
        assert_eq!(local.messages.len(), 1, "the previous hop's cell is delivered");
        assert_eq!(local.messages[0], b"endpoint payload".to_vec());
    }

    /// A two-hop transit chain round-trips through the in-place forward path, in
    /// which the gateway participant hop rewrites the tunnel identifier and
    /// re-encrypts within the cell's own 1028-byte buffer, and the endpoint hop
    /// removes its layer and delivers the exact payload that the creator layered.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn multi_hop_transit_roundtrips_through_in_place_forwarding() {
        use i2p_crypto::tunnel_crypto::{
            build_tunnel_inner_payload, encode_local_fragment, tunnel_layer_decrypt,
        };
        let gateway_peer = [0xA1u8; 32];
        let endpoint_peer = [0xA2u8; 32];
        let (ctx, m) = forward_fixture(
            0x9101,
            0x9102,
            endpoint_peer,
            [0x51u8; 32],
            [0x61u8; 32],
        )
        .await;
        // The chain's endpoint hop lives on the same manager, and its next
        // identifier is irrelevant because the endpoint delivers locally.
        assert!(m
            .register_transit(
                0x9102,
                Some(gateway_peer),
                endpoint_peer,
                0,
                [0x52u8; 32],
                [0x62u8; 32],
                false,
                true,
            )
            .await);
        // The gateway forwards to the endpoint peer across a live session.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<I2npOutbound>(4);
        ctx.register_session(endpoint_peer, tx).await;

        // The creator layers the payload with the endpoint layer first and the
        // gateway layer last.
        let payload = b"multi-hop in-place payload";
        let plain = build_tunnel_inner_payload(
            &encode_local_fragment(payload),
            &mut rand::rng(),
        );
        let layered =
            tunnel_layer_decrypt(&[0x52u8; 32], &[0x62u8; 32], &plain).expect("endpoint layer");
        let cell =
            tunnel_layer_decrypt(&[0x51u8; 32], &[0x61u8; 32], &layered).expect("gateway layer");

        // At the gateway hop, the participant rewrites the identifier and
        // re-encrypts in place, and the forwarded cell is queued for the
        // endpoint peer.
        let netdb = NetDb::new();
        let (handled, local) = m
            .process_incoming_tunnel_data(
                &ctx,
                &netdb,
                [0x0Cu8; 32],
                TunnelDataMsg::new(0x9101, cell),
            )
            .await;
        assert!(handled && local.messages.is_empty());

        // The forwarded cell arrives bearing the endpoint's tunnel identifier.
        let out = tokio::time::timeout(std::time::Duration::from_secs(5), rx.recv())
            .await
            .expect("the gateway forwards the cell")
            .expect("the session channel stays open");
        let msg = match out {
            I2npOutbound::Forced { msg, .. } => msg,
            I2npOutbound::Auto(msg) => msg,
        };
        assert_eq!(msg.msg_type, I2npMessageType::TunnelData);
        let forwarded = TunnelDataMsg::from_owned_payload(msg.payload).expect("1028-byte cell");
        assert_eq!(forwarded.tunnel_id(), 0x9102);

        // The endpoint hop removes its layer and delivers the exact payload.
        let (handled, local) = m
            .process_incoming_tunnel_data(&ctx, &netdb, gateway_peer, forwarded)
            .await;
        assert!(handled);
        assert_eq!(local.messages, vec![payload.to_vec()]);
    }

    /// A gateway hop accepts only `TunnelGateway` messages, so raw `TunnelData`
    /// addressed to the gateway identifier is dropped before any layer work and
    /// never counts as forwarded.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn transit_gateway_rejects_raw_tunnel_data() {
        const BLOCK: usize = i2p_crypto::tunnel_crypto::TUNNEL_DATA_BLOCK_SIZE;
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pub_key, sign_key) = keys.router_identity();
        let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
        let ctx = crate::context::RouterContext::new(
            identity,
            keys,
            i2p_config::ConfigBuilder::default().build(),
        );
        let netdb = NetDb::new();
        let m = TunnelManager::new();
        assert!(m
            .register_transit(
                0xB101,
                None,
                [0x32u8; 32],
                0xB102,
                [0x43u8; 32],
                [0x53u8; 32],
                true,
                false,
            )
            .await);
        let mut data = vec![0u8; BLOCK];
        data[..4].copy_from_slice(&[0xB1, 0xB2, 0xB3, 0xB4]);
        let (handled, local) = m
            .process_incoming_tunnel_data(
                &ctx,
                &netdb,
                [0x77u8; 32],
                TunnelDataMsg::new(0xB101, data),
            )
            .await;
        assert!(handled && local.messages.is_empty());
        assert_eq!(
            m.transit_snapshot().await[0].messages,
            0,
            "raw TunnelData never counts as forwarded on a gateway"
        );
        assert_eq!(m.forward_queue_stats().enqueued, 0);

        // A proper `TunnelGateway` message for the same identifier enters the
        // tunnel.
        let (handled, local) = m.process_transit_gateway(&ctx, 0xB101, &[0x42u8; 8]).await;
        assert!(handled && local.is_empty());
        assert_eq!(
            m.transit_snapshot().await[0].messages,
            1,
            "the TunnelGateway message is forwarded"
        );
        assert!(m.forward_queue_stats().enqueued >= 1);
    }

    /// A multi-cell gateway message is queued atomically; when the next hop's queue
    /// has room for only part of the message, not a single fragment may enter, and
    /// the whole message is refused and counted.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn transit_gateway_drops_multi_cell_message_atomically_when_queue_lacks_room() {
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pub_key, sign_key) = keys.router_identity();
        let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
        let ctx = crate::context::RouterContext::new(
            identity,
            keys,
            i2p_config::ConfigBuilder::default().build(),
        );
        let m = TunnelManager::new();
        let next = [0x42u8; 32];
        assert!(m
            .register_transit(
                0xC101,
                None,
                next,
                0xC102,
                [0x44u8; 32],
                [0x54u8; 32],
                true,
                false,
            )
            .await);

        // The next hop's per-hop budget is filled until only three cells of
        // room remain.
        let fill = FORWARD_QUEUE_MAX_PER_PEER - 3;
        let now = now_ms();
        {
            let mut g = m
                .forward
                .shard(&next)
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for _ in 0..fill {
                let item = ForwardItem {
                    peer: next,
                    msg: I2npOutbound::Auto(I2npMessage {
                        msg_type: I2npMessageType::TunnelData,
                        payload: vec![0u8; 1024],
                    }),
                    bytes: 1024,
                    role: ForwardRole::Participant,
                    deadline_source: DeadlineSource::LocalHold,
                    tunnel_id: 0xFFFF,
                    generation: 1,
                    deadline_ms: now + FORWARD_HOLD_MAX_MS,
                    enqueued: std::time::Instant::now(),
                    rollback: None,
                };
                assert_eq!(
                    g.push(item, now, &m.forward.counters),
                    ForwardOutcome::Queued
                );
            }
        }
        assert_eq!(m.forward_queue_stats().items, fill);

        // The payload is worth four cells: each fragment carries at most
        // `TUNNEL_DATA_MAX_PAYLOAD_SIZE - 7 = 996` bytes, so 4 * 996 = 3984
        // fills exactly four cells.
        let contents = vec![0x5Au8; 3984];
        let (handled, local) = m.process_transit_gateway(&ctx, 0xC101, &contents).await;
        assert!(handled && local.is_empty());
        let snap = m.forward_queue_stats();
        assert_eq!(snap.items, fill, "not one fragment of the message may enter");
        assert_eq!(snap.enqueued, fill as u64, "the refused batch is not enqueued");
        assert_eq!(snap.refused_full, 4, "the whole batch is refused and counted per cell");
        assert_eq!(
            m.transit_snapshot().await[0].messages,
            0,
            "a fully refused message is not a forward"
        );

        // When four slots are freed, the same message enters whole.
        {
            let mut g = m
                .forward
                .shard(&next)
                .lock()
                .unwrap_or_else(|e| e.into_inner());
            for _ in 0..4 {
                assert!(
                    g.pop(&next, now, &m.forward.counters).is_some(),
                    "a live item is popped"
                );
            }
        }
        let (handled, local) = m.process_transit_gateway(&ctx, 0xC101, &contents).await;
        assert!(handled && local.is_empty());
        let snap = m.forward_queue_stats();
        assert_eq!(snap.enqueued, fill as u64 + 4, "the four cells enter as one batch");
        assert_eq!(snap.refused_full, 4, "the accepted batch adds no refusal");
        assert_eq!(
            m.transit_snapshot().await[0].messages,
            1,
            "the accepted message counts once"
        );
    }

    /// A transit cell is handled while a client-path caller holds `inner`, since
    /// neither the forwarding path nor the console snapshot may queue behind the
    /// client-path lock.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn transit_cell_does_not_wait_for_the_inner_lock() {
        const BLOCK: usize = i2p_crypto::tunnel_crypto::TUNNEL_DATA_BLOCK_SIZE;
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pub_key, sign_key) = keys.router_identity();
        let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
        let ctx = crate::context::RouterContext::new(
            identity,
            keys,
            i2p_config::ConfigBuilder::default().build(),
        );
        let netdb = NetDb::new();
        let m = TunnelManager::new();
        assert!(m
            .register_transit(
                0x2001,
                Some([0x01u8; 32]),
                [0x31u8; 32],
                0x2002,
                [0x11u8; 32],
                [0x21u8; 32],
                false,
                false,
            )
            .await);
        let mut data = vec![0u8; BLOCK];
        data[..4].copy_from_slice(&[9, 9, 9, 9]);

        // A slow client-path query is simulated holding the manager lock.
        let guard = m.inner.lock().await;
        let handled = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            m.process_incoming_tunnel_data(
                &ctx,
                &netdb,
                [0x01u8; 32],
                TunnelDataMsg::new(0x2001, data),
            ),
        )
        .await;
        let count = m.transit_count().await;
        drop(guard);

        let (handled, local) = handled.expect("a transit cell must not wait for the inner lock");
        assert!(handled && local.messages.is_empty());
        assert_eq!(count, 1);
        assert_eq!(m.transit_snapshot().await[0].messages, 1);
    }

    /// A transit cell whose next hop is backlogged is dropped at once rather than
    /// blocking the inbound lane for as long as `SESSION_SEND_TIMEOUT`; once the
    /// hop drains, the same tunnel forwards again.
    #[tokio::test]
    async fn transit_cell_to_a_backlogged_hop_is_dropped_not_stalled() {
        const BLOCK: usize = i2p_crypto::tunnel_crypto::TUNNEL_DATA_BLOCK_SIZE;
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pub_key, sign_key) = keys.router_identity();
        let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
        let ctx = crate::context::RouterContext::new(
            identity,
            keys,
            i2p_config::ConfigBuilder::default().build(),
        );
        let netdb = NetDb::new();
        let m = TunnelManager::new();
        let next_hop = [0x71u8; 32];
        assert!(m
            .register_transit(
                0x3001,
                Some([0x01u8; 32]),
                next_hop,
                0x3002,
                [0x12u8; 32],
                [0x22u8; 32],
                false,
                false,
            )
            .await);

        // A session channel that is half full is not accepting work at our
        // rate, so the gate must fire; one resident message occupies the
        // two-slot channel.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<I2npOutbound>(2);
        tx.send(I2npOutbound::Auto(I2npMessage {
            msg_type: I2npMessageType::TunnelData,
            payload: vec![0u8; 4],
        }))
        .await
        .expect("the channel accepts the first message");
        ctx.register_session(next_hop, tx).await;
        assert!(ctx.is_backlogged(&next_hop).await);

        let mut data = vec![0u8; BLOCK];
        data[..4].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD]);
        let (handled, local) = tokio::time::timeout(
            std::time::Duration::from_millis(500),
            m.process_incoming_tunnel_data(
                &ctx,
                &netdb,
                [0x01u8; 32],
                TunnelDataMsg::new(0x3001, data),
            ),
        )
        .await
        .expect("a backlogged next hop must not stall the inbound lane");
        assert!(handled && local.messages.is_empty());
        // The backlog verdict now belongs to the drain task, since the inline check
        // was its duplicate, so the drop is counted a moment after the enqueue
        // returns.
        let started = std::time::Instant::now();
        while m.send_counters().await.1 == 0 {
            assert!(
                started.elapsed() < std::time::Duration::from_millis(1000),
                "the backlogged drop is counted"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(m.send_counters().await.1, 1, "the drop is counted");
        assert_eq!(
            m.transit_snapshot().await[0].messages, 1,
            "the queue accepted the cell; only a refusal by a full queue is not \
             counted as forwarded (TUN-21)"
        );
        // The cell was never queued behind the resident message at all.
        assert!(rx.try_recv().is_ok());
        assert!(rx.try_recv().is_err());

        // Once the hop has drained and its receiver still lives, the tunnel
        // forwards again.
        let mut data = vec![0u8; BLOCK];
        data[..4].copy_from_slice(&[0x11, 0x22, 0x33, 0x44]);
        let (handled, local) = m
            .process_incoming_tunnel_data(
                &ctx,
                &netdb,
                [0x01u8; 32],
                TunnelDataMsg::new(0x3001, data),
            )
            .await;
        assert!(handled && local.messages.is_empty());
        assert_eq!(m.transit_snapshot().await[0].messages, 2);
    }

    /// On the inbound data path, each hop applies its layer while forwarding,
    /// and the destination, which is us, removes all layers beginning with the
    /// last hop and recovers the plaintext fragment stream, as the reference
    /// inbound tunnel handling does.
    #[test]
    fn inbound_endpoint_unwraps_all_layers() {
        use i2p_crypto::tunnel_crypto::{
            build_tunnel_inner_payload, encode_local_fragment, parse_fragments,
            tunnel_layer_encrypt, DELIVERY_LOCAL,
        };
        use rand::Rng;
        let mut rng = rand::rng();
        let frag = encode_local_fragment(b"hello tunnel");
        let plain = build_tunnel_inner_payload(&frag, &mut rng);

        let mut k1 = [0u8; 32];
        let mut iv1 = [0u8; 32];
        let mut k2 = [0u8; 32];
        let mut iv2 = [0u8; 32];
        rng.fill_bytes(&mut k1);
        rng.fill_bytes(&mut iv1);
        rng.fill_bytes(&mut k2);
        rng.fill_bytes(&mut iv2);

        // The data flows thus: the gateway applies its layer, then the last hop
        // applies its own, and the last hop forwards the result to us.
        let l1 = tunnel_layer_encrypt(&k1, &iv1, &plain).unwrap();
        let l2 = tunnel_layer_encrypt(&k2, &iv2, &l1).unwrap();

        // The keys follow gateway-to-endpoint order, as carried by
        // `InboundTunnelState::layer_keys`.
        let keys: Vec<i2p_crypto::tunnel_crypto::LayerCipher> = vec![
            i2p_crypto::tunnel_crypto::LayerCipher::new(&k1, &iv1),
            i2p_crypto::tunnel_crypto::LayerCipher::new(&k2, &iv2),
        ];
        let unwrapped = TunnelManager::unwrap_inbound_region(&keys, &l2).unwrap();
        let parsed = parse_fragments(&unwrapped);
        assert_eq!(parsed.len(), 1);
        assert_eq!(parsed[0].delivery_type, DELIVERY_LOCAL);
        assert_eq!(parsed[0].data, b"hello tunnel".to_vec());

        // As a sanity check, a single wrong layer order must fail to decode.
        let keys_reversed: Vec<i2p_crypto::tunnel_crypto::LayerCipher> = vec![
            i2p_crypto::tunnel_crypto::LayerCipher::new(&k2, &iv2),
            i2p_crypto::tunnel_crypto::LayerCipher::new(&k1, &iv1),
        ];
        assert!(TunnelManager::unwrap_inbound_region(&keys_reversed, &l2).is_none());
    }

    /// An established inbound tunnel is keyed by our own endpoint receive
    /// identifier, the one the last hop forwards cells, and not by the gateway's
    /// receive identifier, while its lifetime is anchored at the build request
    /// rather than at the confirmation; a cell addressed to the endpoint identifier
    /// is therefore delivered, and the same cell addressed to the gateway
    /// identifier is not ours.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn promoted_inbound_receives_cells_on_its_endpoint_id_only() {
        use i2p_crypto::tunnel_crypto::{
            build_tunnel_inner_payload, encode_local_fragment, tunnel_layer_encrypt,
        };
        use i2p_i2np::tunnel_build::{
            create_build_response, encrypt_request_record, BuildHop, TUNNEL_BUILD_RECORD_SIZE,
        };

        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pub_key, sign_key) = keys.router_identity();
        let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
        let ctx = crate::context::RouterContext::new(
            identity,
            keys,
            i2p_config::ConfigBuilder::default().build(),
        );
        let netdb = NetDb::new();
        let profiles = crate::profiles::PeerProfiles::default();
        let m = TunnelManager::new();

        // One real hop is enough: its x25519 key lets the reply record unwind,
        // and its layer key is what a gateway applies before forwarding to us.
        let secret = x25519_dalek::StaticSecret::from([9u8; 32]);
        let hop = BuildHop {
            to_peer: [0x51u8; 32],
            encryption_pub: x25519_dalek::PublicKey::from(&secret).to_bytes(),
            tunnel_id: 0x0A0A,
            next_tunnel_id: 0,
            next_ident: [0x52u8; 32],
            is_gateway: true,
            is_endpoint: true,
        };
        let build_id = 0x5151u32;
        let endpoint_tid = 0x5152u32;
        assert_ne!(hop.tunnel_id, endpoint_tid, "the two ids must differ");
        let onion = encrypt_request_record(&hop, build_id, 1, &mut rand::rng());
        let layer_key = [0x33u8; 32];
        let layer_iv_key = [0x44u8; 32];
        let created_ms = now_ms().saturating_sub(5_000);
        {
            let mut g = m.inner.lock().await;
            g.insert_pending_inbound(
                build_id,
                PendingInbound {
                    pool: TEST_POOL,
                    gateway_ident: hop.to_peer,
                    gateway_tunnel_id: hop.tunnel_id,
                    endpoint_tunnel_id: endpoint_tid,
                    hop_onions: Arc::new(vec![onion.clone()]),
                    record_hop_of: Arc::new(vec![0]),
                    hop_meta: vec![HopMeta {
                        tunnel_id: hop.tunnel_id,
                        next_tunnel_id: 0,
                        peer_key: hop.to_peer,
                        layer_key,
                        layer_iv_key,
                        version: "0.9.60".to_string(),
                    }],
                    created_ms,
                    short_keys: None,
                    phony_check: None,
                },
            );
        }
        let mut records = [[0u8; TUNNEL_BUILD_RECORD_SIZE]];
        let num = records.len();
        create_build_response(
            &mut records,
            num,
            0,
            &onion.state,
            &onion.reply_key,
            &onion.reply_iv,
            0,
        );
        let records: Vec<TunnelBuildRecord> = records.into_iter().map(TunnelBuildRecord).collect();
        assert!(
            m.handle_forwarded_inbound_reply(build_id, &records, &profiles)
                .await
                .0,
            "the accepted reply promotes the pending inbound build"
        );
        {
            let g = m.inner.lock().await;
            let s = g
                .inbound
                .get(&endpoint_tid)
                .expect("installed under our endpoint id");
            assert_eq!(s.gateway_tunnel_id, hop.tunnel_id);
            assert_eq!(s.endpoint_tunnel_id, endpoint_tid);
            assert_eq!(
                g.inbound_by_build.get(&build_id).copied(),
                Some(endpoint_tid),
                "build id maps to the endpoint id"
            );
            assert_eq!(
                s.created_ms, created_ms,
                "the lifetime starts at the build request"
            );
            assert!(s.promoted_ms.unwrap_or(0) >= created_ms);
            assert!(
                !g.inbound.contains_key(&hop.tunnel_id),
                "the gateway id must not be a delivery key"
            );
        }

        // A cell that the gateway layered and addressed to our endpoint
        // identifier is delivered locally.
        let frag = encode_local_fragment(b"tun-01 payload");
        let plain = build_tunnel_inner_payload(&frag, &mut rand::rng());
        let cell = tunnel_layer_encrypt(&layer_key, &layer_iv_key, &plain).expect("one layer");
        let (handled, local) = m
            .process_incoming_tunnel_data(
                &ctx,
                &netdb,
                hop.to_peer,
                TunnelDataMsg::new(endpoint_tid, cell),
            )
            .await;
        assert!(handled);
        assert_eq!(local.messages.len(), 1, "the endpoint decrypts and delivers");
        assert_eq!(m.unknown_inbound_data().await, 0);

        // The same payload addressed to the gateway identifier is not ours,
        // because the gateway listens on that identifier and we do not.
        let plain = build_tunnel_inner_payload(&frag, &mut rand::rng());
        let cell = tunnel_layer_encrypt(&layer_key, &layer_iv_key, &plain).expect("one layer");
        let (handled, local) = m
            .process_incoming_tunnel_data(
                &ctx,
                &netdb,
                hop.to_peer,
                TunnelDataMsg::new(hop.tunnel_id, cell),
            )
            .await;
        assert!(!handled, "a cell for the gateway id is not ours");
        assert!(local.messages.is_empty(), "nothing is delivered for the gateway id");
        assert_eq!(m.unknown_inbound_data().await, 1);
    }

    /// The published hop-configuration invariant holds: every hop forwards with
    /// the next hop's receive identifier, the inbound last hop receives a fresh
    /// random delivery identifier on which the creator listens, and the
    /// outbound last hop keeps its reply-hop values.
    #[test]
    fn chain_hop_tunnel_ids_invariant() {
        use i2p_i2np::tunnel_build::BuildHop;
        fn make_hop(tid: u32, next_tid: u32) -> BuildHop {
            BuildHop {
                to_peer: [1u8; 32],
                encryption_pub: [2u8; 32],
                tunnel_id: tid,
                next_tunnel_id: next_tid,
                next_ident: [3u8; 32],
                is_gateway: false,
                is_endpoint: false,
            }
        }
        let mut rng = rand::rng();

        // The inbound chain lists 11, then 22, then 33, and finally a fresh
        // random delivery identifier.
        let mut hops = vec![make_hop(11, 0), make_hop(22, 0), make_hop(33, 0xAAAA_AAAA)];
        TunnelManager::chain_hop_tunnel_ids(&mut hops, true, &mut rng);
        assert_eq!(hops[0].next_tunnel_id, 22);
        assert_eq!(hops[1].next_tunnel_id, 33);
        assert_ne!(hops[2].next_tunnel_id, 0);
        assert_ne!(hops[2].next_tunnel_id, 0xAAAA_AAAA);

        // On the outbound chain the last hop keeps its reply-hop values.
        let mut hops = vec![make_hop(11, 0), make_hop(22, 0), make_hop(33, 0xBBBB_BBBB)];
        TunnelManager::chain_hop_tunnel_ids(&mut hops, false, &mut rng);
        assert_eq!(hops[0].next_tunnel_id, 22);
        assert_eq!(hops[1].next_tunnel_id, 33);
        assert_eq!(hops[2].next_tunnel_id, 0xBBBB_BBBB);
    }

    /// In the reference selection rule, a failed tunnel's replacement reuses
    /// its exact hop chain, outbound and inbound alike, while unknown
    /// identifiers report `None`.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn replacement_chains_are_exposed() {
        let m = TunnelManager::new();
        let peer = [0xAAu8; 32];
        let gw = [0xBBu8; 32];
        {
            let mut g = m.inner.lock().await;
            g.active.insert(10, mk_out_tunnel(10, peer));
            let mut inb = mk_in_tunnel(20, gw, 0x1234);
            inb.hops = vec![mk_hop(gw)];
            install_fixture_inbound(&mut g, inb);
        }
        assert_eq!(m.outbound_chain(10).await, Some(vec![peer]));
        assert_eq!(m.inbound_chain(20).await, Some(vec![gw]));
        assert!(m.outbound_chain(999).await.is_none());
        assert!(m.inbound_chain(998).await.is_none());
    }

    /// In the reference pool testing rule, a matching response records the
    /// latency for both tunnels and clears the pending state.
    #[tokio::test]
    async fn tunnel_test_updates_latency() {
        let m = TunnelManager::new();
        let payload;
        {
            let mut g = m.inner.lock().await;
            // The reply is only accepted for the rows that the test measured, so
            // both legs are installed for real.
            g.install_outbound(mk_out_tunnel(11, [0x11u8; 32]));
            g.install_inbound(mk_in_tunnel(22, [0x22u8; 32], 0x0022));
            let entry = test_entry(&g, 11, 22, [0x11; 32], now_ms());
            // The monotonic clock baseline is initialized first, and then the
            // test message is treated as though it had been timestamped a
            // moment ago.
            let _ = monotonic_us();
            payload = sealed_payload(&entry, 7, monotonic_us().saturating_sub(2_000));
            g.tests.insert(7, entry);
        }
        assert!(m.process_tunnel_test(&payload, Some(22), None).await);
        {
            let g = m.inner.lock().await;
            assert!(g
                .quality
                .get(&11)
                .map(|q| q.ewma_rtt_us >= 1_000 && q.samples == 1)
                .unwrap_or(false));
            assert!(g.quality.contains_key(&22));
            assert!(g.tests.is_empty());
        }
        // An unknown test identifier is ignored.
        assert!(!m.process_tunnel_test(&payload, Some(22), None).await);
    }

    /// A test that is forged, that arrives without inbound-tunnel provenance, or
    /// that comes through another tunnel is dropped, and such a failure must not
    /// cancel the real probe.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn a_test_from_an_unexpected_path_is_rejected() {
        let m = TunnelManager::new();
        let payload;
        {
            let mut g = m.inner.lock().await;
            g.install_outbound(mk_out_tunnel(11, [0x11u8; 32]));
            g.install_inbound(mk_in_tunnel(22, [0x22u8; 32], 0x0022));
            let entry = test_entry(&g, 11, 22, [0x11; 32], now_ms());
            payload = sealed_payload(&entry, 7, monotonic_us());
            g.tests.insert(7, entry);
        }
        // A plaintext payload bearing the right identifier follows the format
        // used before 1.2.
        let mut plain = Vec::new();
        plain.extend_from_slice(&7u32.to_be_bytes());
        plain.extend_from_slice(&0u64.to_be_bytes());
        assert!(!m.process_tunnel_test(&plain, Some(22), None).await);
        // The ciphertext is correct, but it is not carried by the tested
        // tunnel.
        assert!(!m.process_tunnel_test(&payload, None, None).await);
        assert!(!m.process_tunnel_test(&payload, Some(99), None).await);
        // One flipped ciphertext byte is enough to fail the authentication tag.
        let mut tampered = payload.clone();
        let last = tampered.len() - 1;
        tampered[last] ^= 0x01;
        assert!(!m.process_tunnel_test(&tampered, Some(22), None).await);
        assert!(
            m.inner.lock().await.tests.contains_key(&7),
            "rejected copies must not consume the pending probe"
        );
        assert!(m.process_tunnel_test(&payload, Some(22), None).await);
        assert!(m.inner.lock().await.tests.is_empty());
    }

    /// A pair test is charged to both legs, yet `min_rtt_us` retains the best
    /// partner combination, so one slow inbound must not hide a fast outbound.
    #[tokio::test]
    async fn tunnel_quality_triangulates_a_fast_leg() {
        let m = TunnelManager::new();
        let now = now_ms();
        {
            let mut g = m.inner.lock().await;
            // One outbound is tested against two different inbounds; the reply is
            // only accepted for rows that are installed, so those rows exist for
            // real here.
            g.install_outbound(mk_out_tunnel(1, [0x01u8; 32]));
            for build in [2u32, 3] {
                g.install_inbound(mk_in_tunnel(build, [build as u8; 32], 0x1000 + build));
            }
            let out = TunnelRow {
                build: 1,
                generation: g.active[&1].generation,
            };
            let inn = |g: &TunnelManagerInner, build: u32| TunnelRow {
                build,
                generation: g
                    .inbound_by_build
                    .get(&build)
                    .and_then(|tid| g.inbound.get(tid))
                    .map_or(0, |s| s.generation),
            };
            let (in2, in3) = (inn(&g, 2), inn(&g, 3));
            // `out_1` is tested first with a slow inbound and then with a fast
            // one.
            TunnelManager::record_pair_quality(&mut g, out, in2, 3_000_000, now);
            TunnelManager::record_pair_quality(&mut g, out, in3, 850_000, now);
            assert_eq!(g.quality[&1].min_rtt_us, 850_000, "out_1 keeps its best leg");
            assert_eq!(g.quality[&1].samples, 2);
            assert_eq!(
                g.quality[&2].min_rtt_us, 3_000_000,
                "the slow inbound keeps its own sample"
            );
            assert_eq!(g.quality[&3].min_rtt_us, 850_000);
            // The EWMA nevertheless averages both samples.
            assert_eq!(g.quality[&1].ewma_rtt_us, (3_000_000 * 3 + 850_000) / 4);
        }
    }

    /// Tunnels that have never been tested are picked for a test first, while a
    /// pair holding a fresh confirmation and no strikes spends no test slot at all.
    #[tokio::test]
    async fn untested_tunnels_are_probed_before_a_fresh_pair() {
        let now = now_ms();
        let mut quality: HashMap<u32, TunnelQuality> = HashMap::new();
        // This tunnel was tested long ago, so its sample is stale, and its
        // latency is the second best.
        quality.insert(
            1,
            TunnelQuality {
                ewma_rtt_us: 500_000,
                min_rtt_us: 480_000,
                samples: 4,
                last_ok_ms: now.saturating_sub(60_000),
                stream_loss_strikes: 0,
            },
        );
        // This pair was confirmed three seconds ago and needs no new test.
        quality.insert(
            2,
            TunnelQuality {
                ewma_rtt_us: 100_000,
                min_rtt_us: 90_000,
                samples: 2,
                last_ok_ms: now.saturating_sub(3_000),
                stream_loss_strikes: 0,
            },
        );
        // This tunnel has never been tested.
        quality.insert(3, TunnelQuality::default());

        let no_failures: HashMap<u32, u32> = HashMap::new();
        assert_eq!(
            order_test_candidates(&[1, 2, 3], &quality, &no_failures, now, true),
            vec![3, 1],
            "the newcomer ranks first and the fresh tunnel is skipped"
        );
        // When no untested or suspect tunnel remains, nothing is probed.
        quality.remove(&3);
        assert_eq!(
            order_test_candidates(&[1, 2], &quality, &no_failures, now, true),
            vec![1]
        );
        // A suspect tunnel ranks for a test even when its last test is still
        // fresh.
        let mut failures: HashMap<u32, u32> = HashMap::new();
        failures.insert(2, 1);
        assert_eq!(
            order_test_candidates(&[1, 2], &quality, &failures, now, true),
            vec![2, 1]
        );
    }

    /// The 15 s freshness rule belongs to the pair, and applying it arm by arm once
    /// returned no pair at all while the other arm was live, so a newcomer never
    /// received its first sample during traffic and could not leave `Tier B`.
    #[cfg(feature = "spec-tunnels")]
    #[test]
    fn a_fresh_partner_does_not_block_a_new_tunnel_test() {
        let now = 1_000_000u64;
        let failures: HashMap<u32, u32> = HashMap::new();
        let mut quality: HashMap<u32, TunnelQuality> = HashMap::new();
        // The inbound delivered a cell one second ago and is fresh and healthy.
        quality.insert(
            7,
            TunnelQuality {
                samples: 3,
                last_ok_ms: now.saturating_sub(1_000),
                ..Default::default()
            },
        );
        // The outbound has never been tested.
        quality.insert(9, TunnelQuality::default());

        let (out, inn) = rank_test_pair_arms(vec![9], vec![7], &quality, &failures, now);
        assert_eq!(out, vec![9], "the newcomer still needs its first sample");
        assert_eq!(
            inn,
            vec![7],
            "a fresh partner must stay available for the arm under test"
        );

        // Both arms were confirmed recently, so there is nothing to test.
        quality.insert(
            9,
            TunnelQuality {
                samples: 2,
                last_ok_ms: now.saturating_sub(500),
                ..Default::default()
            },
        );
        let (out, inn) = rank_test_pair_arms(vec![9], vec![7], &quality, &failures, now);
        assert!(
            out.is_empty() && inn.is_empty(),
            "a fully fresh pair must not spend a test slot"
        );
    }

    /// The reference selection walks the pool with a cursor, while the retired
    /// rule drew a random start inside the lower half of the identifier range;
    /// because build identifiers are random, that confined every pick to an
    /// arbitrary but fixed half of the pool, so half the tunnels never carried
    /// a byte, and here six established tunnels must all be picked before any
    /// repeats.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn round_robin_uses_every_established_tunnel() {
        let m = TunnelManager::new();
        let ids = [10u32, 20, 30, 40, 50, 60];
        {
            let mut g = m.inner.lock().await;
            for id in ids {
                g.active.insert(id, mk_out_tunnel(id, [id as u8; 32]));
            }
        }
        let mut seen = std::collections::HashSet::new();
        for _ in 0..ids.len() {
            let (id, _) = m
                .next_outbound_for_send(Some(&TEST_POOL), &[])
                .await
                .expect("a tunnel");
            assert!(
                seen.insert(id),
                "tunnel {id} was picked twice before the pool was walked"
            );
        }
        assert_eq!(seen.len(), ids.len(), "every tunnel must carry traffic");
    }

    /// This is the counterpart of the reference validity rule: a pinned tunnel
    /// is reused only while it is established, not expiring and not suspect,
    /// since the reference behaviour drops a tunnel at creation + 660 s, which
    /// leaves the last 60 s as a black hole.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn outbound_ready_rejects_expiring_and_suspect_tunnels() {
        let m = TunnelManager::new();
        {
            let mut g = m.inner.lock().await;
            g.active.insert(10, mk_out_tunnel(10, [0xAAu8; 32]));
            // The tunnel was established 610 s ago, which places it inside the
            // last minute before the hops drop it.
            let mut old = mk_out_tunnel(20, [0xBBu8; 32]);
            old.created_ms = i2p_i2np::msg::now_ms() - 610_000;
            g.active.insert(20, old);
            g.active.insert(30, mk_out_tunnel(30, [0xCCu8; 32]));
        }
        assert_eq!(m.outbound_ready(10, &TEST_POOL).await, Some([0xAAu8; 32]));
        assert_eq!(
            m.outbound_ready(20, &TEST_POOL).await,
            None,
            "expiring tunnel"
        );
        assert_eq!(m.outbound_ready(999, &TEST_POOL).await, None, "unknown tunnel");
        {
            let mut g = m.inner.lock().await;
            g.test_failures
                .insert(30, TunnelManager::TEST_FAILURES_TO_FAIL);
        }
        assert_eq!(
            m.outbound_ready(30, &TEST_POOL).await,
            None,
            "suspect tunnel"
        );
    }

    /// A struck pin is dropped while the same pool holds a healthy alternative, so
    /// a stream does not ride a retransmitting tunnel, though the last tunnel of a
    /// pool keeps serving.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn outbound_ready_drops_a_struck_pin_while_a_healthy_neighbour_exists() {
        let m = TunnelManager::new();
        {
            let mut g = m.inner.lock().await;
            g.active.insert(10, mk_out_tunnel(10, [0xAAu8; 32]));
            g.active.insert(20, mk_out_tunnel(20, [0xBBu8; 32]));
            g.quality.insert(
                10,
                TunnelQuality {
                    ewma_rtt_us: 900_000,
                    min_rtt_us: 900_000,
                    samples: 2,
                    last_ok_ms: now_ms(),
                    stream_loss_strikes: 1,
                },
            );
        }
        assert_eq!(
            m.outbound_ready(10, &TEST_POOL).await,
            None,
            "a streaming-loss strike hands the pin to the healthy neighbour"
        );
        assert_eq!(m.outbound_ready(20, &TEST_POOL).await, Some([0xBBu8; 32]));

        // A single failed test counts as a strike as well, even below the
        // suspect threshold.
        {
            let mut g = m.inner.lock().await;
            g.quality.get_mut(&10).expect("row").stream_loss_strikes = 0;
            g.test_failures.insert(10, 1);
        }
        assert_eq!(
            m.outbound_ready(10, &TEST_POOL).await,
            None,
            "one failed test is a strike"
        );

        // The last tunnel of the pool keeps its pin, because degraded service
        // is better than none.
        {
            let mut g = m.inner.lock().await;
            g.active.remove(&20);
        }
        assert_eq!(m.outbound_ready(10, &TEST_POOL).await, Some([0xAAu8; 32]));

        // A failed hand-off counts as a strike as well.
        {
            let mut g = m.inner.lock().await;
            g.test_failures.remove(&10);
            g.active.insert(20, mk_out_tunnel(20, [0xBBu8; 32]));
            if let Some(t) = g.active.get_mut(&10) {
                t.send_failed = 1;
            }
        }
        assert_eq!(
            m.outbound_ready(10, &TEST_POOL).await,
            None,
            "a failed hand-off is a strike"
        );
    }

    /// Streaming feedback moves a tunnel into the struck tier, where it remains
    /// until a confirmation or a passing test clears it.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn stream_loss_strikes_accumulate_and_a_confirmation_clears_them() {
        let m = TunnelManager::new();
        {
            let mut g = m.inner.lock().await;
            g.active.insert(10, mk_out_tunnel(10, [0xAAu8; 32]));
        }
        m.note_stream_loss(10).await;
        m.note_stream_loss(10).await;
        assert_eq!(m.quality_row(10).await.map(|q| q.stream_loss_strikes), Some(2));
        m.note_outbound_confirmed(10).await;
        let q = m.quality_row(10).await.expect("row");
        assert_eq!(q.stream_loss_strikes, 0, "a confirmation clears the strikes");
        assert!(now_ms().saturating_sub(q.last_ok_ms) < 5_000, "and refreshes last_ok");

        // A stale pin naming a tunnel that is already gone must not create a
        // row.
        m.note_stream_loss(999).await;
        assert!(m.quality_row(999).await.is_none());
    }

    /// `pick_established_any` follows the reference next-tunnel lookup: it
    /// never returns the excluded tunnel while alternatives exist, and falls
    /// back to that tunnel otherwise.
    #[test]
    fn pick_established_respects_excluded() {
        let ids = vec![1u32, 2, 3, 4];
        let fit: HashMap<u32, TunnelFitness> = HashMap::new();
        for _ in 0..20 {
            let pick = TunnelManager::pick_established_any(&ids, &fit, &[1]).unwrap();
            assert_ne!(pick, 1);
        }
        let only = vec![9u32];
        assert_eq!(
            TunnelManager::pick_established_any(&only, &fit, &[9]),
            Some(9)
        );
        assert_eq!(
            TunnelManager::pick_established_any(&[], &fit, &[]),
            None
        );
    }

    /// The reference selection is round-robin over the whole pool, whereas the
    /// retired rule drew a random start inside the lower half of the identifier
    /// range, and because build identifiers are random, that pinned every pick
    /// to an arbitrary but fixed half, leaving the other half idle for its
    /// whole life; the cursor must reach every tunnel before it repeats one.
    ///
    /// Every tunnel here is untested, so all of them sit in Tier B, and the honest
    /// round-robin of must walk the whole pool.
    #[test]
    fn round_robin_walks_the_whole_pool() {
        let ids = vec![7u32, 11, 23, 42, 99, 1234];
        let fit: HashMap<u32, TunnelFitness> = HashMap::new();
        let mut cursor = 0usize;
        let mut seen = std::collections::HashSet::new();
        for _ in 0..ids.len() {
            let (id, idx) = TunnelManager::pick_established(&ids, &fit, &[], cursor).unwrap();
            assert!(seen.insert(id), "a tunnel was picked twice before the pool was walked");
            cursor = idx + 1;
        }
        assert_eq!(seen.len(), ids.len(), "every tunnel must carry traffic");
    }

    /// A test helper builds a `TunnelFitness` map in which every listed tunnel
    /// holds two test samples at `eff_rtt_us` and no strikes.
    #[cfg(feature = "spec-tunnels")]
    fn fitness(samples: &[(u32, u64)]) -> HashMap<u32, TunnelFitness> {
        samples
            .iter()
            .map(|&(id, eff_rtt_us)| {
                (
                    id,
                    TunnelFitness {
                        samples: 2,
                        eff_rtt_us,
                        struck: false,
                        allocated_bw_kbps: None,
                    },
                )
            })
            .collect()
    }

    /// The retired rule cut at a fixed 750 ms, which a pool of 900 ms and 3400 ms
    /// round trips always failed, so the crawling tunnel took half the traffic; the
    /// tiers are now relative to the pool's own best tunnel, and 1050 ms lies
    /// inside the leader window of 900 ms (135 %, that is 1215 ms), whereas 3400 ms
    /// does not.
    #[test]
    fn relative_tiers_keep_a_slow_tunnel_out_of_the_rotation() {
        let ids = vec![1u32, 2, 3];
        let fit = fitness(&[(1, 900_000), (2, 1_050_000), (3, 3_400_000)]);
        let mut cursor = 0usize;
        let mut picked = Vec::new();
        for _ in 0..20 {
            let (id, idx) = TunnelManager::pick_established(&ids, &fit, &[], cursor).unwrap();
            picked.push(id);
            cursor = idx + 1;
        }
        assert!(
            picked.iter().all(|id| *id != 3),
            "the 3400 ms tunnel must not take traffic while the leaders are live: {picked:?}"
        );
        assert_eq!(picked[0], 1);
        assert_eq!(picked[1], 2, "the two leaders alternate in pool order");

        // A proven tunnel beats an untested newcomer at any cursor, since the
        // newcomer remains in Tier B until it has a sample of its own.
        let ids = vec![1u32, 2];
        let mut fit = fitness(&[(1, 950_000)]);
        fit.insert(2, TunnelFitness::default());
        for start in 0..4 {
            let (id, _) = TunnelManager::pick_established(&ids, &fit, &[], start).unwrap();
            assert_eq!(id, 1, "Tier A must win from start {start}");
        }

        // Even a struck tunnel is better than no tunnel at all.
        let mut fit = fitness(&[(1, 950_000)]);
        fit.get_mut(&1).expect("row").struck = true;
        let (id, _) = TunnelManager::pick_established(&[1], &fit, &[], 0).unwrap();
        assert_eq!(id, 1, "a struck tunnel beats no tunnel");
    }

    #[cfg(feature = "spec-tunnels")]
    fn mk_hop(peer: [u8; 32]) -> HopMeta {
        HopMeta {
            tunnel_id: 1,
            next_tunnel_id: 2,
            peer_key: peer,
            layer_key: [0u8; 32],
            layer_iv_key: [0u8; 32],
            version: String::new(),
        }
    }

    #[cfg(feature = "spec-tunnels")]
    const TEST_POOL: PoolId = [0u8; 32];

    #[cfg(feature = "spec-tunnels")]
    fn mk_out_tunnel(id: u32, peer: [u8; 32]) -> OutboundTunnel {
        OutboundTunnel {
            id,
            pool: TEST_POOL,
            statuses: Vec::new(),
            created_ms: i2p_i2np::msg::now_ms(),
            promoted_ms: Some(i2p_i2np::msg::now_ms()),
            generation: next_tunnel_generation(),
            sent_msgs: 0,
            send_failed: 0,
            hop_onions: Vec::new(),
            record_hop_of: Vec::new(),
            hop_meta: vec![mk_hop(peer)],
            layer_keys: Default::default(),
            short_keys: None,
        }
    }

    /// Repeated hand-off failures mark the tunnel suspect by themselves, so the
    /// pool stops selecting it before the next test cycle arrives.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn send_failures_mark_tunnel_suspect() {
        let mgr = TunnelManager::new();
        {
            let mut g = mgr.inner.lock().await;
            g.active.insert(7, mk_out_tunnel(7, [0x22; 32]));
        }
        // Below the threshold the tunnel is still healthy.
        for _ in 1..TunnelManager::SEND_FAILURES_TO_SUSPECT {
            mgr.note_send_failure(7).await;
        }
        let diag = mgr.outbound_diag().await;
        assert_eq!(diag.len(), 1);
        assert!(!diag[0].suspect, "one or two failures stay below the bar");
        assert_eq!(diag[0].send_failed, TunnelManager::SEND_FAILURES_TO_SUSPECT - 1);

        mgr.note_send_failure(7).await;
        let diag = mgr.outbound_diag().await;
        assert!(diag[0].suspect, "three hand-off failures mark it suspect");
        assert_eq!(diag[0].send_failed, TunnelManager::SEND_FAILURES_TO_SUSPECT);

        // Unknown build identifiers are ignored, since the tunnel has already
        // been reaped.
        mgr.note_send_failure(99).await;
        assert_eq!(mgr.outbound_diag().await.len(), 1);
    }

    /// A tunnel that turns suspect through repeated hand-off failures rings the
    /// pool maintenance wake-up, so its replacement is built at once rather than
    /// waiting for the next timer tick.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn send_failures_wake_the_pool_maintenance_loop() {
        let mgr = TunnelManager::new();
        {
            let mut g = mgr.inner.lock().await;
            g.active.insert(7, mk_out_tunnel(7, [0x22; 32]));
        }
        let notify = mgr.deficit_notify();
        for _ in 1..TunnelManager::SEND_FAILURES_TO_SUSPECT {
            mgr.note_send_failure(7).await;
        }
        // A tunnel under the suspect threshold is still in service, so nothing
        // is due, and the loop must not be woken for every hand-off failure.
        assert!(
            tokio::time::timeout(
                std::time::Duration::from_millis(20),
                notify.notified()
            )
            .await
            .is_err(),
            "failures below the threshold must not wake the maintenance loop"
        );

        mgr.note_send_failure(7).await;
        tokio::time::timeout(std::time::Duration::from_millis(50), notify.notified())
            .await
            .expect("becoming suspect must wake the maintenance loop");
    }

    /// Accepted and refused transit builds must both be counted, because accepted
    /// ones pass silently through the log, and with no counters a reading of the
    /// log alone suggests that almost every build request is refused.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn transit_build_counters_split_accepted_from_refused() {
        let m = TunnelManager::new();
        let ok = m
            .register_transit(
                0x1234,
                None,
                [0x11u8; 32],
                0x5678,
                [0x22u8; 32],
                [0x33u8; 32],
                true,
                false,
            )
            .await;
        assert!(ok, "first registration succeeds");
        // The same tunnel identifier presented twice is refused by
        // `register_transit`; the counter intentionally tracks accepted
        // transits rather than attempts.
        assert!(
            !m.register_transit(
                0x1234,
                None,
                [0x11u8; 32],
                0x5678,
                [0x22u8; 32],
                [0x33u8; 32],
                true,
                false,
            )
            .await
        );

        m.note_transit_reject(TransitReject::NextHopUnknown).await;
        m.note_transit_reject(TransitReject::NextHopUnknown).await;
        m.note_transit_reject(TransitReject::ReplyRouteUnknown)
            .await;

        let s = m.loss_snapshot().await;
        assert_eq!(s.transit_builds_accepted, 1);
        assert_eq!(s.transit_builds_no_hop, 2);
        assert_eq!(s.transit_builds_no_reply, 1);
    }

    /// A fixture inbound row: `gateway_tid` is the identifier that the gateway
    /// listens, the one a lease advertises, while the endpoint identifier, which is
    /// the key that `inbound` really uses, deliberately differs, since fixtures
    /// that reused one identifier for both concealed.
    #[cfg(feature = "spec-tunnels")]
    fn mk_in_tunnel(build: u32, gw: [u8; 32], gateway_tid: u32) -> InboundTunnelState {
        InboundTunnelState {
            build_id: build,
            pool: TEST_POOL,
            gateway_ident: gw,
            gateway_tunnel_id: gateway_tid,
            endpoint_tunnel_id: gateway_tid ^ 0x8000_0000,
            layer_keys: std::sync::Arc::new(Vec::new()),
            hops: Vec::new(),
            created_ms: i2p_i2np::msg::now_ms(),
            promoted_ms: Some(i2p_i2np::msg::now_ms()),
            generation: next_tunnel_generation(),
            received_bytes: 0,
            received_msgs: 0,
            delivered_msgs: 0,
        }
    }

    /// Installs a fixture row the way the manager does, as in
    /// [`TunnelManagerInner::install_inbound`]: `inbound` and
    /// `inbound_by_build` are keyed by the endpoint identifier, and the row is
    /// returned to the caller.
    #[cfg(feature = "spec-tunnels")]
    fn install_fixture_inbound(g: &mut TunnelManagerInner, t: InboundTunnelState) -> u32 {
        let endpoint_tid = t.endpoint_tunnel_id;
        g.install_inbound(t);
        endpoint_tid
    }

    /// Registers a tunnel test the way `send_one_tunnel_test` does, pinned to the
    /// generations of the rows installed at this moment.
    #[cfg(feature = "spec-tunnels")]
    fn test_entry(
        g: &TunnelManagerInner,
        out_id: u32,
        in_id: u32,
        pool: PoolId,
        sent_ms: u64,
    ) -> TunnelTestEntry {
        use rand::Rng;
        let mut key = [0u8; 32];
        rand::rng().fill_bytes(&mut key);
        TunnelTestEntry {
            out_id,
            in_id,
            in_endpoint_tid: g
                .inbound_by_build
                .get(&in_id)
                .and_then(|tid| g.inbound.get(tid))
                .map_or(0, |s| s.endpoint_tunnel_id),
            out_generation: g.active.get(&out_id).map_or(0, |t| t.generation),
            in_generation: g
                .inbound_by_build
                .get(&in_id)
                .and_then(|tid| g.inbound.get(tid))
                .map_or(0, |s| s.generation),
            pool,
            key,
            sent_ms,
            out_versions: Vec::new(),
            in_versions: Vec::new(),
        }
    }

    /// The sealed test payload for the entry inserted under `test_id`.
    #[cfg(feature = "spec-tunnels")]
    fn sealed_payload(entry: &TunnelTestEntry, test_id: u32, ts: u64) -> Vec<u8> {
        seal_tunnel_test(&entry.key, test_id, entry.in_endpoint_tid, ts)
    }

    /// A client pool with no live inbound tunnel of its own must still be able to
    /// build outbound tunnels.
    ///
    /// The reference behaviour falls back to any inbound tunnel when its
    /// paired-tunnel lookup fails, with an explicit remark about not getting
    /// stuck; we once refused the build instead, so a client pool whose inbound
    /// tunnels were all expiring or suspect stopped growing in the outbound
    /// direction, which was one of the ways `tunnels_out` decayed over a long
    /// run.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn outbound_build_borrows_an_exploratory_inbound_when_its_pool_has_none() {
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pub_key, sign_key) = keys.router_identity();
        let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
        let ctx = crate::context::RouterContext::new(
            identity,
            keys,
            i2p_config::ConfigBuilder::default().build(),
        );
        let own = *ctx.identity().ident_hash();
        let client_pool: PoolId = [0xC1u8; 32];
        let m = TunnelManager::new();

        // When no inbound tunnel exists anywhere, the client build is refused
        // and counted.
        assert!(m.reply_hop(&ctx, client_pool).await.is_none());
        assert_eq!(m.loss_snapshot().await.build_skipped_no_reply, 1);

        // A one-hop exploratory inbound is too short to borrow, since it would tie
        // the client outbound's endpoint to the exploratory gateway.
        {
            let mut g = m.inner.lock().await;
            let mut inb = mk_in_tunnel(6, [0x66u8; 32], 0x0606);
            inb.pool = own;
            inb.hops = vec![mk_hop([0x66u8; 32])];
            install_fixture_inbound(&mut g, inb);
        }
        assert!(m.reply_hop(&ctx, client_pool).await.is_none());

        // An inbound tunnel belonging to the exploratory pool makes the build
        // possible.
        {
            let mut g = m.inner.lock().await;
            let mut inb = mk_in_tunnel(7, [0x77u8; 32], 0x0707);
            inb.pool = own;
            inb.hops = vec![mk_hop([0x76u8; 32]), mk_hop([0x77u8; 32])];
            install_fixture_inbound(&mut g, inb);
        }
        assert_eq!(
            m.reply_hop(&ctx, client_pool).await,
            Some(ReplyHop {
                reply_ident: [0x77u8; 32],
                reply_tunnel_id: 0x0707,
                reply_pool: own,
                path_kind: ReplyPathKind::BorrowedExploratory,
            }),
            "the exploratory pool's inbound tunnel carries the reply"
        );
        let snap = m.loss_snapshot().await;
        assert_eq!(snap.build_reply_borrowed, 1);
        assert_eq!(
            snap.build_skipped_no_reply, 2,
            "the empty pool and the one-hop-only pool were refused; the successful borrow is not"
        );

        // A pool holding an inbound tunnel of its own still prefers that
        // tunnel.
        {
            let mut g = m.inner.lock().await;
            let mut inb = mk_in_tunnel(8, [0x88u8; 32], 0x0808);
            inb.pool = client_pool;
            install_fixture_inbound(&mut g, inb);
        }
        assert_eq!(
            m.reply_hop(&ctx, client_pool).await,
            Some(ReplyHop {
                reply_ident: [0x88u8; 32],
                reply_tunnel_id: 0x0808,
                reply_pool: client_pool,
                path_kind: ReplyPathKind::OwnClient,
            })
        );
        assert_eq!(
            m.loss_snapshot().await.build_reply_borrowed,
            1,
            "no borrow when the pool's own tunnel is available"
        );
    }

    /// A one-time short-build reply key is bound to the pool whose inbound tunnel
    /// carries the reply, and only an authentic tag-garlic frame holding a
    /// decodable `ShortTunnelBuildReply` clove consumes it; a foreign pool, a
    /// corrupted AEAD frame, a wrong clove type or a malformed clove leaves the key
    /// alive for the real reply, and a replay after consumption is rejected.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn short_build_reply_garlic_binding_aead_type_and_replay() {
        let m = TunnelManager::new();
        let pool: PoolId = [0xC1u8; 32];
        let other_pool: PoolId = [0xD2u8; 32];
        let key = [0x42u8; 32];
        let tag = [0x24u8; 8];
        let reply = ShortTunnelBuildMsg {
            records: vec![[0x33u8; 218]; 4],
        }
        .encode();
        m.submit_short_reply_key(tag, key, pool, 0x1234, 0, ReplyPathKind::OwnClient)
            .await;
        assert_eq!(m.short_reply_key_count().await, 1);

        let mut rng = rand::rng();
        let exp_secs = (now_ms() / 1000 + 60) as u32;
        let valid = i2p_i2np::garlic::wrap_tag_garlic(
            26,
            0x1234,
            exp_secs,
            &reply,
            &key,
            &tag,
            &mut rng,
        );

        // When the pool of arrival is foreign, the reply is rejected and the
        // key is not removed.
        assert!(
            m.open_short_build_reply_garlic(&other_pool, &valid)
                .await
                .is_none()
        );
        assert_eq!(m.short_reply_key_count().await, 1);

        // A truncated payload is too short even to carry a tag.
        assert!(m
            .open_short_build_reply_garlic(&pool, &[0u8; 11])
            .await
            .is_none());
        assert_eq!(m.short_reply_key_count().await, 1);

        // With the same tag but corrupted AEAD ciphertext, the frame is
        // rejected and the key stays alive.
        let mut corrupted = valid.clone();
        let last = corrupted.len() - 1;
        corrupted[last] ^= 0x01;
        assert!(m
            .open_short_build_reply_garlic(&pool, &corrupted)
            .await
            .is_none());
        assert_eq!(m.short_reply_key_count().await, 1);

        // With the correct key and tag but a clove type other than 26, the
        // frame is rejected and the key remains.
        let wrong_type = i2p_i2np::garlic::wrap_tag_garlic(
            25,
            0x1234,
            exp_secs,
            &reply,
            &key,
            &tag,
            &mut rng,
        );
        assert!(m
            .open_short_build_reply_garlic(&pool, &wrong_type)
            .await
            .is_none());
        assert_eq!(m.short_reply_key_count().await, 1);

        // A type 26 clove whose body cannot be decoded is rejected, and the key
        // remains alive.
        let bad_body = i2p_i2np::garlic::wrap_tag_garlic(
            26,
            0x1234,
            exp_secs,
            b"not-a-short-build-reply",
            &key,
            &tag,
            &mut rng,
        );
        assert!(m
            .open_short_build_reply_garlic(&pool, &bad_body)
            .await
            .is_none());
        assert_eq!(m.short_reply_key_count().await, 1);

        // A decodable type 26 clove whose message identifier differs from the
        // registered build identifier is rejected, so the key stays alive and
        // cannot be aimed at another build.
        let wrong_id = i2p_i2np::garlic::wrap_tag_garlic(
            26,
            0x9999,
            exp_secs,
            &reply,
            &key,
            &tag,
            &mut rng,
        );
        assert!(m
            .open_short_build_reply_garlic(&pool, &wrong_id)
            .await
            .is_none());
        assert_eq!(m.short_reply_key_count().await, 1);

        // The real reply opens, returns its clove and consumes the key.
        let opened = m
            .open_short_build_reply_garlic(&pool, &valid)
            .await
            .expect("the valid reply opens");
        assert_eq!(opened.len(), 1);
        assert_eq!(opened[0].0, 0x1234);
        assert_eq!(opened[0].1, reply);
        assert_eq!(m.short_reply_key_count().await, 0);

        // A replay of the consumed reply is rejected.
        assert!(m
            .open_short_build_reply_garlic(&pool, &valid)
            .await
            .is_none());
        let snap = m.loss_snapshot().await;
        assert_eq!(snap.short_reply_own_client.opened, 1);
        assert_eq!(snap.short_reply_own_client.accepted, 0);
    }

    /// The one-time key is bound to the build attempt token as well, so a key whose
    /// attempt has gone or been replaced by a successor cannot open a reply, and a
    /// successful open consumes only the key of the matching attempt.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn short_build_reply_garlic_requires_matching_attempt_token() {
        let m = TunnelManager::new();
        let pool: PoolId = [0xC1u8; 32];
        let key = [0x43u8; 32];
        let tag = [0x25u8; 8];
        let reply = ShortTunnelBuildMsg {
            records: vec![[0x44u8; 218]; 4],
        }
        .encode();
        let mut rng = rand::rng();
        let valid = i2p_i2np::garlic::wrap_tag_garlic(
            26,
            0x2233,
            (now_ms() / 1000 + 60) as u32,
            &reply,
            &key,
            &tag,
            &mut rng,
        );
        let build_id = 0x2233u32;
        m.submit_short_reply_key(tag, key, pool, build_id, 0x55, ReplyPathKind::OwnClient)
            .await;
        {
            let mut g = m.inner.lock().await;
            let now = now_ms();
            g.builds_in_flight.insert(
                build_id,
                BuildAttempt {
                    token: 0x44,
                    stage: BuildStage::HandedToTransport,
                    is_inbound: false,
                    short: true,
                    created_ms: now,
                    deadline_ms: now + 60_000,
                    garlic_tag: Some(tag),
                    reply_kind: Some(ReplyPathKind::OwnClient),
                },
            );
        }
        assert!(
            m.open_short_build_reply_garlic(&pool, &valid)
                .await
                .is_none(),
            "a superseded attempt token must not open a reply"
        );
        assert_eq!(m.short_reply_key_count().await, 1);

        {
            let mut g = m.inner.lock().await;
            g.builds_in_flight.get_mut(&build_id).expect("attempt").token = 0x55;
        }
        let opened = m
            .open_short_build_reply_garlic(&pool, &valid)
            .await
            .expect("the matching attempt opens the reply");
        assert_eq!(opened[0].0, 0x2233);
        assert_eq!(m.short_reply_key_count().await, 0);

        // A key bound to an attempt that no longer exists is refused as well.
        let tag2 = [0x26u8; 8];
        let valid2 = i2p_i2np::garlic::wrap_tag_garlic(
            26,
            0x2234,
            (now_ms() / 1000 + 60) as u32,
            &reply,
            &key,
            &tag2,
            &mut rng,
        );
        m.submit_short_reply_key(tag2, key, pool, 0x2234, 0x66, ReplyPathKind::OwnClient)
            .await;
        assert!(m
            .open_short_build_reply_garlic(&pool, &valid2)
            .await
            .is_none());
        assert_eq!(m.short_reply_key_count().await, 1);
        {
            let mut g = m.inner.lock().await;
            if let Some(e) = g.short_reply_keys.get_mut(&tag2) {
                e.expires_ms = now_ms().saturating_sub(1);
            }
        }
        assert!(m
            .open_short_build_reply_garlic(&pool, &valid2)
            .await
            .is_none());
        assert_eq!(
            m.short_reply_key_count().await,
            0,
            "an expired one-time key is swept and cannot open"
        );
    }

    /// `reply_hop` prefers healthy inbound tunnels, borrows a healthy exploratory
    /// inbound of at least two hops before touching a suspect tunnel of its own
    /// pool, and resorts to a non-expiring suspect tunnel only at the last; a
    /// tunnel that is expiring is never selected.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn short_build_reply_path_skips_suspect_inbound() {
        let ctx = build_test_ctx();
        let own = *ctx.identity().ident_hash();
        let client_pool: PoolId = [0xC2u8; 32];
        let m = TunnelManager::new();
        let now = now_ms();
        {
            let mut g = m.inner.lock().await;
            // A suspect inbound tunnel of the client's own pool waits here as
            // the candidate to avoid.
            let mut suspect_own = mk_in_tunnel(101, [0x91u8; 32], 0x9191);
            suspect_own.pool = client_pool;
            suspect_own.created_ms = now;
            install_fixture_inbound(&mut g, suspect_own);
            g.test_failures
                .insert(101, TunnelManager::TEST_FAILURES_TO_FAIL);
            // A healthy exploratory inbound tunnel with two hops is offered for
            // borrowing.
            let mut exploratory = mk_in_tunnel(102, [0x92u8; 32], 0x9292);
            exploratory.pool = own;
            exploratory.hops = vec![mk_hop([0x90u8; 32]), mk_hop([0x92u8; 32])];
            exploratory.created_ms = now;
            install_fixture_inbound(&mut g, exploratory);
        }
        assert_eq!(
            m.reply_hop(&ctx, client_pool).await,
            Some(ReplyHop {
                reply_ident: [0x92u8; 32],
                reply_tunnel_id: 0x9292,
                reply_pool: own,
                path_kind: ReplyPathKind::BorrowedExploratory,
            }),
            "a healthy exploratory inbound beats a suspect own inbound"
        );

        // A healthy inbound tunnel of the pool itself outranks the exploratory
        // borrow.
        {
            let mut g = m.inner.lock().await;
            let mut healthy_own = mk_in_tunnel(103, [0x93u8; 32], 0x9393);
            healthy_own.pool = client_pool;
            healthy_own.created_ms = now;
            install_fixture_inbound(&mut g, healthy_own);
        }
        assert_eq!(
            m.reply_hop(&ctx, client_pool).await,
            Some(ReplyHop {
                reply_ident: [0x93u8; 32],
                reply_tunnel_id: 0x9393,
                reply_pool: client_pool,
                path_kind: ReplyPathKind::OwnClient,
            })
        );

        // With only a suspect inbound of its own and no exploratory inbound to
        // borrow, the pool still prefers the suspect tunnel to refusing the
        // build.
        let m2 = TunnelManager::new();
        {
            let mut g = m2.inner.lock().await;
            let mut suspect_own = mk_in_tunnel(104, [0x94u8; 32], 0x9494);
            suspect_own.pool = client_pool;
            suspect_own.created_ms = now;
            install_fixture_inbound(&mut g, suspect_own);
            g.test_failures
                .insert(104, TunnelManager::TEST_FAILURES_TO_FAIL);
        }
        assert_eq!(
            m2.reply_hop(&ctx, client_pool).await,
            Some(ReplyHop {
                reply_ident: [0x94u8; 32],
                reply_tunnel_id: 0x9494,
                reply_pool: client_pool,
                path_kind: ReplyPathKind::OwnClient,
            })
        );

        // A suspect exploratory inbound serves as the last resort for a client
        // pool that has no inbound tunnel of its own.
        let m3 = TunnelManager::new();
        {
            let mut g = m3.inner.lock().await;
            let mut suspect_exploratory = mk_in_tunnel(105, [0x95u8; 32], 0x9595);
            suspect_exploratory.pool = own;
            suspect_exploratory.hops = vec![mk_hop([0x90u8; 32]), mk_hop([0x95u8; 32])];
            suspect_exploratory.created_ms = now;
            install_fixture_inbound(&mut g, suspect_exploratory);
            g.test_failures
                .insert(105, TunnelManager::TEST_FAILURES_TO_FAIL);
        }
        assert_eq!(
            m3.reply_hop(&ctx, client_pool).await,
            Some(ReplyHop {
                reply_ident: [0x95u8; 32],
                reply_tunnel_id: 0x9595,
                reply_pool: own,
                path_kind: ReplyPathKind::BorrowedExploratory,
            })
        );

        // Expiring tunnels are skipped even when they are the only ones, and an
        // exploratory build then falls back to the zero-hop path.
        let m4 = TunnelManager::new();
        {
            let mut g = m4.inner.lock().await;
            let mut expiring = mk_in_tunnel(106, [0x96u8; 32], 0x9696);
            expiring.pool = own;
            expiring.created_ms = now_ms()
                .saturating_sub(TUNNEL_EXPIRATION_TIMEOUT_MS - TUNNEL_EXPIRATION_THRESHOLD_MS + 1_000);
            install_fixture_inbound(&mut g, expiring);
        }
        let hop = m4.reply_hop(&ctx, own).await.expect("zero-hop bootstrap");
        assert_eq!(hop.path_kind, ReplyPathKind::LocalZeroHop);
        assert_eq!(hop.reply_pool, own);
    }

    /// An outbound short build that expires updates the aggregate counter of its
    /// reply path and releases its one-time key.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn short_build_reply_expiry_updates_path_counters() {
        let ctx = build_test_ctx();
        let own = *ctx.identity().ident_hash();
        let (ri, peer) = build_test_peer(19, None);
        let netdb = NetDb::new();
        netdb.insert(crate::test_support::seal(ri)).await;
        let m = TunnelManager::new();
        let handle = m
            .initiate_build(&ctx, &netdb, peer, vec![peer], false, own)
            .await
            .expect("outbound short build starts via zero-hop reply path");
        {
            let g = m.inner.lock().await;
            assert!(g.pending.get(&handle.msg_id).is_some_and(|t| t.short_keys.is_some()));
            assert!(g.builds_in_flight[&handle.msg_id]
                .reply_kind
                .is_some());
        }
        assert_eq!(m.short_reply_key_count().await, 1);
        let snap = m.loss_snapshot().await;
        assert_eq!(snap.short_reply_local_zero_hop.started, 1);
        assert_eq!(snap.short_reply_local_zero_hop.expired, 0);

        {
            let mut g = m.inner.lock().await;
            if let Some(a) = g.builds_in_flight.get_mut(&handle.msg_id) {
                a.deadline_ms = now_ms().saturating_sub(1);
            }
        }
        let (removed, _, _) = m
            .prune_expired(10_000, 660_000, &crate::profiles::PeerProfiles::default())
            .await;
        assert_eq!(removed, 1);
        assert_eq!(m.short_reply_key_count().await, 0);
        let snap = m.loss_snapshot().await;
        assert_eq!(snap.short_reply_local_zero_hop.started, 1);
        assert_eq!(snap.short_reply_local_zero_hop.expired, 1);
        assert_eq!(snap.short_reply_local_zero_hop.opened, 0);
        assert_eq!(snap.short_reply_local_zero_hop.accepted, 0);
    }

    /// The request for an inbound tunnel must not reach its future gateway from
    /// this router's own address; with a live outbound tunnel in the pool the
    /// request rides that tunnel, and the gateway's own session sees nothing.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn inbound_build_request_rides_an_outbound_tunnel() {
        let ctx = build_test_ctx();
        let own = *ctx.identity().ident_hash();
        // The record format does not matter here, only the route that the
        // request takes.
        let (ri, gateway) = build_test_peer(5, Some("0.9.50"));
        let netdb = NetDb::new();
        netdb.insert(crate::test_support::seal(ri)).await;

        let m = TunnelManager::new();
        let wrapper_peer = [0x91u8; 32];
        let hop_meta = HopMeta {
            tunnel_id: 0x7001,
            next_tunnel_id: 0x7002,
            peer_key: wrapper_peer,
            layer_key: [0x13u8; 32],
            layer_iv_key: [0x23u8; 32],
            version: "0.9.60".into(),
        };
        m.inner.lock().await.install_outbound(OutboundTunnel {
            id: 0x4242,
            pool: own,
            statuses: Vec::new(),
            created_ms: now_ms(),
            promoted_ms: Some(now_ms()),
            generation: next_tunnel_generation(),
            sent_msgs: 0,
            send_failed: 0,
            hop_onions: Vec::new(),
            record_hop_of: Vec::new(),
            layer_keys: TunnelManager::layer_ciphers(std::slice::from_ref(&hop_meta)),
            hop_meta: vec![hop_meta],
            short_keys: None,
        });

        // Only the first hop of the wrapper may see the request.
        let (wrap_tx, mut wrap_rx) = tokio::sync::mpsc::channel(8);
        ctx.register_session(wrapper_peer, wrap_tx).await;
        let (gw_tx, mut gw_rx) = tokio::sync::mpsc::channel(8);
        ctx.register_session(gateway, gw_tx).await;

        m.initiate_build(&ctx, &netdb, gateway, vec![gateway], true, own)
            .await
            .expect("the inbound build starts");

        let sent = tokio::time::timeout(std::time::Duration::from_secs(2), wrap_rx.recv())
            .await
            .expect("the request rides the outbound tunnel")
            .expect("session open");
        let msg = match sent {
            I2npOutbound::Forced { msg, .. } => msg,
            I2npOutbound::Auto(msg) => msg,
        };
        assert_eq!(
            msg.msg_type,
            I2npMessageType::TunnelData,
            "the gateway is reached through a tunnel cell, not a direct request"
        );
        assert!(
            tokio::time::timeout(std::time::Duration::from_millis(50), gw_rx.recv())
                .await
                .is_err(),
            "the gateway never sees the build request from our address"
        );
        assert_eq!(m.loss_snapshot().await.builds_wrapped, 1);
    }

    /// An inbound `ShortTunnelBuild` sent through an outbound wrapper whose OBEP is
    /// not the IBGW is wrapped in a router garlic, and the four-record message
    /// still fits in one TunnelData cell.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn inbound_build_wraps_request_through_outbound_tunnel() {
        let ctx = build_test_ctx();
        let own = *ctx.identity().ident_hash();
        let (gw_ri, gateway, gw_keys) = build_test_peer_with_keys(21, Some("0.9.60"));
        let (h1_ri, h1, _h1_keys) = build_test_peer_with_keys(22, Some("0.9.60"));
        let (h2_ri, h2, _h2_keys) = build_test_peer_with_keys(23, Some("0.9.60"));
        let netdb = NetDb::new();
        for ri in [gw_ri, h1_ri, h2_ri] {
            netdb.insert(crate::test_support::seal(ri)).await;
        }

        let m = TunnelManager::new();
        let wrapper_first = [0x91u8; 32];
        let wrapper_obep = [0x92u8; 32];
        let wrapper_layers = install_wrapper_tunnel(
            &m,
            0x4242,
            own,
            &[
                (wrapper_first, [0x13u8; 32], [0x23u8; 32]),
                (wrapper_obep, [0x14u8; 32], [0x24u8; 32]),
            ],
        )
        .await;
        let (wrap_tx, mut wrap_rx) = tokio::sync::mpsc::channel(32);
        ctx.register_session(wrapper_first, wrap_tx).await;
        let (gw_tx, mut gw_rx) = tokio::sync::mpsc::channel(8);
        ctx.register_session(gateway, gw_tx).await;

        let handle = m
            .initiate_build(&ctx, &netdb, gateway, vec![gateway, h1, h2], true, own)
            .await
            .expect("3-hop inbound short build starts");
        tokio::task::yield_now().await;
        let sent = drain_sent(&mut wrap_rx);
        assert_eq!(
            sent.len(),
            1,
            "4-record ShortTunnelBuild + garlic fits one TunnelData cell"
        );
        assert!(
            gw_rx.try_recv().is_err(),
            "the gateway must not be dialled directly"
        );

        let messages = strip_wrapper_output(sent, wrapper_layers.as_slice());
        assert_eq!(messages.len(), 1);
        let tm = &messages[0];
        assert_eq!(
            tm.delivery_type,
            i2p_crypto::tunnel_crypto::DELIVERY_ROUTER,
            "wrapper OBEP must be told to route to the IBGW"
        );
        assert_eq!(tm.dest_hash, Some(gateway));

        let (garlic, outer_msg_id, outer_exp) =
            I2npMessage::decode_full(&tm.data).expect("outer I2NP frame");
        assert_eq!(
            garlic.msg_type,
            I2npMessageType::Garlic,
            "the OBEP must see a router garlic, not ShortTunnelBuild"
        );
        assert_ne!(garlic.msg_type, I2npMessageType::ShortTunnelBuild);
        assert_ne!(outer_msg_id, handle.msg_id, "outer message uses a fresh id");
        assert!(
            outer_exp > i2p_i2np::msg::now_ms(),
            "outer expiration must still be live"
        );

        let cloves =
            i2p_i2np::garlic::unwrap_router_garlic_all(&gw_keys.x25519_secret, &garlic.payload);
        assert_eq!(cloves.len(), 1);
        let clove = &cloves[0];
        assert_eq!(clove.msg_type, I2npMessageType::ShortTunnelBuild as u8);
        assert_eq!(clove.msg_id, handle.msg_id);
        assert!(
            u64::from(clove.expiration_secs) > i2p_i2np::msg::now_ms() / 1000,
            "the clove expiration must not be expired"
        );
        let inner = ShortTunnelBuildMsg::decode(&clove.payload).expect("ShortTunnelBuild");
        assert_eq!(inner.records.len(), 4, "3 hops plus phony record");
    }

    /// A four-hop inbound short build carries eight records, so the wrapped garlic
    /// spans several TunnelData cells and is reassembled by the fragment assembler
    /// at the wrapper endpoint.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn inbound_build_wraps_fragmented_eight_record_request() {
        let ctx = build_test_ctx();
        let own = *ctx.identity().ident_hash();
        let (gw_ri, gateway, gw_keys) = build_test_peer_with_keys(31, Some("0.9.60"));
        let (h1_ri, h1, _h1_keys) = build_test_peer_with_keys(32, Some("0.9.60"));
        let (h2_ri, h2, _h2_keys) = build_test_peer_with_keys(33, Some("0.9.60"));
        let (h3_ri, h3, _h3_keys) = build_test_peer_with_keys(34, Some("0.9.60"));
        let netdb = NetDb::new();
        for ri in [gw_ri, h1_ri, h2_ri, h3_ri] {
            netdb.insert(crate::test_support::seal(ri)).await;
        }

        let m = TunnelManager::new();
        let wrapper_first = [0x93u8; 32];
        let wrapper_obep = [0x94u8; 32];
        let wrapper_layers = install_wrapper_tunnel(
            &m,
            0x4343,
            own,
            &[
                (wrapper_first, [0x15u8; 32], [0x25u8; 32]),
                (wrapper_obep, [0x16u8; 32], [0x26u8; 32]),
            ],
        )
        .await;
        let (wrap_tx, mut wrap_rx) = tokio::sync::mpsc::channel(32);
        ctx.register_session(wrapper_first, wrap_tx).await;

        let handle = m
            .initiate_build(
                &ctx,
                &netdb,
                gateway,
                vec![gateway, h1, h2, h3],
                true,
                own,
            )
            .await
            .expect("4-hop inbound short build starts");
        tokio::task::yield_now().await;
        let sent = drain_sent(&mut wrap_rx);
        assert!(
            sent.len() > 1,
            "8-record ShortTunnelBuild must span multiple TunnelData cells"
        );

        let messages = strip_wrapper_output(sent, wrapper_layers.as_slice());
        assert_eq!(
            messages.len(),
            1,
            "FragmentAssembler restores exactly one router-delivery message"
        );
        let tm = &messages[0];
        assert_eq!(tm.delivery_type, i2p_crypto::tunnel_crypto::DELIVERY_ROUTER);
        assert_eq!(tm.dest_hash, Some(gateway));

        let (garlic, _outer_msg_id, outer_exp) =
            I2npMessage::decode_full(&tm.data).expect("outer I2NP frame");
        assert_eq!(garlic.msg_type, I2npMessageType::Garlic);
        assert!(outer_exp > i2p_i2np::msg::now_ms());

        let cloves =
            i2p_i2np::garlic::unwrap_router_garlic_all(&gw_keys.x25519_secret, &garlic.payload);
        assert_eq!(cloves.len(), 1);
        let clove = &cloves[0];
        assert_eq!(clove.msg_type, I2npMessageType::ShortTunnelBuild as u8);
        assert_eq!(clove.msg_id, handle.msg_id);
        let inner = ShortTunnelBuildMsg::decode(&clove.payload).expect("ShortTunnelBuild");
        assert_eq!(inner.records.len(), 8, "4 hops plus phony record -> 8 records");
    }

    /// When the wrapper OBEP is also the IBGW, the direct `ShortTunnelBuild` of
    /// type 25 is sent without an extra garlic wrapper.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn inbound_build_wraps_omits_garlic_when_obep_is_ibgw() {
        let ctx = build_test_ctx();
        let own = *ctx.identity().ident_hash();
        let (gw_ri, gateway, _gw_keys) = build_test_peer_with_keys(41, Some("0.9.60"));
        let (h1_ri, h1, _h1_keys) = build_test_peer_with_keys(42, Some("0.9.60"));
        let (h2_ri, h2, _h2_keys) = build_test_peer_with_keys(43, Some("0.9.60"));
        let netdb = NetDb::new();
        for ri in [gw_ri, h1_ri, h2_ri] {
            netdb.insert(crate::test_support::seal(ri)).await;
        }

        let m = TunnelManager::new();
        let wrapper_layers = install_wrapper_tunnel(
            &m,
            0x4444,
            own,
            &[(gateway, [0x17u8; 32], [0x27u8; 32])],
        )
        .await;
        let (wrap_tx, mut wrap_rx) = tokio::sync::mpsc::channel(32);
        ctx.register_session(gateway, wrap_tx).await;

        let handle = m
            .initiate_build(&ctx, &netdb, gateway, vec![gateway, h1, h2], true, own)
            .await
            .expect("3-hop inbound short build starts");
        tokio::task::yield_now().await;
        let sent = drain_sent(&mut wrap_rx);
        assert_eq!(sent.len(), 1);

        let messages = strip_wrapper_output(sent, wrapper_layers.as_slice());
        assert_eq!(messages.len(), 1);
        let tm = &messages[0];
        assert_eq!(tm.delivery_type, i2p_crypto::tunnel_crypto::DELIVERY_ROUTER);
        assert_eq!(tm.dest_hash, Some(gateway));

        let (direct, direct_id, direct_exp) =
            I2npMessage::decode_full(&tm.data).expect("direct I2NP frame");
        assert_eq!(direct.msg_type, I2npMessageType::ShortTunnelBuild);
        assert_ne!(direct.msg_type, I2npMessageType::Garlic);
        assert_eq!(direct_id, handle.msg_id);
        assert!(direct_exp > i2p_i2np::msg::now_ms());
        let inner = ShortTunnelBuildMsg::decode(&direct.payload).expect("ShortTunnelBuild");
        assert_eq!(inner.records.len(), 4, "3 hops plus phony record");
    }

    /// The live69 post-mortem found that inbound endpoints were never
    /// age-pruned, so a 13 h run kept endpoints aged 10 h, though a tunnel
    /// lives only 660 s, and their cells fell through to
    /// `unknown_inbound_data`, some 43 k of them in that run; the prune pass
    /// must drop stale endpoints, keep the newest one, and take the
    /// build-identifier bookkeeping with them.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn prune_expired_drops_stale_inbound_endpoints() {
        let m = TunnelManager::new();
        let now = i2p_i2np::msg::now_ms();
        let endpoints;
        {
            let mut g = m.inner.lock().await;
            let mut stale = mk_in_tunnel(1, [0x11u8; 32], 0x0101);
            stale.created_ms = now.saturating_sub(3_600_000);
            let mut stale2 = mk_in_tunnel(2, [0x22u8; 32], 0x0202);
            stale2.created_ms = now.saturating_sub(1_200_000);
            let fresh = mk_in_tunnel(3, [0x33u8; 32], 0x0303);
            let mut installed = Vec::new();
            for st in [stale, stale2, fresh] {
                g.quality.insert(
                    st.build_id,
                    TunnelQuality {
                        samples: 1,
                        ..Default::default()
                    },
                );
                installed.push(install_fixture_inbound(&mut g, st));
            }
            endpoints = installed;
        }
        let (p, a, i) = m
            .prune_expired(60_000, 660_000, &crate::profiles::PeerProfiles::default())
            .await;
        assert_eq!((p, a), (0, 0), "no pending or active tunnels here");
        assert_eq!(i, 2, "both stale endpoints are pruned");
        let g = m.inner.lock().await;
        assert!(
            g.inbound.contains_key(&endpoints[2]),
            "the fresh endpoint survives"
        );
        assert!(!g.inbound.contains_key(&endpoints[0]));
        assert!(
            !g.inbound_by_build.contains_key(&1),
            "build-id map is cleaned"
        );
        assert!(!g.quality.contains_key(&1));

        // Even with every endpoint past its life, the newest must stay, since a
        // router with no inbound tunnel has no path left for a lease-set reply.
        let lone = TunnelManager::new();
        let (oldest, newest);
        {
            let mut g = lone.inner.lock().await;
            let mut a = mk_in_tunnel(5, [0x55u8; 32], 0x0505);
            a.created_ms = now.saturating_sub(3_600_000);
            let mut b = mk_in_tunnel(6, [0x66u8; 32], 0x0606);
            b.created_ms = now.saturating_sub(1_800_000);
            oldest = install_fixture_inbound(&mut g, a);
            newest = install_fixture_inbound(&mut g, b);
        }
        let (_, _, i) = lone
            .prune_expired(60_000, 660_000, &crate::profiles::PeerProfiles::default())
            .await;
        assert_eq!(i, 1, "all but the newest stale endpoint is dropped");
        let g = lone.inner.lock().await;
        assert!(g.inbound.contains_key(&newest));
        assert!(!g.inbound.contains_key(&oldest));

        // The inbound grace window and the per-pool newest protection together
        // keep an endpoint aged between 660 s and 660 s +
        // `INBOUND_ENDPOINT_GRACE_MS` (720 s) alive to decrypt trailing cells,
        // and when two distinct pools are both past expiry, each keeps its own
        // newest endpoint.
        let graced = TunnelManager::new();
        let pool_a = [0xAAu8; 32];
        let pool_b = [0xBBu8; 32];
        let (ep_grace, ep_a_old, ep_a_new, ep_b_new);
        {
            let mut g = graced.inner.lock().await;
            let mut in_grace = mk_in_tunnel(10, [0x10u8; 32], 0x1010);
            in_grace.pool = pool_a;
            in_grace.created_ms = now.saturating_sub(660_000 + INBOUND_ENDPOINT_GRACE_MS / 2);
            let mut a_old = mk_in_tunnel(11, [0x11u8; 32], 0x1111);
            a_old.pool = pool_a;
            a_old.created_ms = now.saturating_sub(660_000 + INBOUND_ENDPOINT_GRACE_MS + 10_000);
            let mut a_new = mk_in_tunnel(12, [0x12u8; 32], 0x1212);
            a_new.pool = pool_a;
            a_new.created_ms = now;
            let mut b_only = mk_in_tunnel(13, [0x13u8; 32], 0x1313);
            b_only.pool = pool_b;
            b_only.created_ms = now.saturating_sub(3_600_000);
            ep_grace = install_fixture_inbound(&mut g, in_grace);
            ep_a_old = install_fixture_inbound(&mut g, a_old);
            ep_a_new = install_fixture_inbound(&mut g, a_new);
            ep_b_new = install_fixture_inbound(&mut g, b_only);
        }
        let (_, _, pruned) = graced
            .prune_expired(60_000, 660_000, &crate::profiles::PeerProfiles::default())
            .await;
        assert_eq!(pruned, 1, "only the post-grace non-newest endpoint is pruned");
        let g = graced.inner.lock().await;
        assert!(g.inbound.contains_key(&ep_grace), "grace-window endpoint survives");
        assert!(!g.inbound.contains_key(&ep_a_old), "post-grace endpoint is pruned");
        assert!(g.inbound.contains_key(&ep_a_new), "pool A newest survives");
        assert!(g.inbound.contains_key(&ep_b_new), "pool B newest survives independently of pool A");
        drop(g);

        // Retiring pool B lets its last stale endpoint drain cleanly instead of
        // leaking a zombie inbound tunnel forever after proxy rotation or
        // session close.
        graced.retire_pool(pool_b).await;
        let (_, _, pruned_retired) = graced
            .prune_expired(60_000, 660_000, &crate::profiles::PeerProfiles::default())
            .await;
        assert_eq!(pruned_retired, 1, "retired pool's stale endpoint must be pruned");
        let g = graced.inner.lock().await;
        assert!(!g.inbound.contains_key(&ep_b_new), "retired pool B endpoint removed");
        assert!(!g.retired_pools.contains(&pool_b), "retired_pools self-cleans once drained");
    }

    /// A build that times out is booked in its own cohort, chosen by direction
    /// (`out` or `in`) and format (`long` or `short`), so a request never answered
    /// and a request answered with a refusal no longer share one counter.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn prune_expired_books_build_cohort_expiry() {
        let m = TunnelManager::new();
        let now = now_ms();
        {
            let mut g = m.inner.lock().await;
            // One long-format outbound build and one short-format outbound
            // build are both already past the pending timeout.
            for (id, short) in [(11u32, false), (12u32, true)] {
                g.pending.insert(
                    id,
                    OutboundTunnel {
                        id,
                        pool: [0u8; 32],
                        statuses: Vec::new(),
                        created_ms: now.saturating_sub(60_000),
                        promoted_ms: None,
                        generation: next_tunnel_generation(),
                        sent_msgs: 0,
                        send_failed: 0,
                        hop_onions: Vec::new(),
                        record_hop_of: Vec::new(),
                        hop_meta: Vec::new(),
                        layer_keys: Default::default(),
                        short_keys: if short { Some(Vec::new()) } else { None },
                    },
                );
                build_cohort_mut(&mut g, false, !short).started += 1;
            }
        }
        let (removed, _, _) = m
            .prune_expired(10_000, 660_000, &crate::profiles::PeerProfiles::default())
            .await;
        assert_eq!(removed, 2, "both pending builds time out");
        let cohorts = m.build_cohorts().await;
        let long = cohorts[i2p_metrics::DIR_OUT][i2p_metrics::FMT_LONG];
        let short = cohorts[i2p_metrics::DIR_OUT][i2p_metrics::FMT_SHORT];
        assert_eq!((long.started, long.expired), (1, 1));
        assert_eq!((short.started, short.expired), (1, 1));
        assert_eq!(long.in_flight(), 0);
        assert_eq!(short.in_flight(), 0);
        // The slots for the other direction and format remain untouched.
        assert_eq!(cohorts[i2p_metrics::DIR_IN][i2p_metrics::FMT_LONG].started, 0);
        assert_eq!(cohorts[i2p_metrics::DIR_IN][i2p_metrics::FMT_SHORT].started, 0);
    }

    /// A reply recognised by unwinding its onion, after a hop rewrote the message
    /// identifier, is booked as an AEAD match only, while `build_match_by_id` stays
    /// reserved for direct message-identifier hits, so the two counters exclude one
    /// another.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn build_match_counters_are_mutually_exclusive() {
        use i2p_i2np::tunnel_build::{
            create_build_response, encrypt_request_record, BuildHop, TUNNEL_BUILD_RECORD_SIZE,
        };

        /// Registers a pending inbound build with one real hop and returns the
        /// onion that its reply has to unwind.
        async fn install_pending(
            m: &TunnelManager,
            hop: &BuildHop,
            build_id: u32,
            endpoint_tid: u32,
        ) -> EncryptedHop {
            let onion = encrypt_request_record(hop, build_id, 1, &mut rand::rng());
            let mut g = m.inner.lock().await;
            g.insert_pending_inbound(
                build_id,
                PendingInbound {
                    pool: [0u8; 32],
                    gateway_ident: hop.to_peer,
                    gateway_tunnel_id: hop.tunnel_id,
                    endpoint_tunnel_id: endpoint_tid,
                    hop_onions: Arc::new(vec![onion.clone()]),
                    record_hop_of: Arc::new(vec![0]),
                    hop_meta: Vec::new(),
                    created_ms: now_ms(),
                    short_keys: None,
                    phony_check: None,
                },
            );
            onion
        }

        fn reply(onion: &EncryptedHop, ret: u8) -> Vec<TunnelBuildRecord> {
            let mut records = [[0u8; TUNNEL_BUILD_RECORD_SIZE]];
            let num = records.len();
            create_build_response(
                &mut records,
                num,
                0,
                &onion.state,
                &onion.reply_key,
                &onion.reply_iv,
                ret,
            );
            records.into_iter().map(TunnelBuildRecord).collect()
        }

        let m = TunnelManager::new();
        let profiles = crate::profiles::PeerProfiles::default();
        let secret = x25519_dalek::StaticSecret::from([7u8; 32]);
        let hop = BuildHop {
            to_peer: [0x11u8; 32],
            encryption_pub: x25519_dalek::PublicKey::from(&secret).to_bytes(),
            tunnel_id: 0x1234,
            next_tunnel_id: 0,
            next_ident: [0x22u8; 32],
            is_gateway: true,
            is_endpoint: true,
        };

        // A message identifier that we never wrote forces the trial onion
        // unwind.
        let build_id = 0x5151u32;
        let onion = install_pending(&m, &hop, build_id, 0x5152).await;
        assert!(
            m.handle_forwarded_inbound_reply(build_id ^ 0xFFFF_FFFF, &reply(&onion, 0), &profiles)
                .await
                .0,
            "the onion unwind must recognise the reply"
        );
        assert_eq!(
            m.build_match_counts().await,
            (0, 1),
            "an AEAD match must not also count as an id match"
        );

        // A reply carrying our own identifier is an identifier match and
        // nothing else.
        let build_id = 0x6161u32;
        let onion = install_pending(&m, &hop, build_id, 0x6162).await;
        assert!(m
            .handle_forwarded_inbound_reply(build_id, &reply(&onion, 0), &profiles)
            .await
            .0);
        assert_eq!(
            m.build_match_counts().await,
            (1, 1),
            "a direct id hit must not touch the AEAD counter"
        );
    }

    /// A peer `RouterInfo` usable as a tunnel hop, together with its public
    /// key, returned as `(RouterInfo, public key)`; `version` overrides the
    /// advertised `router.version`, which selects the short-record build path
    /// at `>= 0.9.51` and the long one otherwise.
    #[cfg(feature = "spec-tunnels")]
    fn build_test_peer(
        second_octet: u8,
        version: Option<&str>,
    ) -> (i2p_core::RouterInfo, [u8; 32]) {
        let (ri, pk, _keys) = build_test_peer_with_keys(second_octet, version);
        (ri, pk)
    }

    /// A variant of [`build_test_peer`] that also returns the router keys, so
    /// that a test can, for instance, decrypt a router-garlic clove addressed
    /// to this hop.
    #[cfg(feature = "spec-tunnels")]
    fn build_test_peer_with_keys(
        second_octet: u8,
        version: Option<&str>,
    ) -> (
        i2p_core::RouterInfo,
        [u8; 32],
        i2p_crypto::keys::RouterKeys,
    ) {
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pub_key, sign_key) = keys.router_identity();
        let identity = i2p_core::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
        let mut ri = i2p_core::RouterInfo::with_ntcp2_version(
            identity,
            format!("23.{second_octet}.0.1"),
            20_000 + u16::from(second_octet),
            i2p_core::i2p_base64::encode([0x11u8; 32]),
            i2p_core::i2p_base64::encode([0x22u8; 16]),
            2,
        );
        if let Some(v) = version {
            ri.properties.insert("router.version".into(), v.into());
        }
        crate::test_support::sign(&mut ri, &keys.ed25519_signing);
        let pk = *ri.identity.ident_hash();
        (ri, pk, keys)
    }

    #[cfg(feature = "spec-tunnels")]
    async fn install_wrapper_tunnel(
        m: &TunnelManager,
        id: u32,
        pool: PoolId,
        hops: &[([u8; 32], [u8; 32], [u8; 32])],
    ) -> std::sync::Arc<Vec<i2p_crypto::tunnel_crypto::LayerCipher>> {
        let hop_meta: Vec<HopMeta> = hops
            .iter()
            .enumerate()
            .map(|(i, (peer_key, layer_key, layer_iv_key))| HopMeta {
                tunnel_id: 0x7100 + i as u32,
                next_tunnel_id: 0x7200 + i as u32,
                peer_key: *peer_key,
                layer_key: *layer_key,
                layer_iv_key: *layer_iv_key,
                version: "0.9.60".into(),
            })
            .collect();
        let layer_keys = TunnelManager::layer_ciphers(&hop_meta);
        m.inner.lock().await.install_outbound(OutboundTunnel {
            id,
            pool,
            statuses: Vec::new(),
            created_ms: now_ms(),
            promoted_ms: Some(now_ms()),
            generation: next_tunnel_generation(),
            sent_msgs: 0,
            send_failed: 0,
            hop_onions: Vec::new(),
            record_hop_of: Vec::new(),
            layer_keys: std::sync::Arc::clone(&layer_keys),
            hop_meta,
            short_keys: None,
        });
        layer_keys
    }

    #[cfg(feature = "spec-tunnels")]
    fn drain_sent(
        rx: &mut tokio::sync::mpsc::Receiver<I2npOutbound>,
    ) -> Vec<I2npOutbound> {
        let mut out = Vec::new();
        while let Ok(item) = rx.try_recv() {
            out.push(item);
        }
        out
    }

    /// Strips every hop layer of an outbound wrapper tunnel from the captured
    /// cells and reassembles the tunnel fragments, much as a destination
    /// endpoint receives the output of the wrapper OBEP.
    #[cfg(feature = "spec-tunnels")]
    fn strip_wrapper_output(
        sent: Vec<I2npOutbound>,
        layer_keys: &[i2p_crypto::tunnel_crypto::LayerCipher],
    ) -> Vec<i2p_crypto::tunnel_crypto::TunnelMessage> {
        use i2p_crypto::tunnel_crypto::{
            parse_fragments, parse_tunnel_inner_payload, FragmentAssembler,
        };
        let mut assembler = FragmentAssembler::new();
        let mut out = Vec::new();
        for item in sent {
            let msg = match item {
                I2npOutbound::Forced { msg, .. } => msg,
                I2npOutbound::Auto(msg) => msg,
            };
            assert_eq!(msg.msg_type, I2npMessageType::TunnelData);
            let td = TunnelDataMsg::decode(&msg.payload).expect("TunnelData payload");
            let mut cur = td.data().to_vec();
            for cipher in layer_keys {
                cur = cipher.encrypt(&cur).expect("wrapper layer transform");
            }
            let fragments = parse_tunnel_inner_payload(&cur).expect("valid inner payload");
            for frag in parse_fragments(&fragments) {
                if let Some(message) = assembler.push(frag) {
                    out.push(message);
                }
            }
        }
        out
    }

    #[cfg(feature = "spec-tunnels")]
    fn build_test_ctx() -> RouterContext {
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pub_key, sign_key) = keys.router_identity();
        let identity = i2p_core::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
        RouterContext::new(
            identity,
            keys,
            i2p_config::ConfigBuilder::default().build(),
        )
    }

    /// Filler for a session sink that must be full before a build can start.
    #[cfg(feature = "spec-tunnels")]
    fn sink_filler() -> I2npOutbound {
        I2npOutbound::Auto(I2npMessage {
            msg_type: I2npMessageType::DeliveryStatus,
            payload: vec![0u8; 8],
        })
    }

    /// Waits until a build attempt has published its pending state, since the
    /// reservation must exist before the local send returns, and that interval is
    /// the window in which a fast reply may land.
    #[cfg(feature = "spec-tunnels")]
    async fn wait_for_pending_build(m: &TunnelManager) -> u32 {
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                {
                    let g = m.inner.lock().await;
                    if let Some(id) = g.pending.keys().next().copied() {
                        return id;
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the build never reserved its pending state")
    }

    /// The pending state is published before the request can leave, so a reply
    /// processed while the local send is still in progress finds its expectation
    /// and is verified by the ordinary onion unwinding.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn a_reply_racing_the_build_send_finds_its_reservation() {
        use i2p_i2np::tunnel_build::{create_build_response, TUNNEL_BUILD_RECORD_SIZE};

        let ctx = build_test_ctx();
        let own = *ctx.identity().ident_hash();
        // This is a long-format hop, and the reply onion of a standard build
        // can be built from the request record without the hop's ECIES
        // handshake.
        let (ri, peer) = build_test_peer(5, Some("0.9.50"));
        let netdb = NetDb::new();
        netdb.insert(crate::test_support::seal(ri)).await;

        // The one-slot session sink is already full, so the build send cannot
        // return until this test drains it, which is exactly the window in
        // which a fast reply lands.
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        tx.send(sink_filler()).await.expect("fill the session sink");
        ctx.register_session(peer, tx).await;

        let m = TunnelManager::new();
        let initiator = {
            let manager = m.clone();
            let ctx = ctx.clone();
            tokio::spawn(async move {
                manager
                    .initiate_build(&ctx, &netdb, peer, vec![peer], false, own)
                    .await
            })
        };

        let msg_id = wait_for_pending_build(&m).await;
        let (record_hop_of, onions) = {
            let g = m.inner.lock().await;
            let t = g.pending.get(&msg_id).expect("reserved");
            (t.record_hop_of.clone(), t.hop_onions.clone())
        };
        assert!(
            !onions.is_empty(),
            "the request onion is published with the reservation"
        );

        let mut recs = vec![[0u8; TUNNEL_BUILD_RECORD_SIZE]; record_hop_of.len()];
        let idx = record_hop_of
            .iter()
            .position(|&h| h == 0)
            .expect("the single hop owns one record");
        let num = recs.len();
        create_build_response(
            &mut recs,
            num,
            idx,
            &onions[0].state,
            &onions[0].reply_key,
            &onions[0].reply_iv,
            0,
        );
        let records: Vec<TunnelBuildRecord> = recs.into_iter().map(TunnelBuildRecord).collect();
        let profiles = crate::profiles::PeerProfiles::default();
        assert_eq!(
            m.handle_build_reply_records(msg_id, records, &profiles, false)
                .await,
            Some(own),
            "the reply is verified and promotes the tunnel while its send is in flight"
        );
        {
            let g = m.inner.lock().await;
            assert!(g.active.contains_key(&msg_id));
            assert!(
                !g.pending.contains_key(&msg_id),
                "the promotion consumed the reservation"
            );
            assert!(!g.builds_in_flight.contains_key(&msg_id));
        }
        assert_eq!(m.build_lifecycle().await.reply_received, 1);

        // The test now lets the send return by draining the filler and then the
        // build request.
        assert!(rx.recv().await.is_some());
        assert!(
            rx.recv().await.is_some(),
            "the build request reaches the session"
        );
        let handle = initiator.await.expect("join").expect("build initiated");
        assert_eq!(handle.msg_id, msg_id);
        {
            let g = m.inner.lock().await;
            assert!(
                g.active.contains_key(&msg_id),
                "the promoted tunnel stays active"
            );
            assert!(
                g.pending.is_empty(),
                "the late send must not re-create a pending entry"
            );
        }
        let life = m.build_lifecycle().await;
        assert_eq!((life.reserved, life.handed_to_transport), (1, 1));
    }

    /// A request that never left the router releases only its own reservation and
    /// its one-time reply key, and it is not reported as a refusal from a remote
    /// hop.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn a_refused_build_withdraws_its_reservation_and_one_time_key() {
        let ctx = build_test_ctx();
        let own = *ctx.identity().ident_hash();
        // With the default version the short-record path is taken, and that
        // path registers a one-time tag-garlic key for its reply before the
        // request is published.
        let (ri, peer) = build_test_peer(6, None);
        let netdb = NetDb::new();
        netdb.insert(crate::test_support::seal(ri)).await;
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        drop(rx); // The receiver is gone, so the session accepts nothing.
        ctx.register_session(peer, tx).await;
        // The dial-on-demand queue for this peer is filled so that the fallback
        // has no room either; both permitted paths are now gone.
        for _ in 0..crate::context::PENDING_SEND_MAX_PER_PEER {
            assert!(
                ctx.queue_i2np(peer, sink_filler()),
                "the dial queue fills to its per-peer cap"
            );
        }

        let m = TunnelManager::new();
        let err = m
            .initiate_build(&ctx, &netdb, peer, vec![peer], false, own)
            .await
            .expect_err("the build is refused locally");
        assert!(
            err.to_string().contains("first hop unreachable"),
            "unexpected error: {err}"
        );
        {
            let g = m.inner.lock().await;
            assert!(
                g.pending.is_empty(),
                "the reservation left no pending state"
            );
            assert!(
                g.builds_in_flight.is_empty(),
                "the reservation is withdrawn"
            );
            assert!(
                g.short_reply_keys.is_empty(),
                "the one-time reply key is released"
            );
        }
        let life = m.build_lifecycle().await;
        assert_eq!(life.reserved, 1);
        assert_eq!(life.send_failed, 1);
        assert_eq!(
            (
                life.handed_to_transport,
                life.queued,
                life.reply_received,
                life.expired
            ),
            (0, 0, 0, 0)
        );
        let cohorts = m.build_cohorts().await;
        let short = cohorts[i2p_metrics::DIR_OUT][i2p_metrics::FMT_SHORT];
        assert_eq!(
            (short.started, short.in_flight()),
            (0, 0),
            "a locally refused attempt is not charged to the build cohort"
        );
    }

    /// The rollback identifies its own reservation by token, so a successor that
    /// reused the message identifier keeps its state, and a late local failure of
    /// the previous owner cannot withdraw it.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn a_stale_rollback_leaves_a_successor_untouched() {
        let ctx = build_test_ctx();
        let own = *ctx.identity().ident_hash();
        let (ri, peer) = build_test_peer(7, Some("0.9.50"));
        let netdb = NetDb::new();
        netdb.insert(crate::test_support::seal(ri)).await;
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tx.send(sink_filler()).await.expect("fill the session sink");
        ctx.register_session(peer, tx).await;

        let m = TunnelManager::new();
        let initiator = {
            let manager = m.clone();
            let ctx = ctx.clone();
            tokio::spawn(async move {
                manager
                    .initiate_build(&ctx, &netdb, peer, vec![peer], false, own)
                    .await
            })
        };
        let msg_id = wait_for_pending_build(&m).await;
        let first_token = {
            let g = m.inner.lock().await;
            g.builds_in_flight[&msg_id].token
        };
        // A successor takes the slot, reusing the same message identifier with
        // a reservation of its own.
        let successor_token = {
            let mut g = m.inner.lock().await;
            let token = reserve_build(&mut g, msg_id, false, false, None);
            g.pending.insert(msg_id, mk_out_tunnel(msg_id, peer));
            token
        };
        assert_ne!(first_token, successor_token);
        // The old owner's send now fails locally, because the sink dies behind
        // the filler and the dial queue is full, leaving no permitted path.
        for _ in 0..crate::context::PENDING_SEND_MAX_PER_PEER {
            assert!(ctx.queue_i2np(peer, sink_filler()));
        }
        drop(rx);
        assert!(
            initiator.await.expect("join").is_err(),
            "the first owner reports its own local failure"
        );
        let g = m.inner.lock().await;
        assert!(
            g.pending.contains_key(&msg_id),
            "the successor's pending state survives the stale rollback"
        );
        assert_eq!(
            g.builds_in_flight.get(&msg_id).map(|a| a.token),
            Some(successor_token),
            "the successor's reservation survives"
        );
    }

    /// The dial queue holds a request for 30 s while the plain pending window is 10
    /// s, so an attempt whose request is still queued must outlive that window,
    /// expire at its own deadline, and release its reply key at that moment.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn a_queued_build_is_not_pruned_behind_a_live_path() {
        let ctx = build_test_ctx();
        let own = *ctx.identity().ident_hash();
        let (ri, peer) = build_test_peer(8, None);
        let netdb = NetDb::new();
        netdb.insert(crate::test_support::seal(ri)).await;
        // Without a session, the request enters the dial-on-demand queue.
        let m = TunnelManager::new();
        let handle = m
            .initiate_build(&ctx, &netdb, peer, vec![peer], false, own)
            .await
            .expect("the build is queued for a dial");
        let msg_id = handle.msg_id;
        {
            let g = m.inner.lock().await;
            let a = g.builds_in_flight.get(&msg_id).expect("reserved");
            assert_eq!(a.stage, BuildStage::Queued);
            assert!(
                a.deadline_ms
                    >= a.created_ms + BUILD_QUEUED_TIMEOUT_MS - BUILD_REPLY_TIMEOUT_MS,
                "a queued attempt owns the dial window plus the reply window"
            );
        }
        assert_eq!(m.build_lifecycle().await.queued, 1);
        // The attempt is treated as having waited 15 s, longer than the plain
        // pending window yet still inside the dial window.
        {
            let mut g = m.inner.lock().await;
            let now = now_ms();
            let a = g.builds_in_flight.get_mut(&msg_id).expect("reserved");
            a.created_ms = now.saturating_sub(15_000);
            a.deadline_ms = now.saturating_add(BUILD_QUEUED_TIMEOUT_MS - 15_000);
            g.pending.get_mut(&msg_id).expect("pending").created_ms = a.created_ms;
        }
        let (removed, _, _) = m
            .prune_expired(10_000, 660_000, &crate::profiles::PeerProfiles::default())
            .await;
        assert_eq!(
            removed, 0,
            "a queued request is still on an allowed path"
        );
        // Once its own deadline has passed, the attempt disappears.
        {
            let mut g = m.inner.lock().await;
            if let Some(a) = g.builds_in_flight.get_mut(&msg_id) {
                a.deadline_ms = now_ms().saturating_sub(1);
            }
        }
        let (removed, _, _) = m
            .prune_expired(10_000, 660_000, &crate::profiles::PeerProfiles::default())
            .await;
        assert_eq!(removed, 1);
        {
            let g = m.inner.lock().await;
            assert!(!g.pending.contains_key(&msg_id));
            assert!(!g.builds_in_flight.contains_key(&msg_id));
            assert!(
                g.short_reply_keys.is_empty(),
                "the expired attempt releases its reply key"
            );
        }
        assert_eq!(m.build_lifecycle().await.expired, 1);
    }

    /// The pair test is registered before its probe is sent, so a reply that
    /// arrives while the send is still in progress is matched and the round trip is
    /// sampled.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn a_fast_pair_test_reply_is_matched_by_its_registration() {
        let ctx = build_test_ctx();
        let peer = [0x31u8; 32];
        // The first hop of the outbound tunnel has a full session sink, so the
        // probe cannot return until this test drains it.
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        tx.send(sink_filler()).await.expect("fill the session sink");
        ctx.register_session(peer, tx).await;

        let m = TunnelManager::new();
        let in_tid = 0x2222u32;
        let in_build = 0x1111u32;
        let out_id = 0x0101u32;
        {
            let mut g = m.inner.lock().await;
            g.install_outbound(mk_out_tunnel(out_id, peer));
            install_fixture_inbound(&mut g, mk_in_tunnel(in_build, [0x41u8; 32], in_tid));
        }
        let prober = {
            let manager = m.clone();
            let ctx = ctx.clone();
            tokio::spawn(async move { manager.send_one_tunnel_test(&ctx, &TEST_POOL).await })
        };
        let payload = tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                {
                    let g = m.inner.lock().await;
                    if let Some((id, entry)) = g
                        .tests
                        .iter()
                        .next()
                        .map(|(id, entry)| (*id, entry.clone()))
                    {
                        let ts = monotonic_us().saturating_sub(2_000);
                        break sealed_payload(&entry, id, ts);
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(1)).await;
            }
        })
        .await
        .expect("the test is registered before the probe is sent");
        assert!(
            m.process_tunnel_test(&payload, Some(in_build), None).await,
            "the fast reply finds its test"
        );
        {
            let g = m.inner.lock().await;
            assert!(
                g.quality.contains_key(&out_id),
                "the round trip is sampled on the outbound leg"
            );
            assert!(g.tests.is_empty());
        }
        // The test now lets the probe finish.
        assert!(rx.recv().await.is_some());
        assert!(rx.recv().await.is_some());
        assert!(
            prober.await.expect("join"),
            "the probe itself reports success"
        );
        assert!(m.inner.lock().await.tested_pairs.contains(&(out_id, in_build)));
    }

    /// A tunnel is ready only when the reply covers every real hop, and a short
    /// reply leaves hops unverified and must not promote the tunnel.
    #[test]
    fn build_ready_needs_every_real_hop_verified() {
        assert!(judge_build_rets(&[0, 0], 2).is_ok());
        assert!(
            judge_build_rets(&[0], 2).is_err(),
            "a missing hop is not an acceptance"
        );
        assert!(judge_build_rets(&[], 1).is_err());
        assert_eq!(judge_build_rets(&[0, 7], 2).err(), Some((1, 7, vec![0, 7])));
    }

    /// The resource snapshot carries the complete field set, including the fields
    /// that the five-minute log once lost, and every build cohort balances:
    /// `started == accepted + explicit_reject + unwind_failed + expired + in_flight`.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn resource_snapshot_json_and_log_consistency() {
        let m = TunnelManager::new();
        let now = now_ms();
        {
            let mut g = m.inner.lock().await;
            // Two outbound builds time out, one for each format.
            for (id, short) in [(31u32, false), (32u32, true)] {
                g.pending.insert(
                    id,
                    OutboundTunnel {
                        id,
                        pool: [0u8; 32],
                        statuses: Vec::new(),
                        created_ms: now.saturating_sub(60_000),
                        promoted_ms: None,
                        generation: next_tunnel_generation(),
                        sent_msgs: 0,
                        send_failed: 0,
                        hop_onions: Vec::new(),
                        record_hop_of: Vec::new(),
                        hop_meta: Vec::new(),
                        layer_keys: Default::default(),
                        short_keys: if short { Some(Vec::new()) } else { None },
                    },
                );
                build_cohort_mut(&mut g, false, !short).started += 1;
            }
            // The inbound cohorts have every other term non-zero, so the
            // balance is checked against real numbers rather than against zeros
            // alone.
            let long = build_cohort_mut(&mut g, true, true);
            long.started = 2;
            long.accepted = 1;
            long.unwind_failed = 1;
            let short = build_cohort_mut(&mut g, true, false);
            short.started = 3;
            short.accepted = 1;
        }
        let (expired, _, _) = m
            .prune_expired(10_000, 660_000, &crate::profiles::PeerProfiles::default())
            .await;
        assert_eq!(expired, 2, "both pending builds time out");

        let pools = crate::tunnel_pool::TunnelPoolManager::default();
        pools
            .register_pool(crate::tunnel_pool::TunnelPool::new("exploratory"))
            .await;
        let snap = crate::metrics_view::RouterResourceSnapshot::capture(
            None,
            None,
            Some(&m),
            Some(&pools),
            None,
            None,
        )
        .await;
        let json = snap.to_json();
        let log = snap.log_resource_line();

        // Every key served by `/api/status.resources` appears in the line as
        // well, since the line is rendered from the same captured map.
        let obj = json.as_object().expect("resources block");
        assert!(!obj.is_empty());
        for key in obj.keys() {
            assert!(
                log.contains(&format!("{key}=")),
                "the log line is missing the JSON field {key}"
            );
        }

        // These are the fields that the old five-minute line dropped.
        for key in [
            "stream_syn",
            "ecies_decrypt_by_index",
            "build_cohorts",
            "http_framing",
            "http_keepalive",
            "ssu2_recv_dropped",
            "ssu2_inbound_unrouted",
            "ssu2_recv_errors",
            "i2cp_send_rejected",
            "datagram_send_rejected",
        ] {
            assert!(obj.contains_key(key), "missing {key}");
            assert!(log.contains(&format!("{key}=")), "log is missing {key}");
        }
        assert_eq!(obj["ecies_decrypt_by_index"].as_array().unwrap().len(), 4);
        assert!(obj["http_framing"]["answered"].is_u64());
        assert!(obj["http_keepalive"]["pooled"].is_u64());
        assert!(obj["http_keepalive"]["stale"].is_u64());
        assert!(obj["stream_syn"]["count"].is_u64());

        // The cohort balance holds, including the `unwind_failed` and
        // `in_flight` terms that the log never reported.
        let cohorts = obj["build_cohorts"].as_array().expect("build_cohorts");
        assert_eq!(cohorts.len(), 4);
        let mut started = 0u64;
        for row in cohorts {
            let n = |k: &str| row[k].as_u64().unwrap_or_else(|| panic!("cohort {k}"));
            assert_eq!(
                n("started"),
                n("accepted")
                    + n("explicit_reject")
                    + n("unwind_failed")
                    + n("expired")
                    + n("in_flight"),
                "cohort does not balance: {row}"
            );
            started += n("started");
        }
        assert_eq!(started, 7, "every seeded cohort is reported");
    }

    #[cfg(feature = "spec-tunnels")]
    fn test_pool_out_entry(
        tunnel_id: u32,
        created_ms: u64,
        promoted_ms: Option<u64>,
        generation: u64,
    ) -> crate::tunnel_pool::PoolOutboundTunnel {
        crate::tunnel_pool::PoolOutboundTunnel {
            tunnel_id,
            gateway_tunnel_id: 0x0A0A,
            first_hop: [0x11u8; 32],
            created_ms,
            promoted_ms,
            generation,
            messages_sent: 0,
            bytes_sent: 0,
        }
    }

    #[cfg(feature = "spec-tunnels")]
    fn test_pool_in_entry(
        tunnel_id: u32,
        created_ms: u64,
        promoted_ms: Option<u64>,
        generation: u64,
    ) -> crate::tunnel_pool::PoolInboundTunnel {
        crate::tunnel_pool::PoolInboundTunnel {
            tunnel_id,
            gateway: [0x22u8; 32],
            created_ms,
            promoted_ms,
            generation,
            messages_received: 0,
            bytes_received: 0,
        }
    }

    /// One rule of usability governs the manager selection, the web console's
    /// `tunnel_pools[]` rows and `resources.tunnels_usable_*` in both directions,
    /// with promotion lagging creation and the last age bucket lying strictly
    /// `> 600 s` from creation.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn usable_counts_match_web_console_selection_and_age_boundaries() {
        let ctx = build_test_ctx();
        let pool_id = *ctx.identity().ident_hash();
        let m = TunnelManager::new();
        let pools = crate::tunnel_pool::TunnelPoolManager::default();
        let pool = crate::tunnel_pool::TunnelPool::with_pool_id(
            "exploratory",
            pool_id,
            crate::tunnel_pool::TunnelPoolConfig::default(),
        );
        pools.register_pool(pool.clone()).await;
        let console = crate::web_console::WebConsole::new(Default::default());
        console.set_router_context(ctx.clone()).await;
        console.set_tunnel_manager(m.clone()).await;
        console.set_pool_manager(pools.clone()).await;

        // The exact boundary of the shared rule is checked here with a
        // deterministic, fixed `now`.
        let rule_now = 10_000_000u64;
        assert!(tunnel_age_usable(rule_now - 599_999, rule_now));
        assert!(!tunnel_age_usable(rule_now - 600_000, rule_now));
        let meta = EstablishedTunnelMeta {
            pool: pool_id,
            created_ms: rule_now - 599_999,
            generation: 7,
            suspect: false,
        };
        assert!(pool_entry_is_usable(
            &pool_id,
            rule_now - 599_999,
            true,
            7,
            &meta,
            rule_now
        ));
        assert!(!pool_entry_is_usable(
            &pool_id,
            rule_now - 600_000,
            true,
            7,
            &meta,
            rule_now
        ));
        assert!(!pool_entry_is_usable(
            &pool_id,
            rule_now - 599_999,
            false,
            7,
            &meta,
            rule_now
        ));
        assert!(!pool_entry_is_usable(
            &pool_id,
            rule_now - 599_999,
            true,
            8,
            &meta,
            rule_now
        ));

        const OUT_ID: u32 = 0x4242;
        const IN_ID: u32 = 0x4343;
        for (age, expect_usable) in [
            (599_000u64, true),
            (600_000, false),
            (610_000, false),
            (660_000, false),
        ] {
            let base = now_ms();
            let created = base.saturating_sub(age);
            // Seconds spent between creation and promotion must not extend the
            // tunnel's usable life.
            let promoted = Some(created + 5_000);
            let out_gen = next_tunnel_generation();
            let in_gen = next_tunnel_generation();
            {
                let mut g = m.inner.lock().await;
                g.active.clear();
                g.inbound.clear();
                g.inbound_by_build.clear();
                g.test_failures.clear();
                let mut out = mk_out_tunnel(OUT_ID, [0x11u8; 32]);
                out.pool = pool_id;
                out.created_ms = created;
                out.promoted_ms = promoted;
                out.generation = out_gen;
                g.install_outbound(out);
                let mut inb = mk_in_tunnel(IN_ID, [0x22u8; 32], 0x2222);
                inb.pool = pool_id;
                inb.created_ms = created;
                inb.promoted_ms = promoted;
                inb.generation = in_gen;
                install_fixture_inbound(&mut g, inb);
            }
            pool.test_set_tunnels(
                vec![test_pool_out_entry(OUT_ID, created, promoted, out_gen)],
                vec![test_pool_in_entry(IN_ID, created, promoted, in_gen)],
            )
            .await;
            assert_eq!(
                m.next_outbound_for_send(Some(&pool_id), &[])
                    .await
                    .is_some(),
                expect_usable,
                "outbound selection at age {age}"
            );
            assert_eq!(
                m.next_inbound_for_send(Some(&pool_id), &[])
                    .await
                    .is_some(),
                expect_usable,
                "inbound selection at age {age}"
            );
            console.refresh_status_snapshot().await;
            let v: serde_json::Value =
                serde_json::from_str(&console.status_json_for_tests().await).unwrap();
            let row = &v["tunnel_pools"][0];
            assert_eq!(row["active_out"], 1, "age {age}");
            assert_eq!(row["active_in"], 1, "age {age}");
            let want = u64::from(expect_usable);
            assert_eq!(
                row["usable_out"], want,
                "tunnel_pools.usable_out at age {age}"
            );
            assert_eq!(
                row["usable_in"], want,
                "tunnel_pools.usable_in at age {age}"
            );
            assert_eq!(
                v["resources"]["tunnels_usable_out"], want,
                "resources.tunnels_usable_out at age {age}"
            );
            assert_eq!(
                v["resources"]["tunnels_usable_in"], want,
                "resources.tunnels_usable_in at age {age}"
            );
        }
    }

    /// A suspect tunnel leaves the usable set in both the manager and the console,
    /// and a reused build identifier carrying a new generation keeps the stale pool
    /// entry from counting until sync binds it anew.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn usable_snapshot_excludes_suspect_and_stale_generation() {
        let ctx = build_test_ctx();
        let pool_id = *ctx.identity().ident_hash();
        let m = TunnelManager::new();
        let pools = crate::tunnel_pool::TunnelPoolManager::default();
        let pool = crate::tunnel_pool::TunnelPool::with_pool_id(
            "exploratory",
            pool_id,
            crate::tunnel_pool::TunnelPoolConfig::default(),
        );
        pools.register_pool(pool.clone()).await;
        let console = crate::web_console::WebConsole::new(Default::default());
        console.set_router_context(ctx.clone()).await;
        console.set_tunnel_manager(m.clone()).await;
        console.set_pool_manager(pools.clone()).await;

        const OUT_ID: u32 = 0x5151;
        const IN_ID: u32 = 0x5252;
        let base = now_ms();
        let created = base.saturating_sub(2_000);
        let promoted = Some(created + 500);
        let out_gen = next_tunnel_generation();
        let in_gen = next_tunnel_generation();
        {
            let mut g = m.inner.lock().await;
            let mut out = mk_out_tunnel(OUT_ID, [0x11u8; 32]);
            out.pool = pool_id;
            out.created_ms = created;
            out.promoted_ms = promoted;
            out.generation = out_gen;
            g.install_outbound(out);
            let mut inb = mk_in_tunnel(IN_ID, [0x22u8; 32], 0x2222);
            inb.pool = pool_id;
            inb.created_ms = created;
            inb.promoted_ms = promoted;
            inb.generation = in_gen;
            install_fixture_inbound(&mut g, inb);
        }
        pool.test_set_tunnels(
            vec![test_pool_out_entry(OUT_ID, created, promoted, out_gen)],
            vec![test_pool_in_entry(IN_ID, created, promoted, in_gen)],
        )
        .await;
        assert_eq!(
            pools.usable_snapshot(Some(&m), now_ms()).await.usable_out,
            1
        );

        // A second consecutive test failure marks both rows suspect.
        {
            let mut g = m.inner.lock().await;
            g.test_failures
                .insert(OUT_ID, TunnelManager::TEST_FAILURES_TO_FAIL);
            g.test_failures
                .insert(IN_ID, TunnelManager::TEST_FAILURES_TO_FAIL);
        }
        assert_eq!(m.usable_counts(Some(&pool_id)).await, (0, 0));
        assert!(m.outbound_ready(OUT_ID, &pool_id).await.is_none());
        let snap = pools.usable_snapshot(Some(&m), now_ms()).await;
        assert_eq!((snap.usable_out, snap.usable_in), (0, 0));
        console.refresh_status_snapshot().await;
        let v: serde_json::Value =
            serde_json::from_str(&console.status_json_for_tests().await).unwrap();
        assert_eq!(v["tunnel_pools"][0]["usable_out"], 0);
        assert_eq!(v["tunnel_pools"][0]["usable_in"], 0);
        assert_eq!(v["resources"]["tunnels_usable_out"], 0);
        assert_eq!(v["resources"]["tunnels_usable_in"], 0);

        // A healthy alternative is chosen over a suspect row.
        const OUT_OK: u32 = 0x5161;
        const IN_OK: u32 = 0x5262;
        let ok_out_gen = next_tunnel_generation();
        let ok_in_gen = next_tunnel_generation();
        {
            let mut g = m.inner.lock().await;
            let mut out = mk_out_tunnel(OUT_OK, [0x33u8; 32]);
            out.pool = pool_id;
            out.created_ms = created;
            out.promoted_ms = promoted;
            out.generation = ok_out_gen;
            g.install_outbound(out);
            let mut inb = mk_in_tunnel(IN_OK, [0x44u8; 32], 0x3333);
            inb.pool = pool_id;
            inb.created_ms = created;
            inb.promoted_ms = promoted;
            inb.generation = ok_in_gen;
            install_fixture_inbound(&mut g, inb);
        }
        pool.test_set_tunnels(
            vec![
                test_pool_out_entry(OUT_ID, created, promoted, out_gen),
                test_pool_out_entry(OUT_OK, created, promoted, ok_out_gen),
            ],
            vec![
                test_pool_in_entry(IN_ID, created, promoted, in_gen),
                test_pool_in_entry(IN_OK, created, promoted, ok_in_gen),
            ],
        )
        .await;
        assert_eq!(
            m.next_outbound_for_send(Some(&pool_id), &[])
                .await
                .map(|p| p.0),
            Some(OUT_OK)
        );
        assert_eq!(
            m.next_inbound_for_send(Some(&pool_id), &[])
                .await
                .map(|p| p.0),
            Some(IN_OK)
        );

        // The manager rows are replaced by a new generation under the same
        // build identifiers, so the pool entries still name the old generation
        // and must stop counting until sync binds the new one.
        let new_out_gen = next_tunnel_generation();
        let new_in_gen = next_tunnel_generation();
        {
            let mut g = m.inner.lock().await;
            g.test_failures.clear();
            g.active.remove(&OUT_OK);
            g.active.get_mut(&OUT_ID).expect("old outbound row").generation = new_out_gen;
            let endpoint_tid = g
                .inbound_by_build
                .get(&IN_ID)
                .copied()
                .expect("old inbound mapping");
            let tid_ok = g.inbound_by_build.get(&IN_OK).copied().unwrap_or(0);
            // The healthy pair is removed so that only the regenerated tunnel
            // remains.
            let _ = g.remove_inbound(tid_ok);
            if let Some(inb) = g.inbound.get_mut(&endpoint_tid) {
                inb.generation = new_in_gen;
            }
        }
        let snap = pools.usable_snapshot(Some(&m), now_ms()).await;
        assert_eq!(
            (snap.usable_out, snap.usable_in),
            (0, 0),
            "stale generation entries are not usable"
        );
        console.refresh_status_snapshot().await;
        let v: serde_json::Value =
            serde_json::from_str(&console.status_json_for_tests().await).unwrap();
        assert_eq!(v["tunnel_pools"][0]["usable_out"], 0);
        assert_eq!(v["tunnel_pools"][0]["usable_in"], 0);
        assert_eq!(v["resources"]["tunnels_usable_out"], 0);
        assert_eq!(v["resources"]["tunnels_usable_in"], 0);

        // Sync drops the stale entries and adopts the live generation.
        pool.sync_with_manager(&m, &ctx).await;
        let snap = pools.usable_snapshot(Some(&m), now_ms()).await;
        assert_eq!(
            (snap.usable_out, snap.usable_in),
            (1, 1),
            "sync binds the current generation"
        );
    }

    /// The production pool-sync path stamps the first usable tunnel of each
    /// direction once on the router instance, and the web console reports that
    /// stamp as uptime.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn first_usable_tunnels_are_stamped_by_sync_and_visible_in_web_console() {
        let ctx = build_test_ctx();
        let pool_id = *ctx.identity().ident_hash();
        let m = TunnelManager::new();
        let pools = crate::tunnel_pool::TunnelPoolManager::default();
        let pool = crate::tunnel_pool::TunnelPool::with_pool_id(
            "exploratory",
            pool_id,
            crate::tunnel_pool::TunnelPoolConfig::default(),
        );
        pools.register_pool(pool.clone()).await;
        let console = crate::web_console::WebConsole::new(Default::default());
        console.set_router_context(ctx.clone()).await;
        console.set_tunnel_manager(m.clone()).await;
        console.set_pool_manager(pools.clone()).await;

        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        const OUT_ID: u32 = 0x6161;
        const IN_ID: u32 = 0x6262;
        let base = now_ms();
        let created = base.saturating_sub(2_000);
        let out_gen = next_tunnel_generation();
        let in_gen = next_tunnel_generation();
        {
            let mut g = m.inner.lock().await;
            let mut out = mk_out_tunnel(OUT_ID, [0x11u8; 32]);
            out.pool = pool_id;
            out.created_ms = created;
            out.promoted_ms = Some(base);
            out.generation = out_gen;
            g.install_outbound(out);
            let mut inb = mk_in_tunnel(IN_ID, [0x22u8; 32], 0x2222);
            inb.pool = pool_id;
            inb.created_ms = created;
            inb.promoted_ms = Some(base);
            inb.generation = in_gen;
            install_fixture_inbound(&mut g, inb);
        }
        pool.test_set_tunnels(
            vec![test_pool_out_entry(OUT_ID, created, None, 0)],
            vec![test_pool_in_entry(IN_ID, created, None, 0)],
        )
        .await;
        pool.sync_with_manager(&m, &ctx).await;

        let started = ctx.started_at_ms();
        let first_out = ctx.tunnel_first_usable_ms(false);
        let first_in = ctx.tunnel_first_usable_ms(true);
        assert!(first_out > started, "outbound stamp uses real uptime");
        assert!(first_in > started, "inbound stamp uses real uptime");

        // A later usable tunnel must leave the instance stamps where they are.
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        const OUT_ID_2: u32 = 0x6162;
        const IN_ID_2: u32 = 0x6263;
        let out_gen_2 = next_tunnel_generation();
        let in_gen_2 = next_tunnel_generation();
        {
            let mut g = m.inner.lock().await;
            let mut out = mk_out_tunnel(OUT_ID_2, [0x33u8; 32]);
            out.pool = pool_id;
            out.created_ms = base;
            out.promoted_ms = Some(now_ms());
            out.generation = out_gen_2;
            g.install_outbound(out);
            let mut inb = mk_in_tunnel(IN_ID_2, [0x44u8; 32], 0x3333);
            inb.pool = pool_id;
            inb.created_ms = base;
            inb.promoted_ms = Some(now_ms());
            inb.generation = in_gen_2;
            install_fixture_inbound(&mut g, inb);
        }
        pool.test_set_tunnels(
            vec![
                test_pool_out_entry(OUT_ID, created, Some(base), out_gen),
                test_pool_out_entry(OUT_ID_2, base, None, 0),
            ],
            vec![
                test_pool_in_entry(IN_ID, created, Some(base), in_gen),
                test_pool_in_entry(IN_ID_2, base, None, 0),
            ],
        )
        .await;
        pool.sync_with_manager(&m, &ctx).await;
        assert_eq!(ctx.tunnel_first_usable_ms(false), first_out);
        assert_eq!(ctx.tunnel_first_usable_ms(true), first_in);

        console.refresh_status_snapshot().await;
        let v: serde_json::Value =
            serde_json::from_str(&console.status_json_for_tests().await).unwrap();
        assert_eq!(
            v["resources"]["tunnel_first_usable_out_ms"],
            first_out - started
        );
        assert_eq!(
            v["resources"]["tunnel_first_usable_in_ms"],
            first_in - started
        );
        assert!(
            v["resources"]["tunnel_first_usable_out_ms"]
                .as_u64()
                .unwrap()
                > 0
        );
        assert!(
            v["resources"]["tunnel_first_usable_in_ms"]
                .as_u64()
                .unwrap()
                > 0
        );
    }

    /// The reference notion of an established tunnel still holds true for a
    /// tunnel in the test-failed state, so one failed test keeps a tunnel in
    /// service and only the second consecutive failure takes it out, as the
    /// reference test sweep does; benching after the first was our own stricter
    /// rule, and at a high test-failure rate it emptied the pool and fed the
    /// rebuild storm that it was measuring.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn one_failed_test_keeps_tunnel_in_service() {
        let m = TunnelManager::new();
        let mut g = m.inner.lock().await;
        assert!(!TunnelManager::is_suspect(&g, 7), "no failure yet");
        assert!(!TunnelManager::is_suspect(&g, 99), "unknown build id");
        g.test_failures.insert(7, 1);
        assert!(
            !TunnelManager::is_suspect(&g, 7),
            "one failed test keeps the tunnel in service (i2pd parity)"
        );
        g.test_failures.insert(7, TunnelManager::TEST_FAILURES_TO_FAIL);
        assert!(
            TunnelManager::is_suspect(&g, 7),
            "the second consecutive failure benches it"
        );
    }

    /// Tunnels are served strictly per pool: sends, leases and counts never
    /// cross from one pool to another, following the reference per-destination
    /// pool model.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn pools_are_isolated() {
        let m = TunnelManager::new();
        const POOL_A: PoolId = [0xAAu8; 32];
        const POOL_B: PoolId = [0xBBu8; 32];
        {
            let mut g = m.inner.lock().await;
            let mut a = mk_out_tunnel(10, [0x11u8; 32]);
            a.pool = POOL_A;
            let mut b = mk_out_tunnel(20, [0x22u8; 32]);
            b.pool = POOL_B;
            g.active.insert(10, a);
            g.active.insert(20, b);
            let mut ia = mk_in_tunnel(30, [0x33u8; 32], 0x0030);
            ia.pool = POOL_A;
            let mut ib = mk_in_tunnel(40, [0x44u8; 32], 0x0040);
            ib.pool = POOL_B;
            install_fixture_inbound(&mut g, ia);
            install_fixture_inbound(&mut g, ib);
        }
        assert_eq!(
            m.next_outbound_for_send(Some(&POOL_A), &[])
                .await
                .map(|p| p.0),
            Some(10)
        );
        assert_eq!(
            m.next_outbound_for_send(Some(&POOL_B), &[])
                .await
                .map(|p| p.0),
            Some(20)
        );
        let leases = |v: Vec<([u8; 32], u32, u64)>| {
            v.into_iter().map(|(g, t, _)| (g, t)).collect::<Vec<_>>()
        };
        assert_eq!(
            leases(m.inbound_leases(&POOL_A).await),
            vec![([0x33u8; 32], 0x0030)]
        );
        assert_eq!(
            leases(m.inbound_leases(&POOL_B).await),
            vec![([0x44u8; 32], 0x0040)]
        );
        assert_eq!(m.established_counts(Some(&POOL_A)).await, (1, 1));
        assert_eq!(m.established_counts(None).await, (2, 2));
        // Unknown pools hold no leases and receive no sends.
        assert!(m.inbound_leases(&[0x55u8; 32]).await.is_empty());
        assert!(m
            .next_outbound_for_send(Some(&[0x55u8; 32]), &[])
            .await
            .is_none());
        // With pool A empty, its sends fail even though pool B holds tunnels.
        {
            let mut g = m.inner.lock().await;
            g.active.remove(&10);
        }
        assert!(m
            .next_outbound_for_send(Some(&POOL_A), &[])
            .await
            .is_none());
        assert!(m.next_outbound_for_send(None, &[]).await.is_some());
    }

    /// The lease anchor is the tunnel's creation time, not the moment when the
    /// build confirmed, as the reference lease-set rule has it, and the publication
    /// filter (`tunnel_expiring`) cuts at exactly the same instant, creation +
    /// `TUNNEL_EXPIRATION_TIMEOUT` - `TUNNEL_EXPIRATION_THRESHOLD` (600 s); a lease
    /// therefore never outlives the tunnel and never dies before it.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn inbound_leases_use_the_creation_time_base() {
        let m = TunnelManager::new();
        let now = now_ms();
        let young_created_ms = now.saturating_sub(60_000);
        {
            let mut g = m.inner.lock().await;
            let mut young = mk_in_tunnel(10, [0x11u8; 32], 0x0010);
            young.created_ms = young_created_ms;
            // The build confirmed 45 s after creation, and anchoring on that
            // moment would report a different and shorter-lived lease.
            young.promoted_ms = Some(young_created_ms + 45_000);
            let mut expiring = mk_in_tunnel(20, [0x22u8; 32], 0x0020);
            // The filter threshold has been reached, since creation + 600 s has
            // now passed.
            expiring.created_ms = now.saturating_sub(600_000);
            expiring.promoted_ms = Some(now.saturating_sub(590_000));
            install_fixture_inbound(&mut g, young);
            install_fixture_inbound(&mut g, expiring);
        }
        let leases = m.inbound_leases(&TEST_POOL).await;
        assert_eq!(
            leases,
            vec![([0x11u8; 32], 0x0010, young_created_ms / 1000)],
            "creation seconds, and the expiring tunnel is filtered exactly at created + 600 s"
        );
        // The lease end derived from that anchor still lies in the future while
        // the filter still offers the tunnel, and in this way the two
        // boundaries coincide.
        let end = leases[0].2 + TUNNEL_EXPIRATION_TIMEOUT_MS / 1000
            - TUNNEL_EXPIRATION_THRESHOLD_MS / 1000;
        assert!(end > now / 1000);
        assert_eq!(end, young_created_ms / 1000 + 600);
        // The router-side lease set uses exactly that end date, so publication
        // and selection share a single time base.
        let candidates = crate::dest::lease_candidates(&m, &TEST_POOL).await;
        assert_eq!(candidates.len(), 1);
        assert_eq!(candidates[0].end_secs as u64, end);
        assert!(candidates[0].is_valid_at(now / 1000 + 1));
    }

    /// A struck or crawling inbound tunnel must not appear in our published
    /// `LeaseSet2` while two clean ones exist.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn inbound_leases_publish_only_the_clean_tunnels() {
        let m = TunnelManager::new();
        {
            let mut g = m.inner.lock().await;
            for (build, gw, tid, eff) in [
                (10u32, 0x11u8, 0x0010u32, 800_000u64),
                (20, 0x22, 0x0020, 950_000),
                (30, 0x33, 0x0030, 700_000),
            ] {
                install_fixture_inbound(&mut g, mk_in_tunnel(build, [gw; 32], tid));
                g.quality.insert(
                    build,
                    TunnelQuality {
                        ewma_rtt_us: eff,
                        min_rtt_us: eff,
                        samples: 2,
                        last_ok_ms: now_ms(),
                        stream_loss_strikes: 0,
                    },
                );
            }
            // The fastest tunnel has failed one test.
            g.test_failures.insert(30, 1);
        }
        let tids = |leases: Vec<([u8; 32], u32, u64)>| -> std::collections::HashSet<u32> {
            leases.into_iter().map(|(_, tid, _)| tid).collect()
        };
        assert_eq!(
            tids(m.inbound_leases(&TEST_POOL).await),
            std::collections::HashSet::from([0x0010u32, 0x0020]),
            "the struck tunnel is filtered while two clean ones exist"
        );
        // On the other arm, a 3500 ms outlier is filtered in the same manner.
        {
            let mut g = m.inner.lock().await;
            g.test_failures.remove(&30);
            let q = g.quality.get_mut(&30).expect("row");
            q.ewma_rtt_us = 3_500_000;
            q.min_rtt_us = 3_500_000;
        }
        assert_eq!(
            tids(m.inbound_leases(&TEST_POOL).await),
            std::collections::HashSet::from([0x0010u32, 0x0020]),
            "the anomalous outlier is filtered too"
        );
        // When only a single clean tunnel remains, the filter stands down,
        // since a thin pool publishes what it has.
        {
            let mut g = m.inner.lock().await;
            g.test_failures.insert(20, 1);
        }
        assert_eq!(
            m.inbound_leases(&TEST_POOL).await.len(),
            3,
            "fewer than two clean tunnels fall back to the healthy set"
        );
    }

    /// Suspect tunnels, those that have failed a liveness test, are excluded
    /// from service, whether for sends, lease candidates or paired outbound
    /// chains, while healthy alternatives exist; they return only when nothing
    /// else is available.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn suspect_tunnels_excluded_from_service() {
        let m = TunnelManager::new();
        {
            let mut g = m.inner.lock().await;
            g.active.insert(10, mk_out_tunnel(10, [0xAAu8; 32]));
            g.active.insert(20, mk_out_tunnel(20, [0xBBu8; 32]));
            install_fixture_inbound(&mut g, mk_in_tunnel(30, [0xCCu8; 32], 0x0030));
            install_fixture_inbound(&mut g, mk_in_tunnel(40, [0xDDu8; 32], 0x0040));
            // A tunnel is benched only after the second consecutive failed
            // test, since the reference notion of an established tunnel treats
            // the test-failed state as serviceable, so both map entries sit at
            // the threshold.
            g.test_failures.insert(10, TunnelManager::TEST_FAILURES_TO_FAIL);
            g.test_failures.insert(30, TunnelManager::TEST_FAILURES_TO_FAIL);
        }
        assert_eq!(m.suspect_outbound_build_ids().await, HashSet::from([10]));
        assert_eq!(m.suspect_inbound_build_ids().await, HashSet::from([30]));
        // Sends pass the suspect tunnels by.
        for _ in 0..20 {
            assert_eq!(
                m.next_outbound_for_send(Some(&TEST_POOL), &[])
                    .await
                    .map(|p| p.0),
                Some(20)
            );
            assert_eq!(
                m.next_inbound_for_send(Some(&TEST_POOL), &[])
                    .await
                    .map(|p| p.0),
                Some(40)
            );
        }
        // Lease candidates and paired chains pass them by as well.
        assert_eq!(
            m.inbound_leases(&TEST_POOL)
                .await
                .into_iter()
                .map(|(g, t, _)| (g, t))
                .collect::<Vec<_>>(),
            vec![([0xDDu8; 32], 0x0040)]
        );
        assert_eq!(
            m.established_outbound_chains(Some(&TEST_POOL))
                .await
                .iter()
                .map(|(id, _)| *id)
                .collect::<Vec<_>>(),
            vec![20]
        );
        // When only suspects remain, they are used again, so that service never
        // stalls altogether.
        {
            let mut g = m.inner.lock().await;
            g.active.remove(&20);
            let tid = g.inbound_by_build.remove(&40).unwrap();
            g.inbound.remove(&tid);
        }
        assert_eq!(
            m.next_outbound_for_send(Some(&TEST_POOL), &[])
                .await
                .map(|p| p.0),
            Some(10)
        );
        assert_eq!(
            m.next_inbound_for_send(Some(&TEST_POOL), &[])
                .await
                .map(|p| p.0),
            Some(30)
        );
        assert_eq!(
            m.inbound_leases(&TEST_POOL)
                .await
                .into_iter()
                .map(|(g, t, _)| (g, t))
                .collect::<Vec<_>>(),
            vec![([0xCCu8; 32], 0x0030)]
        );
    }

    /// The sweep follows the reference test rule: a first timeout marks the
    /// tunnel suspect yet keeps it, a second removes it once a replacement
    /// exists in that direction, and the last tunnel is never removed, its
    /// counter clamped rather than reset, since the old reset kept dead tunnels
    /// in service forever.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn tunnel_test_sweep_marks_suspect_then_removes() {
        let m = TunnelManager::new();
        {
            let mut g = m.inner.lock().await;
            g.active.insert(10, mk_out_tunnel(10, [0xAAu8; 32]));
            g.active.insert(20, mk_out_tunnel(20, [0xBBu8; 32]));
            install_fixture_inbound(&mut g, mk_in_tunnel(30, [0xCCu8; 32], 0x0030));
            install_fixture_inbound(&mut g, mk_in_tunnel(40, [0xDDu8; 32], 0x0040));
        }
        let now = now_ms();
        let profiles = crate::profiles::PeerProfiles::default();
        let mk_test = |g: &TunnelManagerInner, out_id: u32, in_id: u32| {
            test_entry(g, out_id, in_id, [0x11; 32], now - 60_000)
        };
        // For the first timed-out pair, each leg takes one strike and nothing
        // is removed.
        {
            let mut g = m.inner.lock().await;
            let entry = mk_test(&g, 10, 30);
            g.tests.insert(99, entry);
        }
        m.sweep_tunnel_tests(now, &profiles).await;
        {
            let g = m.inner.lock().await;
            assert_eq!(g.test_failures.get(&10).copied(), Some(1));
            assert_eq!(g.test_failures.get(&30).copied(), Some(1));
            assert!(g.active.contains_key(&10));
            assert!(g.inbound_by_build.contains_key(&30));
            assert!(g.tests.is_empty());
        }
        // The same pair times out again; the outbound leg takes only one strike
        // per partner, so a dead inbound cannot condemn a healthy outbound, as
        // the live122 run showed with 1 170 removals and client pools stuck at
        // `out=0/10`, while the inbound leg is not deduplicated, since a
        // gateway that accepted a build and then stopped forwarding must die
        // quickly, and so it reaches the threshold and is removed here.
        {
            let mut g = m.inner.lock().await;
            let entry = mk_test(&g, 10, 30);
            g.tests.insert(100, entry);
        }
        m.sweep_tunnel_tests(now, &profiles).await;
        {
            let g = m.inner.lock().await;
            assert_eq!(g.test_failures.get(&10).copied(), Some(1), "dedup partner");
            assert!(g.active.contains_key(&10), "healthy outbound kept");
            assert!(!g.inbound_by_build.contains_key(&30), "dead inbound removed");
            assert!(!g.inbound.contains_key(&(0x0030u32 ^ 0x8000_0000)));
        }
        // A different inbound partner proves that the outbound itself is bad,
        // so the outbound is removed while the new partner takes only its first
        // strike.
        {
            let mut g = m.inner.lock().await;
            let entry = mk_test(&g, 10, 40);
            g.tests.insert(101, entry);
        }
        m.sweep_tunnel_tests(now, &profiles).await;
        {
            let g = m.inner.lock().await;
            assert!(!g.active.contains_key(&10));
            assert!(!g.test_failures.contains_key(&10));
            assert!(!g.test_fail_partners.contains_key(&10));
            assert_eq!(g.test_failures.get(&40).copied(), Some(1));
            assert!(g.active.contains_key(&20));
            assert!(g.inbound_by_build.contains_key(&40));
        }
        // The last tunnel in its direction stays listed, as the reference keeps
        // it in the test-failed state, and the inbound counter clamps at the
        // threshold.
        let lone = TunnelManager::new();
        {
            let mut g = lone.inner.lock().await;
            g.active.insert(50, mk_out_tunnel(50, [0xEEu8; 32]));
            install_fixture_inbound(&mut g, mk_in_tunnel(60, [0xFFu8; 32], 0x0060));
        }
        for id in [200u32, 201] {
            {
                let mut g = lone.inner.lock().await;
                let entry = mk_test(&g, 50, 60);
                g.tests.insert(id, entry);
            }
            lone.sweep_tunnel_tests(now, &profiles).await;
            let g = lone.inner.lock().await;
            assert!(g.active.contains_key(&50), "last outbound kept");
            assert!(g.inbound_by_build.contains_key(&60));
            let pass = if id == 200 { 1 } else { 2 };
            assert_eq!(
                g.test_failures.get(&60).copied(),
                Some(pass),
                "inbound counts every partner"
            );
        }
    }

    /// The rule to keep the last tunnel was once judged against the global map, so
    /// a client pool's only route out was deleted as soon as any other pool held a
    /// tunnel; the guard must look at the tunnel's own pool.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn tunnel_test_failure_keeps_the_last_tunnel_of_its_own_pool() {
        let m = TunnelManager::new();
        let client_pool = [0xA1u8; 32];
        let other_pool = [0xB2u8; 32];
        let mut client = mk_out_tunnel(10, [0xAAu8; 32]);
        client.pool = client_pool;
        let mut other = mk_out_tunnel(20, [0xBBu8; 32]);
        other.pool = other_pool;
        {
            let mut g = m.inner.lock().await;
            g.active.insert(10, client);
            g.active.insert(20, other);
            // Both legs already took one strike in an earlier sweep, and the
            // outbound leg counts only a different partner.
            g.test_failures.insert(10, 1);
            g.test_failures.insert(20, 1);
            g.test_fail_partners.insert(10, HashSet::from([30u32]));
        }
        let now = now_ms();
        let profiles = crate::profiles::PeerProfiles::default();
        {
            let mut g = m.inner.lock().await;
            let entry = test_entry(&g, 10, 31, client_pool, now - 60_000);
            g.tests.insert(300, entry);
        }
        m.sweep_tunnel_tests(now, &profiles).await;
        {
            let g = m.inner.lock().await;
            assert!(
                g.active.contains_key(&10),
                "the client pool keeps its only outbound tunnel"
            );
            assert!(g.active.contains_key(&20), "the other pool is untouched");
            assert_eq!(
                g.test_failures.get(&10).copied(),
                Some(TunnelManager::TEST_FAILURES_TO_FAIL),
                "kept, but marked out of service"
            );
        }
    }

    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn tunnel_test_success_clears_suspect() {
        let m = TunnelManager::new();
        {
            let mut g = m.inner.lock().await;
            g.active.insert(10, mk_out_tunnel(10, [0xAAu8; 32]));
            install_fixture_inbound(&mut g, mk_in_tunnel(30, [0xCCu8; 32], 0x0030));
            g.test_failures.insert(10, 1);
            g.test_failures.insert(30, 1);
        }
        assert!(!m.suspect_outbound_build_ids().await.is_empty());
        let payload = {
            let mut g = m.inner.lock().await;
            let entry = test_entry(&g, 10, 30, [0x11; 32], now_ms());
            let payload = sealed_payload(&entry, 7, monotonic_us().saturating_sub(2_000));
            g.tests.insert(7, entry);
            payload
        };
        assert!(m.process_tunnel_test(&payload, Some(30), None).await);
        assert!(m.suspect_outbound_build_ids().await.is_empty());
        assert!(m.suspect_inbound_build_ids().await.is_empty());
    }

    /// A normal rotation must carry the quality sample, the test failure count and
    /// the tested partner set away with the tunnel; the old expiry branch removed
    /// only the `active` entry, so one dead row per rotated tunnel stayed in all
    /// three tables for the whole run.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn rotation_forgets_quality_and_test_state() {
        let m = TunnelManager::new();
        let now = now_ms();
        {
            let mut g = m.inner.lock().await;
            let mut out = mk_out_tunnel(10, [0xAAu8; 32]);
            out.created_ms = now.saturating_sub(700_000);
            out.promoted_ms = Some(out.created_ms);
            let mut inn = mk_in_tunnel(30, [0xCCu8; 32], 0x0030);
            inn.created_ms = now.saturating_sub(700_000);
            // This keeps the stale endpoint from being counted as the newest,
            // which the prune deliberately protects.
            g.install_outbound(out);
            g.install_inbound(inn);
            g.install_inbound(mk_in_tunnel(31, [0xDDu8; 32], 0x0031));
            for build in [10u32, 30] {
                g.quality.insert(
                    build,
                    TunnelQuality {
                        samples: 2,
                        stream_loss_strikes: 1,
                        ..Default::default()
                    },
                );
                g.test_failures.insert(build, 1);
                g.test_fail_partners.insert(build, HashSet::from([build + 100]));
            }
        }
        let (_, out, inn) = m
            .prune_expired(60_000, 660_000, &crate::profiles::PeerProfiles::default())
            .await;
        assert_eq!((out, inn), (1, 1), "one row of each direction rotated");
        let g = m.inner.lock().await;
        for build in [10u32, 30] {
            assert!(!g.quality.contains_key(&build), "quality row of {build}");
            assert!(
                !g.test_failures.contains_key(&build),
                "failure row of {build}"
            );
            assert!(
                !g.test_fail_partners.contains_key(&build),
                "partner row of {build}"
            );
        }
        assert_eq!(g.live_suspect_count(), 0);
        drop(g);
        assert_eq!(m.loss_snapshot().await.suspects, 0);
    }

    /// Over several full rotations the auxiliary tables must follow the live rows
    /// rather than the count of historical tunnels, and no entry may remain for a
    /// build identifier that is gone.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn several_rotations_keep_the_auxiliary_tables_bounded() {
        let m = TunnelManager::new();
        let profiles = crate::profiles::PeerProfiles::default();
        let now = now_ms();
        {
            let mut g = m.inner.lock().await;
            // A fresh endpoint that is never rotated stays the newest inbound,
            // which the prune always keeps, and it remains that endpoint
            // through every round.
            g.install_inbound(mk_in_tunnel(900, [0x90u8; 32], 0x0900));
        }
        for round in 0..5u32 {
            let out_id = 100 + round;
            let in_build = 200 + round;
            {
                let mut g = m.inner.lock().await;
                let mut out = mk_out_tunnel(out_id, [round as u8 + 1; 32]);
                out.created_ms = now.saturating_sub(700_000);
                out.promoted_ms = Some(out.created_ms);
                let mut inn = mk_in_tunnel(in_build, [round as u8 + 0x40; 32], 0x2000 + round);
                inn.created_ms = now.saturating_sub(700_000);
                g.install_outbound(out);
                g.install_inbound(inn);
                // The state that a tunnel carries after tests and streaming
                // feedback must die with the row in this same prune.
                for build in [out_id, in_build] {
                    g.quality.insert(
                        build,
                        TunnelQuality {
                            samples: 3,
                            ..Default::default()
                        },
                    );
                    g.test_failures.insert(build, 1);
                    g.test_fail_partners.insert(build, HashSet::from([build + 1]));
                }
            }
            let (_, out, inn) = m.prune_expired(60_000, 660_000, &profiles).await;
            assert_eq!((out, inn), (1, 1), "round {round}: one rotation each way");
            let g = m.inner.lock().await;
            let live_out = |build: u32| g.active.contains_key(&build);
            let live_in = |build: u32| g.inbound_by_build.contains_key(&build);
            assert!(!live_out(out_id));
            assert!(!live_in(in_build));
            for build in g.quality.keys().chain(g.test_failures.keys()) {
                assert!(
                    live_out(*build) || live_in(*build),
                    "round {round}: auxiliary row {build} outlived its tunnel"
                );
            }
            for build in g.test_fail_partners.keys() {
                assert!(
                    live_out(*build) || live_in(*build),
                    "round {round}: partner row {build} outlived its tunnel"
                );
            }
            assert_eq!(g.live_suspect_count(), 0, "round {round}");
            assert!(g.quality.len() <= 1 && g.test_failures.len() <= 1);
        }
    }

    /// A reply arriving after its route has been rotated out must not recreate
    /// quality state for an identifier that no longer exists.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn a_late_reply_cannot_resurrect_a_removed_route() {
        let m = TunnelManager::new();
        let payload = {
            let mut g = m.inner.lock().await;
            g.install_outbound(mk_out_tunnel(11, [0x11u8; 32]));
            g.install_inbound(mk_in_tunnel(22, [0x22u8; 32], 0x0022));
            let entry = test_entry(&g, 11, 22, [0x11; 32], now_ms());
            let payload = sealed_payload(&entry, 7, monotonic_us().saturating_sub(2_000));
            g.tests.insert(7, entry);
            assert!(g.remove_outbound(11).is_some());
            assert!(g.remove_inbound(0x0022 ^ 0x8000_0000).is_some());
            payload
        };
        assert!(m.process_tunnel_test(&payload, Some(22), None).await);
        let g = m.inner.lock().await;
        assert!(
            g.quality.is_empty(),
            "the reply belongs to a route that is gone"
        );
        assert!(g.tests.is_empty());
    }

    /// A successor reusing a build identifier is a different tunnel, so a reply
    /// that measured the removed predecessor must not charge the successor.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn a_late_reply_cannot_charge_a_successor() {
        let m = TunnelManager::new();
        let payload = {
            let mut g = m.inner.lock().await;
            g.install_outbound(mk_out_tunnel(11, [0x11u8; 32]));
            g.install_inbound(mk_in_tunnel(22, [0x22u8; 32], 0x0022));
            let entry = test_entry(&g, 11, 22, [0x11; 32], now_ms());
            let payload = sealed_payload(&entry, 7, monotonic_us().saturating_sub(2_000));
            g.tests.insert(7, entry);
            // The same identifiers carry the next generation, so the
            // predecessor is replaced.
            g.install_outbound(mk_out_tunnel(11, [0x12u8; 32]));
            g.install_inbound(mk_in_tunnel(22, [0x23u8; 32], 0x0022));
            payload
        };
        assert!(m.process_tunnel_test(&payload, Some(22), None).await);
        let g = m.inner.lock().await;
        assert!(
            !g.quality.contains_key(&11),
            "the successor was not measured and must stay unsampled"
        );
        assert!(!g.quality.contains_key(&22));
    }

    /// A late timeout once inserted failure rows for whatever identifiers its test
    /// entry named, even after the route had gone.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn a_late_timeout_cannot_resurrect_a_removed_route() {
        let m = TunnelManager::new();
        let now = now_ms();
        {
            let mut g = m.inner.lock().await;
            g.install_outbound(mk_out_tunnel(11, [0x11u8; 32]));
            g.install_inbound(mk_in_tunnel(22, [0x22u8; 32], 0x0022));
            let entry = test_entry(&g, 11, 22, [0x11; 32], now - 60_000);
            g.tests.insert(7, entry);
            assert!(g.remove_outbound(11).is_some());
            assert!(g.remove_inbound(0x0022 ^ 0x8000_0000).is_some());
        }
        m.sweep_tunnel_tests(now, &crate::profiles::PeerProfiles::default())
            .await;
        let g = m.inner.lock().await;
        assert!(g.tests.is_empty(), "the timed-out test is consumed");
        assert!(g.test_failures.is_empty(), "no row for a removed route");
        assert!(g.test_fail_partners.is_empty());
        assert!(g.quality.is_empty());
    }

    /// A timeout belonging to a removed route must not strike the successor
    /// installed under the same build identifier.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn a_late_timeout_cannot_charge_a_successor() {
        let m = TunnelManager::new();
        let now = now_ms();
        {
            let mut g = m.inner.lock().await;
            g.install_outbound(mk_out_tunnel(11, [0x11u8; 32]));
            g.install_inbound(mk_in_tunnel(22, [0x22u8; 32], 0x0022));
            let entry = test_entry(&g, 11, 22, [0x11; 32], now - 60_000);
            g.tests.insert(7, entry);
            g.install_outbound(mk_out_tunnel(11, [0x12u8; 32]));
            g.install_inbound(mk_in_tunnel(22, [0x23u8; 32], 0x0022));
        }
        m.sweep_tunnel_tests(now, &crate::profiles::PeerProfiles::default())
            .await;
        let g = m.inner.lock().await;
        assert!(
            g.test_failures.is_empty(),
            "the successor carries no strike of its predecessor"
        );
        assert!(g.test_fail_partners.is_empty());
        assert!(g.active.contains_key(&11), "the successor is still live");
        assert!(g.inbound_by_build.contains_key(&22));
    }

    // Opens the account of the deferred forward queue, that patient middle ground
    // where a cell waits between the inbound lane and a next hop not yet ready to
    // receive it.

    /// Builds a router context and a manager holding one transit participant
    /// tunnel.
    #[cfg(feature = "spec-tunnels")]
    #[allow(clippy::type_complexity)]
    async fn forward_fixture(
        tunnel_id: u32,
        next_tid: u32,
        next_hop: [u8; 32],
        layer_key: [u8; 32],
        layer_iv_key: [u8; 32],
    ) -> (RouterContext, TunnelManager) {
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pub_key, sign_key) = keys.router_identity();
        let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
        let ctx = crate::context::RouterContext::new(
            identity,
            keys,
            i2p_config::ConfigBuilder::default().build(),
        );
        let m = TunnelManager::new();
        assert!(m
            .register_transit(
                tunnel_id,
                Some([0x0Cu8; 32]),
                next_hop,
                next_tid,
                layer_key,
                layer_iv_key,
                false,
                false,
            )
            .await);
        (ctx, m)
    }

    /// Builds one transit cell with a unique IV, since the replay filter would
    /// drop a duplicate, and a marker in the payload region.
    #[cfg(feature = "spec-tunnels")]
    fn forward_cell(tunnel_id: u32, marker: u8) -> TunnelDataMsg {
        const BLOCK: usize = i2p_crypto::tunnel_crypto::TUNNEL_DATA_BLOCK_SIZE;
        let mut data = vec![0u8; BLOCK];
        data[0] = marker;
        data[1] = marker.wrapping_mul(7);
        data[2] = marker.wrapping_add(13);
        data[3] = 0x5A;
        data[16] = marker;
        TunnelDataMsg::new(tunnel_id, data)
    }

    /// Returns the payload that the next hop will see for `cell`; the layer
    /// transform is deterministic, so the test can predict the exact bytes.
    #[cfg(feature = "spec-tunnels")]
    fn expected_forward_payload(
        layer_key: &[u8; 32],
        layer_iv_key: &[u8; 32],
        next_tid: u32,
        cell: &TunnelDataMsg,
    ) -> Vec<u8> {
        i2p_crypto::tunnel_crypto::LayerCipher::new(layer_key, layer_iv_key)
            .encrypt_prefixed(&next_tid.to_be_bytes(), cell.data())
            .expect("layer transform")
    }

    /// Under a limited shaper and a slow next hop, the stand must not hold the
    /// inbound worker; every call to `process_incoming_tunnel_data` returns at
    /// once, the cells wait in the forward queue, and once the hop drains they
    /// arrive in order with the exact bytes that the layer transform produces.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn forward_queue_absorbs_a_slow_hop_and_keeps_order() {
        let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
            i2p_metrics::DiagGroup::Transit,
        );
        use std::time::{Duration, Instant};
        let next_hop = [0x71u8; 32];
        let next_tid = 0x4202;
        let layer_key = [0x31u8; 32];
        let layer_iv_key = [0x41u8; 32];
        let (ctx, m) = forward_fixture(0x4201, next_tid, next_hop, layer_key, layer_iv_key).await;
        // At 4 KB/s each 1 KB cell needs about 0.25 s of budget, so the hop is slow
        // in exactly the way that.
        ctx.set_bandwidth_limits_with_burst(0, 0, 4, 4);
        // The channel is deep enough that the four-message burst allowance
        // never looks like a backlogged hop, in which case the queue's own
        // backlog rule would drop the cells.
        let (tx, mut rx) = tokio::sync::mpsc::channel::<I2npOutbound>(64);
        ctx.register_session(next_hop, tx).await;
        let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        {
            let received = Arc::clone(&received);
            tokio::spawn(async move {
                while let Some(out) = rx.recv().await {
                    let payload = match &out {
                        I2npOutbound::Auto(m) => &m.payload,
                        I2npOutbound::Forced { msg, .. } => &msg.payload,
                    };
                    received.lock().await.push(payload.clone());
                    // This hop drains, though never instantly.
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            });
        }

        let netdb = NetDb::new();
        let cells: Vec<TunnelDataMsg> = (1..=8u8).map(|i| forward_cell(0x4201, i)).collect();
        let expected: Vec<Vec<u8>> = cells
            .iter()
            .map(|c| expected_forward_payload(&layer_key, &layer_iv_key, next_tid, c))
            .collect();
        let mut worker_wait = Vec::new();
        for cell in &cells {
            let t0 = Instant::now();
            let (handled, local) = m
                .process_incoming_tunnel_data(&ctx, &netdb, [0x0Cu8; 32], cell.clone())
                .await;
            worker_wait.push(t0.elapsed());
            assert!(handled && local.messages.is_empty());
        }
        // The lane worker never pays the cost of the shaper or of the hop.
        let worst = worker_wait.iter().max().copied().unwrap_or_default();
        assert!(
            worst < Duration::from_millis(50),
            "the inbound worker waited {worst:?} for a transit cell"
        );
        let snap = m.forward_queue_stats();
        assert_eq!(snap.enqueued, 8, "all eight cells were accepted");

        // Once the hop drains, all eight cells arrive in order, byte for byte.
        let deadline = tokio::time::Instant::now() + Duration::from_secs(15);
        loop {
            if received.lock().await.len() >= expected.len() {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "only {} of {} cells arrived: {:?}",
                received.lock().await.len(),
                expected.len(),
                m.forward_queue_stats()
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(
            *received.lock().await,
            expected,
            "the forwarded cells keep their order and their bytes"
        );
        let snap = m.forward_queue_stats();
        assert_eq!(snap.forwarded, 8);
        assert_eq!(snap.items, 0);
        assert!(
            i2p_metrics::METRICS.forward_hold.snapshot().count > 0,
            "the transit wait lands in its own histogram"
        );
    }

    /// The queue is bounded both per next hop and in total; a hop that does not
    /// drain fills its own budget, and the overflow is refused and counted rather
    /// than allowed to grow without limit.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn forward_queue_is_bounded_per_hop() {
        let next_hop = [0x81u8; 32];
        let (ctx, m) = forward_fixture(0x5101, 0x5102, next_hop, [0x32u8; 32], [0x42u8; 32]).await;
        // With 1 KB/s and a channel that nobody reads, everything stays in the
        // queue.
        ctx.set_bandwidth_limits_with_burst(0, 0, 1, 1);
        let (tx, _rx) = tokio::sync::mpsc::channel::<I2npOutbound>(512);
        ctx.register_session(next_hop, tx).await;

        let netdb = NetDb::new();
        let total = FORWARD_QUEUE_MAX_PER_PEER + 32;
        for i in 0..total {
            let cell = forward_cell(0x5101, i as u8);
            let (handled, _) = m
                .process_incoming_tunnel_data(&ctx, &netdb, [0x0Cu8; 32], cell)
                .await;
            assert!(handled);
        }
        let snap = m.forward_queue_stats();
        assert_eq!(snap.peers, 1);
        assert!(
            snap.items <= FORWARD_QUEUE_MAX_PER_PEER,
            "{} queued, cap {}",
            snap.items,
            FORWARD_QUEUE_MAX_PER_PEER
        );
        assert!(
            snap.bytes <= FORWARD_QUEUE_MAX_BYTES_PER_PEER,
            "{} bytes queued, cap {}",
            snap.bytes,
            FORWARD_QUEUE_MAX_BYTES_PER_PEER
        );
        assert!(
            snap.items <= FORWARD_QUEUE_MAX_TOTAL && snap.bytes <= FORWARD_QUEUE_MAX_BYTES_TOTAL,
            "the router-wide caps hold too"
        );
        assert!(
            snap.refused_full >= 1,
            "the overflow is refused and counted: {snap:?}"
        );
        assert!(
            m.send_counters().await.1 >= 1,
            "a refused cell counts as a dropped tunnel send"
        );
        assert!(
            snap.max_items <= FORWARD_QUEUE_MAX_PER_PEER,
            "the high-water mark stays inside the cap"
        );
    }

    /// An OBEP endpoint delivery without a live session dials the peer and waits in
    /// the isolated transit dial queue, while a participant cell in the same
    /// situation is refused and never touches any dial queue.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn transit_obep_endpoint_delivery_uses_transit_dial_queue_while_participant_cells_do_not()
    {
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pub_key, sign_key) = keys.router_identity();
        let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
        let ctx = crate::context::RouterContext::new(
            identity,
            keys,
            i2p_config::ConfigBuilder::default().build(),
        );
        let m = TunnelManager::new();
        let peer = [0x55u8; 32];
        let (creq_tx, mut creq_rx) = tokio::sync::mpsc::unbounded_channel();
        ctx.set_connect_requester(creq_tx);

        // A participant tunnel exists for the queued cell to belong to, so that
        // the stale-incarnation check does not mask the refusal asserted below.
        assert!(m
            .register_transit(
                0x77,
                Some([0x0Cu8; 32]),
                peer,
                0x7700,
                [0x31u8; 32],
                [0x41u8; 32],
                false,
                false,
            )
            .await);
        let generation = m.transit.get(0x77).expect("registered").generation;

        let cell = |id: u32| I2npOutbound::Forced {
            msg: I2npMessage {
                msg_type: I2npMessageType::TunnelGateway,
                payload: vec![0u8; 24],
            },
            msg_id: id,
            exp: i2p_i2np::msg::default_expiration(),
        };

        // At the endpoint, with no session and no network database wired, the
        // drain's resolution falls through to the send, which requests a dial
        // and queues the message in the isolated transit queue, leaving the
        // local queue empty.
        assert_eq!(
            m.enqueue_forward(&ctx, peer, cell(0x51), ForwardRole::Endpoint, 0, 0),
            ForwardOutcome::Queued
        );
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while ctx.transit_pending_count() == 0 {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the endpoint delivery never reached the transit dial queue"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(
            ctx.pending_send_count(),
            0,
            "a transit delivery must never pollute the local dial queue"
        );
        assert_eq!(
            creq_rx.try_recv(),
            Ok(crate::context::DialRequest {
                peer,
                class: crate::context::DialClass::Transit,
            }),
            "the delivery asks for a transit dial"
        );

        // At the participant, in the same situation, the cell is refused and queued
        // nowhere.
        let queued = ctx.transit_pending_count();
        let failed_before = m.send_counters().await.1;
        assert_eq!(
            m.enqueue_forward(
                &ctx,
                peer,
                cell(0x52),
                ForwardRole::Participant,
                0x77,
                generation,
            ),
            ForwardOutcome::Queued
        );
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        while m.send_counters().await.1 == failed_before {
            assert!(
                tokio::time::Instant::now() < deadline,
                "the participant cell was never refused"
            );
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(
            ctx.transit_pending_count(),
            queued,
            "a participant cell never enters a dial queue"
        );
        assert_eq!(
            ctx.pending_send_count(),
            0,
            "the local dial queue stays untouched too"
        );
    }

    /// The reserved tail of the router-wide budget accepts only hops whose own
    /// queue is small, so that a few backed-up next hops cannot fill the queue for
    /// everybody else.
    #[cfg(feature = "spec-tunnels")]
    #[test]
    fn the_reserved_band_keeps_the_queue_open_for_other_hops() {
        fn item(peer: [u8; 32], at_ms: u64) -> ForwardItem {
            ForwardItem {
                peer,
                msg: I2npOutbound::Auto(I2npMessage {
                    msg_type: I2npMessageType::TunnelData,
                    payload: vec![0u8; 1024],
                }),
                bytes: 1024,
                role: ForwardRole::Participant,
                deadline_source: DeadlineSource::LocalHold,
                tunnel_id: 7,
                generation: 1,
                deadline_ms: at_ms + FORWARD_HOLD_MAX_MS,
                enqueued: std::time::Instant::now(),
                rollback: None,
            }
        }
        let now = 10_000u64;
        let mut q = ForwardQueueInner::default();
        let counters = ForwardCounters::default();
        // Four backed-up hops fill the queue up to the edge of the reserved
        // band.
        let band = FORWARD_QUEUE_MAX_TOTAL - FORWARD_QUEUE_RESERVED_TOTAL;
        let mut filled = 0usize;
        for hop in 0..4u8 {
            for _ in 0..FORWARD_QUEUE_MAX_PER_PEER {
                assert_eq!(
                    q.push(item([hop; 32], now), now, &counters),
                    ForwardOutcome::Queued
                );
                filled += 1;
            }
        }
        assert_eq!(filled, band, "the band starts at 3/4 of the item budget");

        // A hop whose own queue is small still receives slots from the reserved
        // band.
        let other = [0x77u8; 32];
        for i in 0..FORWARD_QUEUE_FAIR_SHARE {
            assert_eq!(
                q.push(item(other, now), now, &counters),
                ForwardOutcome::Queued,
                "reserved slot {i}"
            );
        }
        // It may hold no more than its fair share of that band.
        assert_eq!(q.push(item(other, now), now, &counters), ForwardOutcome::Full);
        assert!(q.items < FORWARD_QUEUE_MAX_TOTAL, "the band is not exhausted");
    }

    /// The hold limit was once checked only when an item was popped, so stale cells
    /// kept the router-wide budget charged and a hop that stopped draining refused
    /// everyone else.
    #[cfg(feature = "spec-tunnels")]
    #[test]
    fn expired_cells_free_the_budget_on_enqueue() {
        fn item(peer: [u8; 32], at_ms: u64) -> ForwardItem {
            ForwardItem {
                peer,
                msg: I2npOutbound::Auto(I2npMessage {
                    msg_type: I2npMessageType::TunnelData,
                    payload: vec![0u8; 1024],
                }),
                bytes: 1024,
                role: ForwardRole::Participant,
                deadline_source: DeadlineSource::LocalHold,
                tunnel_id: 7,
                generation: 1,
                deadline_ms: at_ms + FORWARD_HOLD_MAX_MS,
                enqueued: std::time::Instant::now(),
                rollback: None,
            }
        }
        let now = 20_000u64;
        let mut q = ForwardQueueInner::default();
        let counters = ForwardCounters::default();
        // The router-wide budget is filled in reserved-band-sized batches; past
        // three quarters of it, a hop may hold at most `FORWARD_QUEUE_FAIR_SHARE`
        // cells, so the whole budget is reached without any single hop tripping the
        // per-hop share rule, and the next, unseen hop then meets the router-wide
        // limit.
        let mut filled = 0usize;
        'fill: for hop in 0..64u8 {
            for _ in 0..FORWARD_QUEUE_FAIR_SHARE {
                if q.push(item([hop; 32], now), now, &counters) == ForwardOutcome::Full {
                    break 'fill;
                }
                filled += 1;
            }
        }
        assert_eq!(filled, FORWARD_QUEUE_MAX_TOTAL);
        // Every item is past its hold limit now, so the next enqueue for a hop
        // with nothing queued must not be refused on account of the dead cells.
        let later = now + FORWARD_HOLD_MAX_MS + 1;
        assert_eq!(
            q.push(item([0xEEu8; 32], later), later, &counters),
            ForwardOutcome::Queued
        );
        assert_eq!(q.dropped_expired, filled as u64);
        assert_eq!(q.items, 1);
    }

    /// A cell accepted for a transit tunnel must not land in a new tunnel that
    /// reuses the same identifier; the identifier is rotated while the cell waits,
    /// and the stale cell is dropped instead of entering the successor.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn a_rotated_tunnel_never_receives_a_deferred_cell() {
        use std::time::Duration;
        let next_hop = [0x91u8; 32];
        let layer_key = [0x33u8; 32];
        let layer_iv_key = [0x43u8; 32];
        let (ctx, m) = forward_fixture(0x6101, 0x6102, next_hop, layer_key, layer_iv_key).await;
        // At 1 KB/s, the one-second allowance that the rate change grants is
        // spent first, so the very first cell keeps the drain busy for about a
        // second, which is the window in which the rotation occurs.
        ctx.set_bandwidth_limits_with_burst(0, 0, 1, 1);
        let granted = ctx.bandwidth().outbound().available();
        assert!(ctx.bandwidth().outbound().try_consume(granted));
        let (tx, mut rx) = tokio::sync::mpsc::channel::<I2npOutbound>(8);
        ctx.register_session(next_hop, tx).await;
        let received = Arc::new(Mutex::new(Vec::<Vec<u8>>::new()));
        {
            let received = Arc::clone(&received);
            tokio::spawn(async move {
                while let Some(out) = rx.recv().await {
                    let payload = match &out {
                        I2npOutbound::Auto(m) => m.payload.clone(),
                        I2npOutbound::Forced { msg, .. } => msg.payload.clone(),
                    };
                    received.lock().await.push(payload);
                }
            });
        }

        let netdb = NetDb::new();
        let first = forward_cell(0x6101, 0xA1);
        let first_payload = expected_forward_payload(&layer_key, &layer_iv_key, 0x6102, &first);
        let (handled, _) = m
            .process_incoming_tunnel_data(&ctx, &netdb, [0x0Cu8; 32], first)
            .await;
        assert!(handled);
        // The drain has taken the first cell and is pacing it, while this
        // second one waits.
        tokio::time::sleep(Duration::from_millis(50)).await;
        let stale = forward_cell(0x6101, 0xB2);
        let stale_payload = expected_forward_payload(&layer_key, &layer_iv_key, 0x6102, &stale);
        let (handled, _) = m
            .process_incoming_tunnel_data(&ctx, &netdb, [0x0Cu8; 32], stale)
            .await;
        assert!(handled);

        // The identifier is rotated, so the same number now names a different
        // tunnel.
        assert!(m.transit.remove(0x6101));
        assert!(m
            .register_transit(
                0x6101,
                Some([0x0Du8; 32]),
                next_hop,
                0x6103,
                [0x34u8; 32],
                [0x44u8; 32],
                false,
                false,
            )
            .await);
        // The shaper is released, so the drain finishes the first cell and then
        // must decide what to do with the queued one.
        ctx.set_bandwidth_limits_with_burst(0, 0, 0, 0);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
        loop {
            let snap = m.forward_queue_stats();
            if snap.dropped_stale >= 1 {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the stale cell was never refused: {snap:?}"
            );
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let delivered = received.lock().await.clone();
        assert_eq!(
            delivered,
            vec![first_payload],
            "only the cell accepted for the old incarnation reached the hop"
        );
        assert!(
            !delivered.contains(&stale_payload),
            "the deferred cell never entered the successor tunnel"
        );
        let snap = m.forward_queue_stats();
        assert_eq!(snap.dropped_stale, 1);
        assert_eq!(snap.items, 0);
    }

    /// Stray `TunnelData` with an unknown identifier, raw `TunnelData` addressed to
    /// a transit gateway, and spoofed-peer cells sent to a transit hop or to our
    /// own inbound endpoint must all be dropped before their IV is recorded in
    /// `ShardedIvReplay` and without touching the own-endpoint counters; the very
    /// same IV arriving from the legitimate previous hop must still be accepted
    /// once, and only a true replay after that is dropped.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn sec02_stray_and_spoofed_cells_do_not_poison_iv_replay() {
        use i2p_crypto::tunnel_crypto::{
            build_tunnel_inner_payload, encode_local_fragment, tunnel_layer_encrypt,
            LayerCipher,
        };

        let ctx = build_test_ctx();
        let netdb = NetDb::new();
        let m = TunnelManager::new();

        // A transit gateway and a transit participant are registered.
        assert!(
            m.register_transit(
                0x7101,
                None,
                [0x11u8; 32],
                0x7102,
                [0x21u8; 32],
                [0x22u8; 32],
                true,
                false,
            )
            .await
        );
        let transit_prev = [0x31u8; 32];
        assert!(
            m.register_transit(
                0x7201,
                Some(transit_prev),
                [0x12u8; 32],
                0x7202,
                [0x23u8; 32],
                [0x24u8; 32],
                false,
                false,
            )
            .await
        );

        // Our own one-hop inbound endpoint is installed, with `last_hop` as its
        // last hop.
        let last_hop = [0x41u8; 32];
        let wrong_peer = [0x99u8; 32];
        let layer_key = [0x51u8; 32];
        let layer_iv_key = [0x52u8; 32];
        let endpoint_tid = 0x7301u32;
        {
            let mut g = m.inner.lock().await;
            g.install_inbound(InboundTunnelState {
                build_id: 7301,
                pool: TEST_POOL,
                gateway_ident: last_hop,
                gateway_tunnel_id: 0x7300,
                endpoint_tunnel_id: endpoint_tid,
                hops: vec![HopMeta {
                    tunnel_id: 0x7300,
                    next_tunnel_id: endpoint_tid,
                    peer_key: last_hop,
                    layer_key,
                    layer_iv_key,
                    version: "0.9.60".to_string(),
                }],
                layer_keys: Arc::new(vec![LayerCipher::new(&layer_key, &layer_iv_key)]),
                created_ms: now_ms(),
                promoted_ms: Some(now_ms()),
                generation: next_tunnel_generation(),
                received_bytes: 0,
                received_msgs: 0,
                delivered_msgs: 0,
            });
        }

        // One valid encrypted cell is built for our own inbound endpoint.
        let frag = encode_local_fragment(b"sec02-genuine-payload");
        let plain = build_tunnel_inner_payload(&frag, &mut rand::rng());
        let genuine_cell =
            tunnel_layer_encrypt(&layer_key, &layer_iv_key, &plain).expect("layer encrypt");

        // First, an unknown tunnel identifier carrying the same IV must not
        // poison the IV filter.
        let (handled, local) = m
            .process_incoming_tunnel_data(
                &ctx,
                &netdb,
                wrong_peer,
                TunnelDataMsg::new(0xDEAD_BEEF, genuine_cell.clone()),
            )
            .await;
        assert!(!handled && local.messages.is_empty());
        assert_eq!(m.unknown_inbound_data().await, 1);

        // Second, raw `TunnelData` addressed to a transit gateway arrives with
        // the same IV.
        let (handled, local) = m
            .process_incoming_tunnel_data(
                &ctx,
                &netdb,
                wrong_peer,
                TunnelDataMsg::new(0x7101, genuine_cell.clone()),
            )
            .await;
        assert!(handled && local.messages.is_empty());

        // Third, a spoofed previous hop on a transit participant again presents
        // the same IV.
        let (handled, local) = m
            .process_incoming_tunnel_data(
                &ctx,
                &netdb,
                wrong_peer,
                TunnelDataMsg::new(0x7201, genuine_cell.clone()),
            )
            .await;
        assert!(handled && local.messages.is_empty());

        // Fourth, a spoofed previous hop arrives at our own inbound endpoint.
        let (handled, local) = m
            .process_incoming_tunnel_data(
                &ctx,
                &netdb,
                wrong_peer,
                TunnelDataMsg::new(endpoint_tid, genuine_cell.clone()),
            )
            .await;
        assert!(handled && local.messages.is_empty());
        {
            let g = m.inner.lock().await;
            let s = g.inbound.get(&endpoint_tid).unwrap();
            let (_, received_msgs, delivered_msgs) = g.inbound_live_counts(endpoint_tid, s);
            assert_eq!(received_msgs, 0, "wrong-hop cell must not count as received");
            assert_eq!(delivered_msgs, 0, "wrong-hop cell must not count as delivered");
        }

        // Fifth, the genuine cell bearing the exact same IV, arriving from
        // `last_hop`, must succeed.
        let (handled, local) = m
            .process_incoming_tunnel_data(
                &ctx,
                &netdb,
                last_hop,
                TunnelDataMsg::new(endpoint_tid, genuine_cell.clone()),
            )
            .await;
        assert!(handled);
        assert_eq!(local.messages, vec![b"sec02-genuine-payload".to_vec()]);
        {
            let g = m.inner.lock().await;
            let s = g.inbound.get(&endpoint_tid).unwrap();
            let (_, received_msgs, delivered_msgs) = g.inbound_live_counts(endpoint_tid, s);
            assert_eq!(received_msgs, 1);
            assert_eq!(delivered_msgs, 1);
        }

        // Sixth, a true replay from `last_hop` is now rejected before
        // decryption.
        let (handled, local) = m
            .process_incoming_tunnel_data(
                &ctx,
                &netdb,
                last_hop,
                TunnelDataMsg::new(endpoint_tid, genuine_cell),
            )
            .await;
        assert!(handled && local.messages.is_empty());
        {
            let g = m.inner.lock().await;
            let s = g.inbound.get(&endpoint_tid).unwrap();
            let (_, _, delivered_msgs) = g.inbound_live_counts(endpoint_tid, s);
            assert_eq!(delivered_msgs, 1, "replayed cell must not be delivered again");
        }
    }

    /// Early pruning of dead inbound tunnels counts checksum-verified cells
    /// (`delivered_msgs == 0`) rather than raw attempts (`received_msgs == 0`), so
    /// a corrupt cell from the last hop still lets `prune_expired` remove a dead
    /// tunnel, while a valid cell carrying only the first fragment of an incomplete
    /// message keeps the tunnel alive.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn sec04_dead_inbound_pruning_tracks_checksum_verified_cells() {
        use i2p_crypto::tunnel_crypto::{
            build_tunnel_inner_payload, encode_fragmented_message, tunnel_layer_encrypt,
            LayerCipher, DELIVERY_LOCAL,
        };

        let ctx = build_test_ctx();
        let netdb = NetDb::new();
        let m = TunnelManager::new();
        let now = now_ms();
        let aged = now.saturating_sub(DEAD_INBOUND_MIN_AGE_MS + 30_000);
        let last_hop = [0x61u8; 32];
        let layer_key = [0x62u8; 32];
        let layer_iv_key = [0x63u8; 32];

        let corrupt_tid = 0x8101u32;
        let partial_tid = 0x8201u32;
        let newest_tid = 0x8301u32;
        {
            let mut g = m.inner.lock().await;
            for (build_id, tid, created) in [
                (8101, corrupt_tid, aged),
                (8201, partial_tid, aged + 1_000),
                (8301, newest_tid, now),
            ] {
                g.install_inbound(InboundTunnelState {
                    build_id,
                    pool: TEST_POOL,
                    gateway_ident: last_hop,
                    gateway_tunnel_id: tid - 1,
                    endpoint_tunnel_id: tid,
                    hops: vec![HopMeta {
                        tunnel_id: tid - 1,
                        next_tunnel_id: tid,
                        peer_key: last_hop,
                        layer_key,
                        layer_iv_key,
                        version: "0.9.60".to_string(),
                    }],
                    layer_keys: Arc::new(vec![LayerCipher::new(&layer_key, &layer_iv_key)]),
                    created_ms: created,
                    promoted_ms: Some(created),
                    generation: next_tunnel_generation(),
                    received_bytes: 0,
                    received_msgs: 0,
                    delivered_msgs: 0,
                });
                if build_id != 8301 {
                    g.test_failures.insert(build_id, 1);
                }
            }
        }

        // A corrupt cell with a bad checksum is sent to `corrupt_tid`.
        let mut corrupt_cell = vec![0xABu8; i2p_crypto::tunnel_crypto::TUNNEL_DATA_BLOCK_SIZE];
        corrupt_cell[0] = 0x01;
        let (handled, local) = m
            .process_incoming_tunnel_data(
                &ctx,
                &netdb,
                last_hop,
                TunnelDataMsg::new(corrupt_tid, corrupt_cell),
            )
            .await;
        assert!(handled && local.messages.is_empty());

        // A cell with a valid checksum is sent to `partial_tid`, carrying only
        // the first fragment of a multi-cell message, with no complete message
        // assembled yet.
        let big_payload = vec![0x42u8; 1_500];
        let frags = encode_fragmented_message(DELIVERY_LOCAL, None, 0, 0xCAFE, &big_payload);
        assert!(frags.len() >= 2);
        let plain = build_tunnel_inner_payload(&frags[0], &mut rand::rng());
        let partial_cell =
            tunnel_layer_encrypt(&layer_key, &layer_iv_key, &plain).expect("layer encrypt");
        let (handled, local) = m
            .process_incoming_tunnel_data(
                &ctx,
                &netdb,
                last_hop,
                TunnelDataMsg::new(partial_tid, partial_cell),
            )
            .await;
        assert!(handled);
        assert!(
            local.messages.is_empty(),
            "first fragment alone must not assemble a full message yet"
        );
        {
            let g = m.inner.lock().await;
            let sc = g.inbound.get(&corrupt_tid).unwrap();
            let (_, sc_recv, sc_deliv) = g.inbound_live_counts(corrupt_tid, sc);
            assert_eq!(sc_recv, 1);
            assert_eq!(sc_deliv, 0);
            let sp = g.inbound.get(&partial_tid).unwrap();
            let (_, sp_recv, sp_deliv) = g.inbound_live_counts(partial_tid, sp);
            assert_eq!(sp_recv, 1);
            assert_eq!(sp_deliv, 1);
        }

        let (_, _, pruned_in) = m
            .prune_expired(60_000, 660_000, &crate::profiles::PeerProfiles::default())
            .await;
        assert_eq!(pruned_in, 1, "only the corrupt-only tunnel should be pruned as dead");
        let g = m.inner.lock().await;
        assert!(!g.inbound.contains_key(&corrupt_tid), "corrupt-only tunnel pruned");
        assert!(
            g.inbound.contains_key(&partial_tid),
            "tunnel with a valid first-fragment cell survives"
        );
        assert!(g.inbound.contains_key(&newest_tid));
    }

    /// Non-endpoint transit hops allocate no `FragmentAssembler` (`None`), while
    /// transit endpoints share `ShardedTransit::fragment_budget` and return every
    /// accounted byte when the tunnel is removed.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn sec07_transit_assembler_endpoint_only_and_releases_budget_on_remove() {
        use i2p_crypto::tunnel_crypto::{encode_fragmented_message, DELIVERY_LOCAL};

        let m = TunnelManager::new();
        // Participant and gateway hops allocate no assembler.
        assert!(
            m.register_transit(
                0x9101,
                Some([0x11u8; 32]),
                [0x12u8; 32],
                0x9102,
                [0x21u8; 32],
                [0x22u8; 32],
                false,
                false,
            )
            .await
        );
        assert!(
            m.register_transit(
                0x9103,
                None,
                [0x13u8; 32],
                0x9104,
                [0x23u8; 32],
                [0x24u8; 32],
                true,
                false,
            )
            .await
        );
        // The endpoint allocates an assembler and wires it to the shared
        // budget.
        assert!(
            m.register_transit(
                0x9105,
                Some([0x14u8; 32]),
                [0x15u8; 32],
                0,
                [0x25u8; 32],
                [0x26u8; 32],
                false,
                true,
            )
            .await
        );
        assert!(m.transit.shard(0x9101).get(&0x9101).unwrap().assembler.is_none());
        assert!(m.transit.shard(0x9103).get(&0x9103).unwrap().assembler.is_none());
        assert!(m.transit.shard(0x9105).get(&0x9105).unwrap().assembler.is_some());

        let budget = m.transit.fragment_budget();
        assert_eq!(budget.used(), 0);
        let frags = encode_fragmented_message(DELIVERY_LOCAL, None, 0, 0x7777, &vec![0x5Au8; 1_500]);
        assert!(m.transit.assemble(0x9105, &frags[0]).is_empty());
        assert!(budget.used() > 0, "incomplete OBEP fragment is charged to the shared budget");

        // Inserting a duplicate identifier must not overwrite the existing
        // endpoint.
        assert!(
            !m.register_transit(
                0x9105,
                Some([0x99u8; 32]),
                [0x98u8; 32],
                0,
                [0x97u8; 32],
                [0x96u8; 32],
                false,
                true,
            )
            .await
        );
        assert!(budget.used() > 0, "existing endpoint survived rejected duplicate insert");

        // Removing the endpoint drops its assembler and returns the budget to
        // zero.
        assert!(m.remove_transit(0x9105));
        assert_eq!(budget.used(), 0, "removing OBEP tunnel must release its fragment budget");
    }

    /// The per-peer transit build limiter enforces its burst and refill
    /// independently for each peer; `register_transit` refuses the reserved
    /// `tunnel_id` 0, the combination `gateway && endpoint`, and a non-endpoint
    /// `next_tunnel_id` of 0; and `build_reply_key_is_replay` does not block on
    /// `TunnelManagerInner`.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn sec09_perf01_build_limiter_validation_and_isolated_replay_lock() {
        let m = TunnelManager::new();
        let peer_a = [0xAAu8; 32];
        let peer_b = [0xBBu8; 32];
        let t0 = 1_000_000u64;

        for _ in 0..TRANSIT_BUILD_PEER_BURST {
            assert!(m.allow_transit_build_at(&peer_a, t0));
        }
        assert!(
            !m.allow_transit_build_at(&peer_a, t0),
            "peer exceeding burst must be rate-limited"
        );
        // An unrelated peer still has its full burst available.
        assert!(m.allow_transit_build_at(&peer_b, t0));
        // After 100 ms at a rate of 16 per second, about 1.6 tokens have
        // accrued, so one more request is allowed.
        assert!(m.allow_transit_build_at(&peer_a, t0 + 100));
        assert!(!m.allow_transit_build_at(&peer_a, t0 + 100));

        // These are the defense-in-depth checks performed in
        // `register_transit`.
        assert!(
            !m.register_transit(
                0,
                Some(peer_a),
                peer_b,
                0x1002,
                [1u8; 32],
                [2u8; 32],
                false,
                false,
            )
            .await,
            "tunnel_id == 0 must be rejected"
        );
        assert!(
            !m.register_transit(
                0x1001,
                Some(peer_a),
                peer_b,
                0,
                [1u8; 32],
                [2u8; 32],
                false,
                false,
            )
            .await,
            "non-endpoint next_tunnel_id == 0 must be rejected"
        );
        assert!(
            !m.register_transit(
                0x1001,
                None,
                peer_b,
                0x1002,
                [1u8; 32],
                [2u8; 32],
                true,
                true,
            )
            .await,
            "gateway && endpoint must be rejected"
        );
        // An endpoint with `next_tunnel_id == 0` is still valid.
        assert!(
            m.register_transit(
                0x1003,
                Some(peer_a),
                peer_b,
                0,
                [1u8; 32],
                [2u8; 32],
                false,
                true,
            )
            .await
        );

        // `build_reply_key_is_replay` uses its own mutex and completes even while
        // `TunnelManagerInner` is held.
        let _hold_inner = m.inner.lock().await;
        let key = [0x42u8; 32];
        assert!(!m.build_reply_key_is_replay(&key).await);
        assert!(m.build_reply_key_is_replay(&key).await);
    }

    /// `prune_expired` releases `TunnelManagerInner` before it calls
    /// `profiles.non_replied(...).await`, so expired pending outbound and inbound
    /// builds still charge the peer profiles without holding the manager mutex
    /// across the await point.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn perf04_prune_expired_charges_non_replied_outside_inner_lock() {
        let m = TunnelManager::new();
        let profiles = crate::profiles::PeerProfiles::default();
        let out_hop = [0x31u8; 32];
        let in_hop = [0x32u8; 32];
        let expired_ts = now_ms().saturating_sub(120_000);

        {
            let mut g = m.inner.lock().await;
            g.pending.insert(
                5001,
                OutboundTunnel {
                    id: 5001,
                    pool: TEST_POOL,
                    hop_meta: vec![HopMeta {
                        tunnel_id: 11,
                        next_tunnel_id: 12,
                        peer_key: out_hop,
                        layer_key: [1u8; 32],
                        layer_iv_key: [2u8; 32],
                        version: "0.9.60".to_string(),
                    }],
                    layer_keys: Arc::new(Vec::new()),
                    hop_onions: Vec::new(),
                    short_keys: None,
                    record_hop_of: vec![0],
                    statuses: Vec::new(),
                    created_ms: expired_ts,
                    promoted_ms: None,
                    generation: next_tunnel_generation(),
                    sent_msgs: 0,
                    send_failed: 0,
                },
            );
            g.insert_pending_inbound(
                5002,
                PendingInbound {
                    pool: TEST_POOL,
                    gateway_ident: in_hop,
                    gateway_tunnel_id: 21,
                    endpoint_tunnel_id: 22,
                    hop_meta: vec![HopMeta {
                        tunnel_id: 21,
                        next_tunnel_id: 22,
                        peer_key: in_hop,
                        layer_key: [3u8; 32],
                        layer_iv_key: [4u8; 32],
                        version: "0.9.60".to_string(),
                    }],
                    hop_onions: Arc::new(Vec::new()),
                    short_keys: None,
                    record_hop_of: Arc::new(vec![0]),
                    created_ms: expired_ts,
                    phony_check: None,
                },
            );
        }

        let (pruned_pending, _, _) = m.prune_expired(10_000, 660_000, &profiles).await;
        assert_eq!(pruned_pending, 2);
        let p_out = profiles.get(&out_hop).await;
        let p_in = profiles.get(&in_hop).await;
        assert!(p_out.tunnels_non_replied > 0.0);
        assert!(p_in.tunnels_non_replied > 0.0);
    }

    /// A fragmented client message is handed to the session channel or to the dial
    /// queue atomically, so when there is not enough room for all of its cells, not
    /// one cell is sent or queued.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn perf02_client_fragmented_send_is_atomic_when_queue_or_channel_lacks_room() {
        use i2p_crypto::tunnel_crypto::LayerCipher;

        let ctx = build_test_ctx();
        let m = TunnelManager::new();
        let first_hop = [0x61u8; 32];
        let dest_gw = [0x62u8; 32];
        let build_id = 0x8001u32;
        let lk = [0x21u8; 32];
        let ivk = [0x22u8; 32];
        {
            let mut g = m.inner.lock().await;
            g.install_outbound(OutboundTunnel {
                id: build_id,
                pool: TEST_POOL,
                hop_meta: vec![HopMeta {
                    tunnel_id: 0x8010,
                    next_tunnel_id: 0,
                    peer_key: first_hop,
                    layer_key: lk,
                    layer_iv_key: ivk,
                    version: "0.9.60".to_string(),
                }],
                layer_keys: Arc::new(vec![LayerCipher::new(&lk, &ivk)]),
                hop_onions: Vec::new(),
                short_keys: None,
                record_hop_of: vec![0],
                statuses: vec![0],
                created_ms: now_ms(),
                promoted_ms: Some(now_ms()),
                generation: next_tunnel_generation(),
                sent_msgs: 0,
                send_failed: 0,
            });
        }

        // Case A: with no live session, the dial queue has only one free slot
        // while the 2500-byte payload needs three TunnelData cells, so the
        // message must be refused with zero cells added to `pending_sends`.
        let filler_count = crate::context::PENDING_SEND_MAX_PER_PEER - 1;
        for i in 0..filler_count {
            let msg = I2npOutbound::Auto(I2npMessage {
                msg_type: I2npMessageType::DeliveryStatus,
                payload: vec![i as u8],
            });
            assert!(ctx.queue_i2np(first_hop, msg));
        }
        let big_payload = vec![0xABu8; 2_500];
        let err = m
            .send_tunnel_data_with_delivery(
                &ctx,
                first_hop,
                build_id,
                &TEST_POOL,
                TunnelDelivery::Tunnel {
                    hash: dest_gw,
                    tunnel_id: 0x9999,
                },
                big_payload.clone(),
            )
            .await;
        assert!(err.is_err(), "partial dial queue room must refuse whole message");
        let queued = ctx.take_pending_sends(&first_hop);
        assert_eq!(
            queued.len(),
            filler_count,
            "zero cells of the refused fragmented message may enter pending_sends"
        );
        assert_eq!(m.inner.lock().await.active.get(&build_id).unwrap().sent_msgs, 0);

        // Case B: a live session whose channel capacity of two is smaller than
        // the three-cell message, together with a full dial queue, still lets
        // zero cells enter `rx`.
        let (tx, mut rx) = tokio::sync::mpsc::channel(2);
        let _ = ctx.register_session(first_hop, tx).await;
        for i in 0..crate::context::PENDING_SEND_MAX_PER_PEER {
            let msg = I2npOutbound::Auto(I2npMessage {
                msg_type: I2npMessageType::DeliveryStatus,
                payload: vec![i as u8],
            });
            assert!(ctx.queue_i2np(first_hop, msg));
        }
        let err = m
            .send_tunnel_data_with_delivery(
                &ctx,
                first_hop,
                build_id,
                &TEST_POOL,
                TunnelDelivery::Tunnel {
                    hash: dest_gw,
                    tunnel_id: 0x9999,
                },
                big_payload,
            )
            .await;
        assert!(err.is_err());
        assert!(
            rx.try_recv().is_err(),
            "zero cells may enter a session channel that cannot fit the full batch"
        );
    }

    /// Both the client outbound path (`send_tunnel_data_batch` together with
    /// `queue_outbound_tunnel_data` and `flush_outbound_tunnel_data`) and the
    /// transit gateway path (`process_transit_gateway_batch` together with
    /// `queue_transit_gateway` and `flush_transit_gateway`) pack several small I2NP
    /// messages into one 1024-byte cell and keep tunnel generations apart.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn perf02_client_and_transit_gateways_pack_multiple_messages_into_one_cell() {
        use i2p_crypto::tunnel_crypto::{
            parse_fragments, parse_tunnel_inner_payload, tunnel_layer_encrypt, FragmentAssembler,
            LayerCipher, DELIVERY_LOCAL, DELIVERY_TUNNEL,
        };

        let ctx = build_test_ctx();
        let m = TunnelManager::new();
        let first_hop = [0x71u8; 32];
        let dest_gw = [0x72u8; 32];
        let build_id = 0x8101u32;
        let lk = [0x31u8; 32];
        let ivk = [0x32u8; 32];
        let gen1 = next_tunnel_generation();
        {
            let mut g = m.inner.lock().await;
            g.install_outbound(OutboundTunnel {
                id: build_id,
                pool: TEST_POOL,
                hop_meta: vec![HopMeta {
                    tunnel_id: 0x8110,
                    next_tunnel_id: 0,
                    peer_key: first_hop,
                    layer_key: lk,
                    layer_iv_key: ivk,
                    version: "0.9.60".to_string(),
                }],
                layer_keys: Arc::new(vec![LayerCipher::new(&lk, &ivk)]),
                hop_onions: Vec::new(),
                short_keys: None,
                record_hop_of: vec![0],
                statuses: vec![0],
                created_ms: now_ms(),
                promoted_ms: Some(now_ms()),
                generation: gen1,
                sent_msgs: 0,
                send_failed: 0,
            });
        }
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let _ = ctx.register_session(first_hop, tx).await;

        // First, the client outbound batch packs eight 60-byte Tunnel-delivery
        // messages into exactly one cell, since 8 * 99 = 792 <= 1003.
        let items: Vec<(TunnelDelivery, Vec<u8>)> = (0u8..8)
            .map(|i| {
                (
                    TunnelDelivery::Tunnel {
                        hash: dest_gw,
                        tunnel_id: 500 + u32::from(i),
                    },
                    vec![i; 60],
                )
            })
            .collect();
        let sent_cells = m
            .send_tunnel_data_batch(&ctx, first_hop, build_id, &TEST_POOL, &items)
            .await
            .expect("client batch send");
        assert_eq!(sent_cells, 1, "8x60B client messages must pack into 1 cell");

        let out = rx.try_recv().expect("one cell queued on session");
        assert!(rx.try_recv().is_err(), "no extra cells emitted");
        let I2npOutbound::Forced { msg, .. } = out else {
            panic!("expected forced TunnelData");
        };
        let td = TunnelDataMsg::decode(&msg.payload).expect("valid TunnelData");
        assert_eq!(td.tunnel_id(), 0x8110);
        // The hop applies forward encryption to undo the creator's reverse
        // decryption.
        let plain = tunnel_layer_encrypt(&lk, &ivk, td.data()).expect("unwrap");
        let frag_bytes = parse_tunnel_inner_payload(&plain).expect("checksum");
        let mut asm = FragmentAssembler::new();
        let mut msgs = Vec::new();
        for f in parse_fragments(&frag_bytes) {
            if let Some(done) = asm.push(f) {
                msgs.push(done);
            }
        }
        assert_eq!(msgs.len(), 8);
        for (i, done) in msgs.iter().enumerate() {
            assert_eq!(done.delivery_type, DELIVERY_TUNNEL);
            assert_eq!(done.dest_hash, Some(dest_gw));
            assert_eq!(done.dest_tunnel_id, 500 + i as u32);
            assert_eq!(done.data, vec![i as u8; 60]);
        }

        // Second, the buffered outbound path isolates tunnel generations: one
        // small message is buffered under `gen1`, `build_id` is rotated to
        // `gen2`, and a flush under `gen2` must never emit the stale fragment
        // of `gen1`.
        assert_eq!(
            m.queue_outbound_tunnel_data(
                &ctx,
                first_hop,
                build_id,
                &TEST_POOL,
                TunnelDelivery::Router { hash: dest_gw },
                b"stale-gen1-msg",
            )
            .await
            .expect("queue under gen1"),
            0
        );
        {
            let mut g = m.inner.lock().await;
            let mut rotated = g.active.get(&build_id).unwrap().clone();
            rotated.generation = next_tunnel_generation();
            g.install_outbound(rotated);
        }
        assert_eq!(
            m.flush_outbound_tunnel_data(&ctx, first_hop, build_id, &TEST_POOL)
                .await
                .expect("flush under gen2"),
            0,
            "generation change must not mix or emit stale buffered fragments"
        );
        assert!(rx.try_recv().is_err());

        // Third, transit gateway batching packs eight 60-byte local messages
        // into a single cell.
        let gw_tid = 0x8201u32;
        let gw_next_peer = [0x73u8; 32];
        let gw_next_tid = 0x8202u32;
        let gw_lk = [0x41u8; 32];
        let gw_ivk = [0x42u8; 32];
        assert!(
            m.register_transit(
                gw_tid,
                None,
                gw_next_peer,
                gw_next_tid,
                gw_lk,
                gw_ivk,
                true,
                false,
            )
            .await
        );
        let (gw_tx, mut gw_rx) = tokio::sync::mpsc::channel(16);
        let _ = ctx.register_session(gw_next_peer, gw_tx).await;

        let gw_payloads: Vec<Vec<u8>> = (0u8..8).map(|i| vec![0x90 + i; 60]).collect();
        let gw_slices: Vec<&[u8]> = gw_payloads.iter().map(|v| v.as_slice()).collect();
        let (handled, local) = m
            .process_transit_gateway_batch(&ctx, gw_tid, &gw_slices)
            .await;
        assert!(handled && local.is_empty());

        let gw_out = tokio::time::timeout(std::time::Duration::from_secs(2), gw_rx.recv())
            .await
            .expect("transit gateway cell forwarded")
            .expect("channel open");
        // A brief yield confirms that no second cell was queued.
        tokio::task::yield_now().await;
        assert!(
            gw_rx.try_recv().is_err(),
            "8x60B transit gateway messages must pack into 1 cell"
        );
        let I2npOutbound::Forced { msg, .. } = gw_out else {
            panic!("expected forced TunnelData");
        };
        let td = TunnelDataMsg::decode(&msg.payload).expect("valid TunnelData");
        assert_eq!(td.tunnel_id(), gw_next_tid);
        let gw_cipher = LayerCipher::new(&gw_lk, &gw_ivk);
        let plain = gw_cipher.decrypt(td.data()).expect("decrypt gateway layer");
        let frag_bytes = parse_tunnel_inner_payload(&plain).expect("checksum");
        let mut asm = FragmentAssembler::new();
        let mut recovered = Vec::new();
        for f in parse_fragments(&frag_bytes) {
            if let Some(done) = asm.push(f) {
                assert_eq!(done.delivery_type, DELIVERY_LOCAL);
                recovered.push(done.data);
            }
        }
        assert_eq!(recovered, gw_payloads);
    }

    /// Proposal 168, creator side: unwinding build replies records the
    /// bottleneck `allocated_bandwidth_kbps`, the minimum `b` across real hops,
    /// and refuses promotion if any hop reports `b < m`.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn prop168_creator_tracks_allocated_bw_and_enforces_min_bw() {
        use i2p_i2np::tunnel_build::{
            apply_short_request_onion, decrypt_short_request_record,
            encrypt_short_request_record_with_options, short_reply_transform_with_options,
            BuildHop, TunnelBandwidthRequest, BUILD_RET_SUCCESS,
        };
        use x25519_dalek::{PublicKey, StaticSecret};

        let m = TunnelManager::new();
        let profiles = crate::profiles::PeerProfiles::default();
        let mut rng = rand::rng();

        let mut build_two_hop_reply = |build_id: u32, bw_replies: [Option<u32>; 2]| {
            let sk0 = StaticSecret::from([0x11u8; 32]);
            let sk1 = StaticSecret::from([0x22u8; 32]);
            let h0 = BuildHop {
                to_peer: [0x11u8; 32],
                encryption_pub: PublicKey::from(&sk0).to_bytes(),
                tunnel_id: 0x1001,
                next_tunnel_id: 0x1002,
                next_ident: [0x22u8; 32],
                is_gateway: false,
                is_endpoint: false,
            };
            let h1 = BuildHop {
                to_peer: [0x22u8; 32],
                encryption_pub: PublicKey::from(&sk1).to_bytes(),
                tunnel_id: 0x1002,
                next_tunnel_id: 0,
                next_ident: [0x33u8; 32],
                is_gateway: false,
                is_endpoint: true,
            };
            let req = TunnelBandwidthRequest {
                min_kbps: Some(30),
                req_kbps: Some(80),
                limit_kbps: None,
            };
            let (r0, k0) =
                encrypt_short_request_record_with_options(&h0, 0x10, 100, req, &mut rng);
            let (r1, k1) =
                encrypt_short_request_record_with_options(&h1, build_id, 100, req, &mut rng);
            let mut records = vec![r0, r1];
            let record_hop_of = vec![0usize, 1usize];
            let keys = vec![k0.clone(), k1.clone()];
            apply_short_request_onion(&mut records, 2, &record_hop_of, &keys);

            let (_, dk0) = decrypt_short_request_record(&records[0], &sk0).unwrap();
            short_reply_transform_with_options(
                &mut records,
                0,
                &dk0,
                BUILD_RET_SUCCESS,
                bw_replies[0],
            );
            let (_, dk1) = decrypt_short_request_record(&records[1], &sk1).unwrap();
            short_reply_transform_with_options(
                &mut records,
                1,
                &dk1,
                BUILD_RET_SUCCESS,
                bw_replies[1],
            );
            let pending = OutboundTunnel {
                id: build_id,
                pool: TEST_POOL,
                statuses: Vec::new(),
                created_ms: now_ms(),
                promoted_ms: None,
                generation: next_tunnel_generation(),
                sent_msgs: 0,
                send_failed: 0,
                hop_onions: Vec::new(),
                record_hop_of,
                hop_meta: vec![
                    HopMeta {
                        tunnel_id: h0.tunnel_id,
                        next_tunnel_id: h0.next_tunnel_id,
                        peer_key: h0.to_peer,
                        layer_key: k0.layer_key,
                        layer_iv_key: k0.iv_key,
                        version: "0.9.65".to_string(),
                    },
                    HopMeta {
                        tunnel_id: h1.tunnel_id,
                        next_tunnel_id: h1.next_tunnel_id,
                        peer_key: h1.to_peer,
                        layer_key: k1.layer_key,
                        layer_iv_key: k1.iv_key,
                        version: "0.9.65".to_string(),
                    },
                ],
                short_keys: Some(keys),
                layer_keys: Arc::new(Vec::new()),
            };
            (pending, records)
        };

        // First, both hops accept with `b >= m`, at 75 and 45 KBps, so the
        // tunnel is promoted with a minimum of 45 KBps.
        let (pending_ok, recs_ok) = build_two_hop_reply(9001, [Some(75), Some(45)]);
        m.inner.lock().await.pending.insert(9001, pending_ok);
        m.set_pending_min_bw(9001, 30).await;
        let (matched, pool) = m
            .handle_short_build_reply_records(9001, recs_ok, &profiles, false)
            .await;
        assert!(matched);
        assert_eq!(pool, Some(TEST_POOL));
        assert_eq!(m.allocated_bandwidth_kbps(9001).await, Some(45));

        // Second, the second hop returns `b = 20`, below `m = 30`, so the
        // tunnel is rejected and not promoted, and the offending hop receives a
        // build failure in `PeerProfiles` rather than a false success from
        // `ret == 0`.
        let (pending_low, recs_low) = build_two_hop_reply(9002, [Some(75), Some(20)]);
        let bad_hop_pk = pending_low.hop_meta[1].peer_key;
        m.inner.lock().await.pending.insert(9002, pending_low);
        m.set_pending_min_bw(9002, 30).await;
        let (matched, pool) = m
            .handle_short_build_reply_records(9002, recs_low, &profiles, false)
            .await;
        assert!(matched);
        assert_eq!(pool, None, "reply with b < m must not promote the tunnel");
        assert_eq!(m.allocated_bandwidth_kbps(9002).await, None);
        let bad_prof = profiles.get(&bad_hop_pk).await;
        assert!(
            bad_prof.tunnels_declined >= 1,
            "hop violating Proposal 168 b < m must record a build failure"
        );
    }

    /// `ForwardQueue` shards by `peer_hash` while maintaining router-wide occupancy
    /// limits and an expiry that reaches across shards.
    #[cfg(feature = "spec-tunnels")]
    #[test]
    fn perf05_forward_queue_shards_peers_and_enforces_global_cap() {
        let q = ForwardQueue::default();
        let mut seen_shards = HashSet::new();
        let now = 50_000u64;
        for peer_byte in 0..64u8 {
            let peer = [peer_byte; 32];
            seen_shards.insert(q.shard_index(&peer));
        }
        assert!(
            seen_shards.len() >= 16,
            "64 distinct peers must spread across shards (got {})",
            seen_shards.len()
        );

        // Entries are filled across distinct peers and shards up to the
        // router-wide cap.
        let mut filled = 0usize;
        'fill: for hop in 0..64u8 {
            let peer = [hop; 32];
            let shard = q.shard(&peer);
            let mut g = shard.lock().unwrap();
            for _ in 0..FORWARD_QUEUE_FAIR_SHARE {
                let item = ForwardItem {
                    peer,
                    msg: I2npOutbound::Auto(I2npMessage {
                        msg_type: I2npMessageType::TunnelData,
                        payload: vec![0u8; 1024],
                    }),
                    bytes: 1024,
                    role: ForwardRole::Participant,
                    deadline_source: DeadlineSource::LocalHold,
                    tunnel_id: 1,
                    generation: 1,
                    deadline_ms: now + FORWARD_HOLD_MAX_MS,
                    enqueued: std::time::Instant::now(),
                    rollback: None,
                };
                match g.push_sharded(item, now, &q.counters, true) {
                    Ok(ForwardOutcome::Queued) => filled += 1,
                    _ => break 'fill,
                }
            }
        }
        assert_eq!(filled, FORWARD_QUEUE_MAX_TOTAL);
        assert_eq!(q.occupancy().0, FORWARD_QUEUE_MAX_TOTAL);

        // Cross-shard expiry frees every expired item, whatever shard holds it.
        let later = now + FORWARD_HOLD_MAX_MS + 1;
        let expired = q.expire_all_shards(later);
        assert_eq!(expired, FORWARD_QUEUE_MAX_TOTAL);
        assert_eq!(q.occupancy().0, 0);
        let snap = q.snapshot();
        assert_eq!(snap.dropped_expired, FORWARD_QUEUE_MAX_TOTAL as u64);
        assert_eq!(snap.max_items, FORWARD_QUEUE_MAX_TOTAL);
    }

    /// Multi-cell outbound batches of `>= 4` cells offload AES layering through
    /// `run_crypto_blocking` and produce valid, decryptable cells.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn perf06_multi_cell_outbound_batch_offloads_crypto_and_roundtrips() {
        let ctx = build_test_ctx();
        let m = TunnelManager::new();
        let first_hop = [0xAAu8; 32];
        let (tx, mut rx) = tokio::sync::mpsc::channel(64);
        ctx.register_session(first_hop, tx).await;

        let layer_key = [0x41u8; 32];
        let iv_key = [0x52u8; 32];
        let cipher = i2p_crypto::tunnel_crypto::LayerCipher::new(&layer_key, &iv_key);
        let build_id = 0x8811u32;
        let gateway_tid = 0x8812u32;
        m.inner.lock().await.install_outbound(OutboundTunnel {
            id: build_id,
            pool: TEST_POOL,
            statuses: Vec::new(),
            created_ms: now_ms(),
            promoted_ms: None,
            generation: next_tunnel_generation(),
            sent_msgs: 0,
            send_failed: 0,
            hop_onions: Vec::new(),
            record_hop_of: Vec::new(),
            hop_meta: vec![HopMeta {
                tunnel_id: gateway_tid,
                next_tunnel_id: 0,
                peer_key: first_hop,
                layer_key,
                layer_iv_key: iv_key,
                version: "0.9.65".to_string(),
            }],
            short_keys: None,
            layer_keys: Arc::new(vec![cipher]),
        });

        // A payload of about 5 KiB fragments into at least five cells,
        // exercising the blocking crypto offload branch guarded by
        // `regions.len() >= 4`.
        let payload = vec![0x7Bu8; 5_200];
        let cells = m
            .send_tunnel_data_batch(
                &ctx,
                first_hop,
                build_id,
                &TEST_POOL,
                &[(
                    TunnelDelivery::Router { hash: [0xBBu8; 32] },
                    payload.clone(),
                )],
            )
            .await
            .expect("offloaded multi-cell send succeeds");
        assert!(cells >= 5, "expected >= 5 cells, got {cells}");

        let mut asm = i2p_crypto::tunnel_crypto::FragmentAssembler::new();
        let mut reassembled = None;
        for _ in 0..cells {
            let I2npOutbound::Forced { msg, .. } = rx.try_recv().expect("cell queued") else {
                panic!("expected forced outbound");
            };
            let td = TunnelDataMsg::decode(&msg.payload).expect("tunnel data");
            let body = i2p_crypto::tunnel_crypto::tunnel_layer_encrypt(
                &layer_key,
                &iv_key,
                td.data(),
            )
            .unwrap();
            let region = i2p_crypto::tunnel_crypto::parse_tunnel_inner_payload(&body)
                .expect("valid checksum");
            for frag in i2p_crypto::tunnel_crypto::parse_fragments(&region) {
                if let Some(done) = asm.push(frag) {
                    reassembled = Some(done.data);
                }
            }
        }
        assert_eq!(reassembled.as_deref(), Some(payload.as_slice()));
    }

    /// Proposal 168 initiation: `initiate_build_with_bandwidth` rejects invalid
    /// requests with `m > r` before it touches the network database or any
    /// peer.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn prop168_initiate_build_rejects_invalid_bandwidth_request() {
        let ctx = build_test_ctx();
        let netdb = NetDb::new();
        let m = TunnelManager::new();
        let bad = TunnelBandwidthRequest {
            min_kbps: Some(100),
            req_kbps: Some(40),
            limit_kbps: None,
        };
        let err = m
            .initiate_build_with_bandwidth(
                &ctx,
                &netdb,
                [0x11u8; 32],
                vec![[0x11u8; 32]],
                false,
                TEST_POOL,
                Some(bad),
            )
            .await
            .unwrap_err();
        assert!(
            err.to_string().contains("Proposal 168"),
            "unexpected error: {err}"
        );
    }

    /// Proposal 168 IBGW policing (`l`): the lock-free monotonic token bucket
    /// enforces burst and refill accurately, tolerates non-monotonic timestamps
    /// safely, and drops excess batches in `process_transit_gateway` before any
    /// cell is encrypted or enqueued.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn prop168_ibgw_rate_limiter_enforces_limit_monotonically_and_drops_burst() {
        let base = 500_000u64;
        // With `l = 2 KBps`, the bucket allows a 2048 B burst, or two cells,
        // and a refill of 2048 B each second.
        let lim = TunnelRateLimiter::new_at(2, base);
        assert!(lim.try_consume(1024, base));
        assert!(lim.try_consume(1024, base));
        // Once the burst is exhausted at t=0, the next cell is dropped.
        assert!(!lim.try_consume(1024, base));
        assert_eq!(lim.dropped(), 1);
        // A backwards timestamp must never grant tokens or cause a panic.
        assert!(!lim.try_consume(1024, base - 10_000));
        assert_eq!(lim.dropped(), 2);
        // After 500 ms at 2048 B per second, exactly 1024 B have been refilled,
        // so one cell fits.
        assert!(lim.try_consume(1024, base + 500));
        assert!(!lim.try_consume(1024, base + 500));

        // In a live integration through `process_transit_gateway`, an IBGW is
        // registered with `l = 2 KBps`, a burst of 2048 B or two cells, and
        // three single-cell messages are sent back-to-back: the first two are
        // admitted and the third is rate-limited.
        let ctx = build_test_ctx();
        let next_peer = [0x91u8; 32];
        let (tx, mut rx) = tokio::sync::mpsc::channel(16);
        let _ = ctx.register_session(next_peer, tx).await;
        let m = TunnelManager::new();
        let reply_b = m
            .register_transit_with_prop168(
                0xA101,
                None,
                next_peer,
                0xA102,
                [0x11u8; 32],
                [0x22u8; 32],
                true,
                false,
                Some(Prop168TransitAdmission {
                    request: TunnelBandwidthRequest {
                        min_kbps: Some(1),
                        req_kbps: None,
                        limit_kbps: Some(2),
                    },
                    share_kbps: 100,
                    used_kbps: 0,
                }),
            )
            .await
            .expect("IBGW registered");
        assert_eq!(reply_b, Some(2));
        let payload = vec![0xAAu8; 200];
        for _ in 0..3 {
            let (handled, _) = m.process_transit_gateway(&ctx, 0xA101, &payload).await;
            assert!(handled);
        }
        assert_eq!(
            m.transit_gw_rate_limited(),
            1,
            "3rd 1024B cell must exceed the 2 KBps (2048B burst) IBGW limit"
        );
        // Draining the forward queue delivers exactly two cells.
        let mut received = 0usize;
        while tokio::time::timeout(std::time::Duration::from_millis(50), rx.recv())
            .await
            .ok()
            .flatten()
            .is_some()
        {
            received += 1;
        }
        assert_eq!(received, 2);
    }

    /// Proposal 168 anti-overbooking: `register_transit_with_prop168`
    /// atomically sums the committed minimums `m`, rejects builds that exceed
    /// `share - reserved`, and releases reserved bandwidth when tunnels expire
    /// or are pruned.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn prop168_transit_reservation_prevents_overbooking_and_frees_on_prune() {
        let m = TunnelManager::new();
        let adm = |min_kbps, req_kbps| {
            Some(Prop168TransitAdmission {
                request: TunnelBandwidthRequest {
                    min_kbps: Some(min_kbps),
                    req_kbps,
                    limit_kbps: None,
                },
                share_kbps: 100,
                used_kbps: 0,
            })
        };
        let b1 = m
            .register_transit_with_prop168(
                0xB101,
                Some([1u8; 32]),
                [2u8; 32],
                0xB102,
                [3u8; 32],
                [4u8; 32],
                false,
                false,
                adm(40, Some(80)),
            )
            .await
            .expect("first 40 KBps fits");
        assert_eq!(b1, Some(80));
        assert_eq!(m.transit_reserved_bw_kbps(), 40);

        let b2 = m
            .register_transit_with_prop168(
                0xB103,
                Some([1u8; 32]),
                [2u8; 32],
                0xB104,
                [3u8; 32],
                [4u8; 32],
                false,
                false,
                adm(40, Some(80)),
            )
            .await
            .expect("second 40 KBps fits with avail=60");
        assert_eq!(b2, Some(60));
        assert_eq!(m.transit_reserved_bw_kbps(), 80);

        // Since 30 > 100 - 80 = 20, the build is rejected.
        assert!(m
            .register_transit_with_prop168(
                0xB105,
                Some([1u8; 32]),
                [2u8; 32],
                0xB106,
                [3u8; 32],
                [4u8; 32],
                false,
                false,
                adm(30, None),
            )
            .await
            .is_err());
        assert_eq!(m.transit_reserved_bw_kbps(), 80);

        // Since 20 <= 20, the build is accepted with `b = 20`, and the reserved
        // total reaches 100.
        let b3 = m
            .register_transit_with_prop168(
                0xB107,
                Some([1u8; 32]),
                [2u8; 32],
                0xB108,
                [3u8; 32],
                [4u8; 32],
                false,
                false,
                adm(20, Some(50)),
            )
            .await
            .expect("exact remaining 20 KBps fits");
        assert_eq!(b3, Some(20));
        assert_eq!(m.transit_reserved_bw_kbps(), 100);

        // Pruning the expired tunnels releases all reserved bandwidth back to
        // zero.
        let pruned = m
            .transit
            .prune_expired(monotonic_ms() + TRANSIT_TUNNEL_MAX_AGE_MS + 1);
        assert_eq!(pruned, 3);
        assert_eq!(m.transit_reserved_bw_kbps(), 0);
    }

    /// Proposal 168 creator-side selection: `pick_established` deprioritizes
    /// severely bottlenecked low-`b` tunnels while keeping round-robin order
    /// among high-`b` and legacy (`None`) tunnels, and `inbound_leases` sorts
    /// leases with a higher `allocated_bw_kbps` first.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn prop168_pick_established_and_inbound_leases_prefer_higher_allocated_bw() {
        let ids = vec![1u32, 2, 3, 4];
        let mut fit = HashMap::new();
        // Tunnel 1 is rated at 200 KBps, tunnel 2 at 160 KBps, tunnel 3 carries
        // a 20 KBps bottleneck, and tunnel 4 is a legacy `None` tunnel.
        for (id, bw) in [(1, Some(200)), (2, Some(160)), (3, Some(20)), (4, None)] {
            fit.insert(
                id,
                TunnelFitness {
                    samples: 2,
                    eff_rtt_us: 300_000,
                    struck: false,
                    allocated_bw_kbps: bw,
                },
            );
        }
        let mut cursor = 0usize;
        let mut picked = Vec::new();
        for _ in 0..12 {
            let (id, idx) = TunnelManager::pick_established(&ids, &fit, &[], cursor).unwrap();
            picked.push(id);
            cursor = idx + 1;
        }
        assert!(
            !picked.contains(&3),
            "20 KBps bottleneck (< 50% of 200 KBps) must not be chosen while fast/legacy tunnels are live: {picked:?}"
        );
        assert!(picked.contains(&1) && picked.contains(&2) && picked.contains(&4));

        // Inbound leases place those with a higher Proposal 168
        // `allocated_bw_kbps` first.
        let m = TunnelManager::new();
        let now = now_ms();
        for (build_id, gw_tid, bw) in [(101u32, 1001u32, 40u32), (102, 1002, 250), (103, 1003, 120)]
        {
            let mut g = m.inner.lock().await;
            g.install_inbound(InboundTunnelState {
                build_id,
                pool: TEST_POOL,
                gateway_ident: [build_id as u8; 32],
                gateway_tunnel_id: gw_tid,
                endpoint_tunnel_id: gw_tid + 10_000,
                layer_keys: Arc::new(Vec::new()),
                hops: Vec::new(),
                created_ms: now,
                promoted_ms: Some(now),
                generation: next_tunnel_generation(),
                received_msgs: 0,
                delivered_msgs: 0,
                received_bytes: 0,
            });
            g.allocated_bw_kbps.insert(build_id, bw);
        }
        let leases = m.inbound_leases(&TEST_POOL).await;
        let tids: Vec<u32> = leases.into_iter().map(|(_, tid, _)| tid).collect();
        assert_eq!(tids, vec![1002, 1003, 1001]);
    }

    /// Proposal 171 (`SWITCH_OUTBOUND_TUNNEL`): the uniform random selection
    /// excludes only the current tunnel and the single most recently failed
    /// tunnel in the pool, ignores health and RTT metrics, does not retire the
    /// old tunnel, and silently returns `None` when no alternate is eligible.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn prop171_uniform_random_outbound_excludes_current_and_last_failed() {
        let m = TunnelManager::new();
        let now = now_ms();
        for (id, hop_byte) in [(101u32, 1u8), (102, 2), (103, 3)] {
            m.insert_established_outbound(OutboundTunnel {
                id,
                pool: TEST_POOL,
                statuses: Vec::new(),
                created_ms: now,
                promoted_ms: Some(now),
                generation: next_tunnel_generation(),
                sent_msgs: 0,
                send_failed: 0,
                hop_onions: Vec::new(),
                record_hop_of: Vec::new(),
                hop_meta: vec![HopMeta {
                    tunnel_id: id,
                    next_tunnel_id: 0,
                    peer_key: [hop_byte; 32],
                    layer_key: [0u8; 32],
                    layer_iv_key: [0u8; 32],
                    version: "0.9.67".to_string(),
                }],
                short_keys: None,
                layer_keys: Arc::new(Vec::new()),
            })
            .await;
        }
        // Tunnel 102 is marked as the single most recently failed tunnel in
        // `TEST_POOL`.
        m.note_send_failure(102).await;

        // With `current = 101` and `last_failed = 102`, only 103 is eligible.
        for _ in 0..8 {
            let (picked, first_hop) = m
                .select_uniform_random_outbound(&TEST_POOL, Some(101))
                .await
                .expect("tunnel 103 must be selected");
            assert_eq!(picked, 103);
            assert_eq!(first_hop, [3u8; 32]);
        }

        // The previous tunnel, 101, must not be closed or retired by the
        // switch.
        assert!(m.outbound_ready(101, &TEST_POOL).await.is_some());

        // When 103 is removed so that only the current tunnel (101) and the
        // last failed tunnel (102) remain, selection silently returns `None`.
        m.inner.lock().await.remove_outbound(103);
        assert!(m
            .select_uniform_random_outbound(&TEST_POOL, Some(101))
            .await
            .is_none());
    }

    /// Inbound tunnels that we create are capped at seven real hops, leaving room
    /// for the mandatory phony record; a foreign transit build carrying our
    /// `own_hash[..16]` is ignored without consuming `pending_inbound`; a reply
    /// whose phony record has a single corrupted byte is rejected while
    /// `pending_inbound` remains intact; and the genuine reply with a rewritten
    /// `msg_id` is resolved in O(1) through the phony hint, verified by SHA-256 and
    /// AEAD unwind, and promoted.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn std02_std03_perf14_phony_integrity_o1_rewritten_id_and_7hop_cap() {
        use i2p_i2np::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE;
        use i2p_i2np::tunnel_build::{
            apply_short_request_onion, create_phony_short_record, decrypt_short_request_record,
            encrypt_short_request_record_with_options, short_reply_transform_with_options,
        };

        let ctx = build_test_ctx();
        let netdb = NetDb::new();
        let m = TunnelManager::new();
        let profiles = crate::profiles::PeerProfiles::default();

        // An inbound build with eight real hops must be rejected, so that the
        // mandatory phony slot is always guaranteed within the eight-record cap.
        let eight_hops = vec![[0x11u8; 32]; 8];
        assert!(
            m.initiate_build_with_bandwidth(
                &ctx,
                &netdb,
                [0x11u8; 32],
                eight_hops,
                true,
                TEST_POOL,
                None,
            )
            .await
            .is_err(),
            "STD-03: 8-hop own inbound tunnel must be rejected"
        );

        // A one-hop short inbound tunnel is built with a mandatory phony record
        // in slot 1 and dummy filler in slots 2 through 4.
        let own_hash = *ctx.identity().ident_hash();
        let hop_sk = x25519_dalek::StaticSecret::from([0x21u8; 32]);
        let hop_pk = x25519_dalek::PublicKey::from(&hop_sk).to_bytes();
        let hop = BuildHop {
            to_peer: [0x33u8; 32],
            encryption_pub: hop_pk,
            tunnel_id: 0x4100,
            next_tunnel_id: 0x4101,
            next_ident: own_hash,
            is_gateway: true,
            is_endpoint: false,
        };
        let mut rng = rand::rng();
        let build_id = 0x7700u32;
        let (hop_rec, keys) = encrypt_short_request_record_with_options(
            &hop,
            build_id,
            100,
            TunnelBandwidthRequest::default(),
            &mut rng,
        );
        let phony_plain = create_phony_short_record(&own_hash, &mut rng);
        let phony_check = PhonyCheck::from_record(1, &phony_plain);

        let mut req_records = [[0u8; SHORT_TUNNEL_BUILD_RECORD_SIZE]; 4];
        req_records[0] = hop_rec;
        req_records[1] = phony_plain;
        let record_hop_of = vec![0usize, 1usize, usize::MAX, usize::MAX];
        apply_short_request_onion(&mut req_records, 4, &record_hop_of, std::slice::from_ref(&keys));

        // Hop 0 is simulated processing the record and replying ACCEPT.
        let mut reply_records = req_records;
        let (_, dk) = decrypt_short_request_record(&reply_records[0], &hop_sk)
            .expect("hop decrypts short request");
        short_reply_transform_with_options(&mut reply_records, 0, &dk, 0, None);
        assert_eq!(reply_records[1], phony_plain);

        {
            let mut g = m.inner.lock().await;
            g.insert_pending_inbound(
                build_id,
                PendingInbound {
                    pool: TEST_POOL,
                    gateway_ident: hop.to_peer,
                    gateway_tunnel_id: hop.tunnel_id,
                    endpoint_tunnel_id: hop.next_tunnel_id,
                    hop_onions: Arc::new(Vec::new()),
                    record_hop_of: Arc::new(record_hop_of),
                    hop_meta: vec![HopMeta {
                        tunnel_id: hop.tunnel_id,
                        next_tunnel_id: hop.next_tunnel_id,
                        peer_key: hop.to_peer,
                        layer_key: keys.layer_key,
                        layer_iv_key: keys.iv_key,
                        version: "0.9.70".to_string(),
                    }],
                    created_ms: now_ms(),
                    short_keys: Some(Arc::new(vec![keys])),
                    phony_check: Some(phony_check),
                },
            );
        }

        // First, a foreign transit build carrying our `own_hash[..16]` in slot
        // 0 must neither match nor remove `pending_inbound`.
        let mut foreign = [[0x5Au8; SHORT_TUNNEL_BUILD_RECORD_SIZE]; 4];
        foreign[0][..16].copy_from_slice(&own_hash[..16]);
        let (consumed, _) = m
            .handle_forwarded_short_inbound_reply(0xDEAD_BEEF, &foreign, &profiles)
            .await;
        assert!(!consumed);
        assert_eq!(m.pending_inbound_short_count.load(Ordering::Acquire), 1);

        // Second, a tampered phony record with one flipped byte in slot 1 must
        // be rejected even when the `build_id` is exact, and it must leave
        // `pending_inbound` intact.
        let mut tampered = reply_records;
        tampered[1][100] ^= 0x01;
        let (consumed, _) = m
            .handle_forwarded_short_inbound_reply(build_id, &tampered, &profiles)
            .await;
        assert!(!consumed, "STD-02: corrupted phony record must be rejected");
        assert_eq!(
            m.pending_inbound_short_count.load(Ordering::Acquire),
            1,
            "SEC-03: corrupted reply must leave pending_inbound intact"
        );

        // Third, the genuine reply with a rewritten `msg_id` must match in O(1)
        // through the phony hint, pass the SHA-256 and AEAD unwind, and promote
        // the tunnel.
        let (consumed, promoted) = m
            .handle_forwarded_short_inbound_reply(build_id ^ 0xFFFF_FFFF, &reply_records, &profiles)
            .await;
        assert!(consumed, "PERF-14: rewritten msg_id matched via phony hint");
        assert_eq!(promoted, Some(TEST_POOL));
        assert_eq!(m.pending_inbound_short_count.load(Ordering::Acquire), 0);
        assert_eq!(m.build_match_counts().await, (0, 1));
    }

    /// `check_iv_replay` keys the Bloom filter on `IV XOR block1` (`data[0..16] ^
    /// data[16..32]`), following the published IV validation convention.
    #[cfg(feature = "spec-tunnels")]
    #[test]
    fn std04_iv_replay_uses_iv_xor_first_ciphertext_block() {
        let m = TunnelManager::new();
        let peer = [0x11u8; 32];
        let mut cell_a = [0u8; 1024];
        cell_a[..16].fill(0xAA);
        cell_a[16..32].fill(0x11);

        // The first sighting passes, and the exact replay is rejected.
        assert!(m.check_iv_replay(peer, 1, &cell_a));
        assert!(!m.check_iv_replay(peer, 1, &cell_a));

        // The same IV with a different first ciphertext block produces a
        // distinct `IV ^ block1` and must be accepted.
        let mut cell_b = cell_a;
        cell_b[16..32].fill(0x22);
        assert!(
            m.check_iv_replay(peer, 1, &cell_b),
            "same IV with distinct block1 has distinct IV^block1"
        );

        // A different IV and a different first block whose XOR equals that of
        // `cell_a` (`0xAA ^ 0x11 == 0xBB == 0x55 ^ 0xEE`) must collide as a
        // replay.
        let mut cell_c = [0u8; 1024];
        cell_c[..16].fill(0x55);
        cell_c[16..32].fill(0xEE);
        assert!(
            !m.check_iv_replay(peer, 1, &cell_c),
            "STD-04: matching IV^block1 must be detected by the filter"
        );
    }

    /// Concurrent pushes across shards never exceed the global item and byte
    /// ceilings (`FORWARD_QUEUE_MAX_TOTAL` and `FORWARD_QUEUE_MAX_BYTES_TOTAL`),
    /// and a cell whose unified 2000 ms deadline has already expired in the queue
    /// is dropped immediately on drain instead of receiving another 2000 ms
    /// transport timeout.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn perf15_forward_queue_strict_concurrent_global_cap_and_unified_budget() {
        use std::sync::Barrier;

        // First, multi-threaded concurrent pushes enforce the cap across all 32
        // shards.
        let queue = Arc::new(ForwardQueue::default());
        let threads = 16usize;
        let barrier = Arc::new(Barrier::new(threads));
        let mut handles = Vec::with_capacity(threads);
        for t in 0..threads {
            let q = Arc::clone(&queue);
            let b = Arc::clone(&barrier);
            handles.push(std::thread::spawn(move || {
                b.wait();
                let now = now_ms();
                for i in 0..128usize {
                    let mut peer = [0u8; 32];
                    peer[0] = t as u8;
                    peer[1] = (i % 8) as u8;
                    let item = ForwardItem {
                        peer,
                        msg: I2npOutbound::Auto(I2npMessage {
                            msg_type: I2npMessageType::TunnelData,
                            payload: vec![0u8; 1028],
                        }),
                        bytes: 1028,
                        role: ForwardRole::Participant,
                        deadline_source: DeadlineSource::LocalHold,
                        tunnel_id: 1,
                        generation: 1,
                        deadline_ms: now + FORWARD_HOLD_MAX_MS,
                        enqueued: std::time::Instant::now(),
                        rollback: None,
                    };
                    let shard = q.shard(&peer);
                    let mut g = shard.lock().unwrap_or_else(|e| e.into_inner());
                    let _ = g.push_sharded(item, now, &q.counters, false);
                    assert!(q.counters.items() <= FORWARD_QUEUE_MAX_TOTAL);
                    assert!(q.counters.bytes() <= FORWARD_QUEUE_MAX_BYTES_TOTAL);
                }
            }));
        }
        for h in handles {
            h.join().expect("worker finished");
        }
        let snap = queue.snapshot();
        assert!(snap.items <= FORWARD_QUEUE_MAX_TOTAL);
        assert!(snap.bytes <= FORWARD_QUEUE_MAX_BYTES_TOTAL);
        assert!(snap.refused_full > 0, "burst must hit the global ceiling");
        let shard_sum: usize = queue
            .shards
            .iter()
            .map(|s| s.lock().unwrap().items)
            .sum();
        assert_eq!(snap.items, shard_sum, "atomic count must match shard sum");

        // Second, under the unified budget an item whose `deadline_ms` already
        // lies in the past, or expires before a stalled session can accept it,
        // must fail promptly within its remaining budget rather than waiting
        // another 2000 ms.
        let ctx = build_test_ctx();
        let peer = [0xD1u8; 32];
        // A tiny channel of capacity 1 is pre-filled so that a send would block
        // if it were allowed to proceed.
        let (tx, _rx_keep_open) = tokio::sync::mpsc::channel(1);
        tx.try_send(I2npOutbound::Auto(I2npMessage {
            msg_type: I2npMessageType::TunnelData,
            payload: vec![0u8; 16],
        }))
        .unwrap();
        let _ = ctx.register_session(peer, tx).await;

        let fq = Arc::new(ForwardQueue::default());
        let transit = Arc::new(ShardedTransit::default());
        let dial_queued = Arc::new(AtomicU64::new(0));
        let send_failed = Arc::new(AtomicU64::new(0));
        let obep = Arc::new(ObepMissBook::default());
        let sink = fq.sink(&ctx, &transit, &dial_queued, &send_failed, &obep);

        // The item is given only 40 ms remaining on its `Forced.exp` deadline.
        let near_exp = now_ms() + 40;
        let started = std::time::Instant::now();
        let out = fq.enqueue(
            sink,
            peer,
            I2npOutbound::Forced {
                msg: I2npMessage {
                    msg_type: I2npMessageType::TunnelData,
                    payload: vec![0u8; 1028],
                },
                msg_id: 1,
                exp: near_exp,
            },
            ForwardRole::Endpoint,
            0,
            0,
        );
        assert_eq!(out, ForwardOutcome::Queued);
        // The test waits for the drain to finish, which must complete well
        // under 500 ms and never take the full 2000 ms.
        for _ in 0..40 {
            if send_failed.load(Ordering::Relaxed) > 0 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(15)).await;
        }
        assert!(
            send_failed.load(Ordering::Relaxed) > 0,
            "item must fail once its remaining budget expires"
        );
        assert!(
            started.elapsed() < std::time::Duration::from_millis(800),
            "unified budget must not grant a fresh 2000 ms timeout (took {:?})",
            started.elapsed()
        );
    }

    /// Outbound client sends (`OutboundRuntime`) and inbound client endpoint
    /// decryption with fragment reassembly (`InboundRuntime`) both run entirely
    /// outside `TunnelManager::inner`; holding `inner` across both operations
    /// proves that the manager lock is free of contention, and removing the inbound
    /// endpoint immediately releases its fragment budget.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn stage7_client_data_plane_runs_without_holding_tunnel_manager_inner() {
        use i2p_crypto::tunnel_crypto::{
            build_tunnel_inner_payload, encode_fragmented_message, encode_local_fragment,
            tunnel_layer_encrypt, LayerCipher, DELIVERY_LOCAL,
        };

        let ctx = build_test_ctx();
        let netdb = NetDb::new();
        let m = TunnelManager::new();

        let first_hop = [0x91u8; 32];
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        ctx.register_session(first_hop, tx).await;

        let out_id = 0x7701u32;
        let out_gw_tid = 0x7702u32;
        let out_lk = [0x21u8; 32];
        let out_ivk = [0x22u8; 32];

        let in_build = 0x7703u32;
        let in_tid = 0x7704u32;
        let last_hop = [0x92u8; 32];
        let in_lk = [0x31u8; 32];
        let in_ivk = [0x32u8; 32];

        {
            let mut g = m.inner.lock().await;
            g.install_outbound(OutboundTunnel {
                id: out_id,
                pool: TEST_POOL,
                statuses: vec![0],
                created_ms: now_ms(),
                promoted_ms: Some(now_ms()),
                generation: next_tunnel_generation(),
                sent_msgs: 0,
                send_failed: 0,
                hop_onions: Vec::new(),
                record_hop_of: Vec::new(),
                hop_meta: vec![HopMeta {
                    tunnel_id: out_gw_tid,
                    next_tunnel_id: 0,
                    peer_key: first_hop,
                    layer_key: out_lk,
                    layer_iv_key: out_ivk,
                    version: "0.9.67".into(),
                }],
                short_keys: None,
                layer_keys: Arc::new(vec![LayerCipher::new(&out_lk, &out_ivk)]),
            });
            g.install_inbound(InboundTunnelState {
                build_id: in_build,
                pool: TEST_POOL,
                gateway_ident: last_hop,
                gateway_tunnel_id: 0x7705,
                endpoint_tunnel_id: in_tid,
                hops: vec![HopMeta {
                    tunnel_id: 0x7705,
                    next_tunnel_id: in_tid,
                    peer_key: last_hop,
                    layer_key: in_lk,
                    layer_iv_key: in_ivk,
                    version: "0.9.67".into(),
                }],
                layer_keys: Arc::new(vec![LayerCipher::new(&in_lk, &in_ivk)]),
                created_ms: now_ms(),
                promoted_ms: Some(now_ms()),
                generation: next_tunnel_generation(),
                received_bytes: 0,
                received_msgs: 0,
                delivered_msgs: 0,
            });
        }

        // One complete inbound cell and one partial fragment are prepared, so
        // that bytes are accounted in `inbound_fragment_budget`.
        let frag = encode_local_fragment(b"stage7-lockfree-inbound");
        let plain = build_tunnel_inner_payload(&frag, &mut rand::rng());
        let cell = tunnel_layer_encrypt(&in_lk, &in_ivk, &plain).expect("encrypt");

        let partial_chunks = encode_fragmented_message(
            DELIVERY_LOCAL,
            None,
            0,
            0x7777,
            &vec![0x5Au8; 1500],
        );
        let partial_plain = build_tunnel_inner_payload(&partial_chunks[0], &mut rand::rng());
        let partial_cell =
            tunnel_layer_encrypt(&in_lk, &in_ivk, &partial_plain).expect("encrypt partial");

        // `TunnelManager::inner` is held across both the outbound send and the
        // inbound receive, so any accidental `inner.lock().await` would time
        // out at once.
        let held_inner = m.inner.lock().await;

        let sent = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            m.send_tunnel_data_batch(
                &ctx,
                first_hop,
                out_id,
                &TEST_POOL,
                &[(
                    TunnelDelivery::Router { hash: [0xABu8; 32] },
                    b"stage7-lockfree-outbound".to_vec(),
                )],
            ),
        )
        .await
        .expect("outbound send must not touch TunnelManager::inner")
        .expect("outbound send ok");
        assert_eq!(sent, 1);
        assert!(rx.try_recv().is_ok());

        let (handled, outcome) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            m.process_incoming_tunnel_data(&ctx, &netdb, last_hop, TunnelDataMsg::new(in_tid, cell)),
        )
        .await
        .expect("inbound receive must not touch TunnelManager::inner");
        assert!(handled);
        assert_eq!(outcome.via_build, Some(in_build));
        assert_eq!(outcome.pool, Some(TEST_POOL));
        assert_eq!(outcome.messages, vec![b"stage7-lockfree-inbound".to_vec()]);

        let (handled_p, outcome_p) = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            m.process_incoming_tunnel_data(
                &ctx,
                &netdb,
                last_hop,
                TunnelDataMsg::new(in_tid, partial_cell),
            ),
        )
        .await
        .expect("partial fragment must not touch TunnelManager::inner");
        assert!(handled_p && outcome_p.messages.is_empty());
        assert!(
            held_inner.inbound_fragment_budget.0.used() > 0,
            "partial client fragment must be accounted in isolated inbound budget"
        );

        drop(held_inner);

        // Diagnostics and quality sync must reflect the runtime updates made
        // without the lock.
        let out_diag = m.outbound_diag().await;
        assert_eq!(out_diag[0].sent_msgs, 1);
        let in_diag = m.inbound_diag().await;
        assert_eq!(in_diag[0].received_msgs, 2);
        assert_eq!(in_diag[0].delivered_msgs, 2);
        assert!(
            m.quality_row(in_build)
                .await
                .map(|q| q.last_ok_ms > 0)
                .unwrap_or(false),
            "inbound liveness stamp must propagate to quality"
        );

        // Removing the inbound endpoint drops its budgeted assembler at once.
        {
            let mut g = m.inner.lock().await;
            assert!(g.remove_inbound(in_tid).is_some());
            assert_eq!(
                g.inbound_fragment_budget.0.used(),
                0,
                "removing inbound endpoint must release its fragment budget"
            );
        }
    }

    /// `ForwardQueue::drain` keeps an active peer's drain task alive across brief
    /// idle gaps, reusing one task rather than spawning a new one per cell, while
    /// strictly capping the number of idle tasks parked at once across the router.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn stage8_forward_queue_keepalive_reuses_drain_and_enforces_idle_cap() {
        let ctx = build_test_ctx();
        let peer_hot = [0xE1u8; 32];
        let (tx_hot, mut rx_hot) = tokio::sync::mpsc::channel(32);
        ctx.register_session(peer_hot, tx_hot).await;

        let fq = Arc::new(ForwardQueue::with_idle_policy(
            std::time::Duration::from_millis(400),
            2,
        ));
        let transit = Arc::new(ShardedTransit::default());
        let dial_queued = Arc::new(AtomicU64::new(0));
        let send_failed = Arc::new(AtomicU64::new(0));
        let obep = Arc::new(ObepMissBook::default());
        let sink = fq.sink(&ctx, &transit, &dial_queued, &send_failed, &obep);

        // First, five cells are sent to the same peer with 20 ms idle gaps
        // between them, and the keep-alive must reuse the very same drain task,
        // so `drain_spawns == 1`.
        for seq in 0..5u8 {
            assert_eq!(
                fq.enqueue(
                    Arc::clone(&sink),
                    peer_hot,
                    I2npOutbound::Auto(I2npMessage {
                        msg_type: I2npMessageType::TunnelData,
                        payload: vec![seq; 32],
                    }),
                    ForwardRole::Endpoint,
                    0,
                    0,
                ),
                ForwardOutcome::Queued
            );
            let received = tokio::time::timeout(
                std::time::Duration::from_secs(1),
                rx_hot.recv(),
            )
            .await
            .expect("cell forwarded promptly")
            .expect("channel open");
            assert!(matches!(received, I2npOutbound::Auto(_)));
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        }
        assert_eq!(
            fq.drain_spawns.load(Ordering::Relaxed),
            1,
            "idle keep-alive must reuse one drain task across brief gaps"
        );

        // Second, cells are sent to six distinct peers, and the hard idle cap
        // of 2 must bound the parked idle drains however many distinct hops
        // were active.
        let mut rxs = Vec::new();
        for i in 0..6u8 {
            let p = [0xF0 + i; 32];
            let (tx, rx) = tokio::sync::mpsc::channel(8);
            ctx.register_session(p, tx).await;
            rxs.push(rx);
            assert_eq!(
                fq.enqueue(
                    Arc::clone(&sink),
                    p,
                    I2npOutbound::Auto(I2npMessage {
                        msg_type: I2npMessageType::TunnelData,
                        payload: vec![i; 32],
                    }),
                    ForwardRole::Endpoint,
                    0,
                    0,
                ),
                ForwardOutcome::Queued
            );
        }
        for mut rx in rxs {
            tokio::time::timeout(std::time::Duration::from_secs(1), rx.recv())
                .await
                .expect("peer cell forwarded")
                .expect("open");
        }
        tokio::time::sleep(std::time::Duration::from_millis(30)).await;
        assert!(
            fq.idle_drains.load(Ordering::Acquire) <= 2,
            "idle drains must never exceed hard cap (got {})",
            fq.idle_drains.load(Ordering::Acquire)
        );
    }

    /// Normal retirement disarms `DrainFlag` under the shard lock, and an armed
    /// guard belonging to a cancelled older task checks `Arc<Notify>` ownership
    /// identity before it touches `draining`, so that a peer never ends up with two
    /// concurrent drains or a clobbered entry.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test(flavor = "current_thread")]
    async fn stage95_drain_retirement_and_cancel_preserve_single_owner() {
        let ctx = build_test_ctx();
        let peer = [0x95u8; 32];
        let fq = Arc::new(ForwardQueue::default());
        let sink = fq.sink(
            &ctx,
            &Arc::new(ShardedTransit::default()),
            &Arc::new(AtomicU64::new(0)),
            &Arc::new(AtomicU64::new(0)),
            &Arc::new(ObepMissBook::default()),
        );

        // First, on the normal exit path the flag is disarmed under the same
        // shard lock that clears `draining`, and a concurrent `enqueue` then
        // spawns a successor before `retiring` drops, so the total number of
        // spawns must stay at 1.
        let old_notify = {
            let mut g = fq.shard(&peer).lock().unwrap();
            let (n, spawned) = g.acquire_drain(peer);
            assert!(spawned);
            n
        };
        let mut retiring = DrainFlag {
            queue: fq.clone(),
            sink: sink.clone(),
            peer,
            notify: Arc::clone(&old_notify),
            disarmed: false,
        };
        {
            let mut g = fq.shard(&peer).lock().unwrap();
            g.draining.remove(&peer);
            retiring.disarmed = true;
        }
        assert_eq!(
            fq.enqueue(sink.clone(), peer, sink_filler(), ForwardRole::Endpoint, 0, 0),
            ForwardOutcome::Queued
        );
        assert_eq!(fq.drain_spawns.load(Ordering::Relaxed), 1);
        drop(retiring);
        assert_eq!(
            fq.drain_spawns.load(Ordering::Relaxed),
            1,
            "disarmed guard must never spawn a duplicate drain"
        );

        // Second, an armed guard whose `Arc<Notify>` is no longer the current
        // owner must neither spawn a duplicate drain nor remove the successor's
        // entry.
        let stale_armed = DrainFlag {
            queue: fq.clone(),
            sink,
            peer,
            notify: old_notify,
            disarmed: false,
        };
        drop(stale_armed);
        assert_eq!(
            fq.drain_spawns.load(Ordering::Relaxed),
            1,
            "non-owner armed guard must not spawn a duplicate drain"
        );
        assert!(
            fq.shard(&peer).lock().unwrap().draining.contains_key(&peer),
            "non-owner armed guard must not remove successor's draining entry"
        );
    }

    /// A transit `BuildRelay` moving from `ForwardQueue` into the dial-on-demand
    /// queue preserves its original I2NP `exp`, and is counted under `dial_queued`
    /// rather than `forwarded`, so an expired message is never handed to a session
    /// registered after `exp`.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn stage95_transit_dial_queue_and_flush_never_extend_i2np_exp() {
        let ctx = build_test_ctx();
        let peer = [0x96u8; 32];
        let fq = Arc::new(ForwardQueue::default());
        let sink = fq.sink(
            &ctx,
            &Arc::new(ShardedTransit::default()),
            &Arc::new(AtomicU64::new(0)),
            &Arc::new(AtomicU64::new(0)),
            &Arc::new(ObepMissBook::default()),
        );
        let exp = now_ms() + 250;
        let msg = I2npOutbound::Forced {
            msg: I2npMessage {
                msg_type: I2npMessageType::ShortTunnelBuild,
                payload: vec![0; 873],
            },
            msg_id: 123,
            exp,
        };
        assert_eq!(
            fq.enqueue(sink, peer, msg, ForwardRole::BuildRelay, 0, 0),
            ForwardOutcome::Queued
        );
        for _ in 0..30 {
            if ctx.transit_pending_count() == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        assert_eq!(ctx.transit_pending_count(), 1);
        let snap = fq.snapshot();
        assert_eq!(snap.dial_queued, 1, "dial-queued relay counted separately");
        assert_eq!(snap.forwarded, 0, "dial-queued relay must not inflate forwarded");

        // The test waits past the original `exp` and then registers the
        // session, so the expired relay must be dropped and never enter the
        // session channel.
        tokio::time::sleep(std::time::Duration::from_millis(300)).await;
        assert!(now_ms() > exp);
        let (tx, mut rx) = tokio::sync::mpsc::channel(32);
        ctx.register_session(peer, tx).await;
        assert!(
            rx.try_recv().is_err(),
            "expired transit relay must never be delivered after its I2NP exp"
        );
    }

    /// An in-flight outbound send failure belonging to an earlier tunnel generation
    /// must not charge `send_failed` or suspect state to a newer tunnel installed
    /// under the same `build_id`.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn stage95_inflight_send_failure_does_not_charge_rotated_successor() {
        let ctx = build_test_ctx();
        let peer = [0x97u8; 32];
        let mgr = TunnelManager::new();
        let (tx, rx) = tokio::sync::mpsc::channel(1);
        tx.try_send(sink_filler()).unwrap();
        ctx.register_session(peer, tx).await;
        for _ in 0..crate::context::PENDING_SEND_MAX_PER_PEER {
            assert!(ctx.queue_i2np(peer, sink_filler()));
        }
        mgr.inner.lock().await.install_outbound(mk_out_tunnel(7, peer));
        let rt = mgr.lookup_outbound_runtime(7, &TEST_POOL).unwrap();
        let send = mgr.send_outbound_regions(&ctx, peer, &rt, vec![vec![2; 10]]);
        tokio::pin!(send);
        tokio::select! {
            biased;
            _ = &mut send => panic!("expected send to wait on full channel"),
            _ = tokio::task::yield_now() => {}
        }
        {
            let mut g = mgr.inner.lock().await;
            g.remove_outbound(7);
            g.install_outbound(mk_out_tunnel(7, [0x98; 32]));
        }
        let newer = mgr.lookup_outbound_runtime(7, &TEST_POOL).unwrap();
        assert_ne!(newer.generation, rt.generation);
        drop(rx);
        assert!(send.await.is_err());
        assert_eq!(
            newer.send_failed.load(Ordering::Relaxed),
            0,
            "rotated successor must not inherit prior generation's send failure"
        );
        // A failure within the same generation still counts as usual.
        mgr.note_send_failure_for_generation(7, Some(newer.generation))
            .await;
        assert_eq!(newer.send_failed.load(Ordering::Relaxed), 1);
    }

    /// Regression: OBEP transit tunnels, those that serve as outbound
    /// endpoints, must update their `TransitCounters` when they decrypt and
    /// deliver cells, so that they appear in `/api/transit` and are not pruned
    /// prematurely after `TRANSIT_TUNNEL_INACTIVE_MS` (120 s).
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn obep_records_transit_counters_and_survives_inactive_prune() {
        const BLOCK: usize = i2p_crypto::tunnel_crypto::TUNNEL_DATA_BLOCK_SIZE;
        let ctx = build_test_ctx();
        let netdb = NetDb::new();
        let mgr = TunnelManager::new();
        let prev_hop = [0x51u8; 32];
        let active_tid = 0x5501u32;
        let idle_tid = 0x5502u32;

        assert!(mgr
            .register_transit(
                active_tid,
                Some(prev_hop),
                [0u8; 32],
                0,
                [0x11u8; 32],
                [0x22u8; 32],
                false,
                true, // This tunnel is an outbound endpoint (OBEP).
            )
            .await);
        assert!(mgr
            .register_transit(
                idle_tid,
                Some(prev_hop),
                [0u8; 32],
                0,
                [0x33u8; 32],
                [0x44u8; 32],
                false,
                true, // This outbound endpoint is the idle control.
            )
            .await);

        let mut cell = vec![0u8; BLOCK];
        cell[..4].copy_from_slice(&[0x10, 0x20, 0x30, 0x40]);
        let (handled, _local) = mgr
            .process_incoming_tunnel_data(&ctx, &netdb, prev_hop, TunnelDataMsg::new(active_tid, cell))
            .await;
        assert!(handled);

        // The active OBEP must show non-zero counters in the transit snapshot.
        let list = mgr.transit.snapshot();
        let active_info = list.iter().find(|t| t.tunnel_id == active_tid).expect("active OBEP");
        assert_eq!(active_info.messages, 1);
        assert_eq!(active_info.bytes, BLOCK as u64);

        // Pruning past `TRANSIT_TUNNEL_INACTIVE_MS` (120 s) yet before the
        // 660 s maximum age removes the idle OBEP while the active OBEP
        // survives.
        let future_mono = monotonic_ms() + TRANSIT_TUNNEL_INACTIVE_MS + 10_000;
        let pruned = mgr.transit.prune_expired(future_mono);
        assert_eq!(pruned, 1, "only the idle OBEP should be pruned at 130 s");
        let after = mgr.transit.snapshot();
        assert!(
            after.iter().any(|t| t.tunnel_id == active_tid),
            "active OBEP must survive inactive prune"
        );
        assert!(
            !after.iter().any(|t| t.tunnel_id == idle_tid),
            "idle OBEP should be pruned"
        );
    }

    /// Regression: `ForwardQueueSnapshot` breaks down `dropped_backlogged` by
    /// cause (`channel` or `probe`) and by transport and direction (`ntcp2_out`
    /// and its companions).
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn forward_queue_splits_backlogged_drops_by_cause_and_transport() {
        let ctx = build_test_ctx();
        let peer = [0x9Bu8; 32];
        let (tx, _rx) = tokio::sync::mpsc::channel(2);
        // Filling one of two slots gives 50 % channel occupancy, which triggers
        // `ChannelHalfFull`.
        tx.try_send(sink_filler()).unwrap();
        ctx.note_session(
            peer,
            crate::context::SessionMeta::new(crate::context::SessionTransport::Ntcp2, true),
        );
        ctx.register_session(peer, tx).await;

        let fq = Arc::new(ForwardQueue::default());
        let sink = Arc::new(ForwardSink {
            ctx: ctx.clone(),
            transit: Arc::new(ShardedTransit::default()),
            dial_queued: Arc::new(AtomicU64::new(0)),
            send_failed: Arc::new(AtomicU64::new(0)),
            netdb: std::sync::OnceLock::new(),
            obep: Arc::new(ObepMissBook::default()),
        });
        assert_eq!(
            fq.enqueue(sink, peer, sink_filler(), ForwardRole::Endpoint, 0, 0),
            ForwardOutcome::Queued
        );
        for _ in 0..50 {
            if fq.snapshot().dropped_backlogged >= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let snap = fq.snapshot();
        assert_eq!(snap.dropped_backlogged, 1);
        assert_eq!(snap.dropped_backlogged_channel, 1);
        assert_eq!(snap.dropped_backlogged_probe, 0);
        assert_eq!(snap.dropped_backlogged_ntcp2_out, 1);
        assert_eq!(snap.dropped_backlogged_ntcp2_in, 0);
        assert_eq!(snap.dropped_backlogged_ssu2, 0);
    }

    /// Regression: the detailed expiry, `refused_send` and dial-queue
    /// diagnostics are strictly opt-in, off by default with zero counter
    /// traffic, and when enabled they track the exact causes.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn transit_diagnostics_opt_in_tracks_expired_refused_and_dial_queue() {
        let _guard = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(0);
        crate::context::set_transit_diagnostics_enabled(false);

        let ctx = build_test_ctx();
        let transit = Arc::new(ShardedTransit::default());
        let tid = 0x7701u32;
        assert!(transit.insert(
            tid,
            TransitTunnel::new_with_prop168(
                None,
                [0xA2u8; 32],
                0x7702,
                [0x11u8; 32],
                [0x22u8; 32],
                false,
                false,
                transit.fragment_budget(),
                0,
                None,
            ),
        ));
        let gen = transit.get(tid).expect("registered transit hop").generation;

        let fq = Arc::new(ForwardQueue::default());
        let sink = Arc::new(ForwardSink {
            ctx: ctx.clone(),
            transit,
            dial_queued: Arc::new(AtomicU64::new(0)),
            send_failed: Arc::new(AtomicU64::new(0)),
            netdb: std::sync::OnceLock::new(),
            obep: Arc::new(ObepMissBook::default()),
        });

        // First, with diagnostics disabled by default, refused and expired
        // events do not increment the diagnostic counters.
        let peer_off = [0xA1u8; 32];
        assert_eq!(
            fq.enqueue(
                Arc::clone(&sink),
                peer_off,
                sink_filler(),
                ForwardRole::Participant,
                tid,
                gen
            ),
            ForwardOutcome::Queued
        );
        for _ in 0..50 {
            if fq.snapshot().refused_send >= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(fq.counters.diag.snapshot().refused_send_no_session_transit, 0);

        // Second, with diagnostics enabled, the test verifies the exact
        // `expired_at_enqueue`, `refused_send` and dial queue statistics.
        crate::context::set_transit_diagnostics_enabled(true);
        fq.counters.diag.reset();
        ctx.reset_transit_pending_stats();

        let peer_no_sess = [0xA2u8; 32];
        assert_eq!(
            fq.enqueue(
                Arc::clone(&sink),
                peer_no_sess,
                sink_filler(),
                ForwardRole::Participant,
                tid,
                gen
            ),
            ForwardOutcome::Queued
        );
        let peer_exp = [0xA3u8; 32];
        let already_expired = I2npOutbound::Forced {
            msg: I2npMessage {
                msg_type: I2npMessageType::TunnelData,
                payload: vec![1; 16],
            },
            msg_id: 77,
            exp: now_ms().saturating_sub(500),
        };
        assert_eq!(
            fq.enqueue(
                Arc::clone(&sink),
                peer_exp,
                already_expired,
                ForwardRole::Endpoint,
                0,
                0
            ),
            ForwardOutcome::Queued
        );
        let peer_dial = [0xA4u8; 32];
        assert_eq!(
            fq.enqueue(
                Arc::clone(&sink),
                peer_dial,
                sink_filler(),
                ForwardRole::BuildRelay,
                0,
                0
            ),
            ForwardOutcome::Queued
        );

        for _ in 0..80 {
            let d = fq.counters.diag.snapshot();
            if d.refused_send_no_session_transit >= 1
                && d.expired_at_enqueue >= 1
                && ctx.transit_pending_stats().queued >= 1
            {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        let d = fq.counters.diag.snapshot();
        assert_eq!(d.refused_send_no_session_transit, 1);
        assert_eq!(d.expired_at_enqueue, 1);
        assert_eq!(d.expired_role_endpoint, 1);

        // Registering a session for `peer_dial` flushes the queued message,
        // which is then counted in `flushed_sent`.
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        ctx.register_session(peer_dial, tx).await;
        assert!(rx.try_recv().is_ok());
        let tp = ctx.transit_pending_stats();
        assert_eq!(tp.queued, 1);
        assert_eq!(tp.flushed_sent, 1);
        assert_eq!(tp.pending_messages, 0);
    }

    /// Graceful shutdown must let the last remaining inbound endpoint of an
    /// active pool expire cleanly, without the usual newest-per-pool exemption,
    /// so that all tunnels drain to zero.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn prune_expired_with_shutdown_drains_last_inbound_endpoint() {
        let mgr = TunnelManager::new();
        let profiles = crate::profiles::PeerProfiles::default();
        let old_ms = now_ms().saturating_sub(700_000);
        {
            let mut g = mgr.inner.lock().await;
            let mut in_tun = mk_in_tunnel(9001, [0x44u8; 32], 9002);
            in_tun.created_ms = old_ms;
            install_fixture_inbound(&mut g, in_tun);
        }
        // In normal mode the newest endpoint of a live pool is kept even when
        // it has grown stale.
        let (_, _, pruned_normal) = mgr.prune_expired(10_000, 660_000, &profiles).await;
        assert_eq!(pruned_normal, 0);
        assert_eq!(mgr.remaining_tunnels_for_shutdown().await.2, 1);

        // During graceful shutdown the last inbound endpoint expires, and the
        // count falls to zero.
        let (_, _, pruned_shutdown) = mgr
            .prune_expired_with_shutdown(10_000, 660_000, &profiles, true)
            .await;
        assert_eq!(pruned_shutdown, 1);
        assert_eq!(mgr.remaining_tunnels_for_shutdown().await, (0, 0, 0, 0, 0));
    }

    /// ForwardQueue must refuse an `is_unreachable` peer before entering the
    /// transit dial queue (without incrementing `dial_queued`), while counting
    /// `demand_total` prior to the filter and still delivering if a live session
    /// exists.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn forward_queue_refuses_unreachable_peer_without_inflating_dial_queued() {
        let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::with_exact_mask(
            i2p_metrics::DiagGroup::Transit.bit(),
        );
        let ctx = build_test_ctx();
        let fq = Arc::new(ForwardQueue::default());
        let transit = Arc::new(ShardedTransit::default());
        let dial_queued = Arc::new(AtomicU64::new(0));
        let send_failed = Arc::new(AtomicU64::new(0));
        let obep = Arc::new(ObepMissBook::default());
        let sink = fq.sink(&ctx, &transit, &dial_queued, &send_failed, &obep);

        let peer = [0xB7u8; 32];
        ctx.profiles().set_unreachable(&peer, true).await;

        assert_eq!(
            fq.enqueue(
                Arc::clone(&sink),
                peer,
                sink_filler(),
                ForwardRole::BuildRelay,
                0,
                0,
            ),
            ForwardOutcome::Queued
        );

        for _ in 0..80 {
            if send_failed.load(Ordering::Relaxed) >= 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        }
        assert_eq!(dial_queued.load(Ordering::Relaxed), 0);
        assert_eq!(ctx.transit_pending_count(), 0);
        let d = fq.counters.diag.snapshot();
        assert_eq!(d.refused_send_peer_unreachable, 1);
        let tp = ctx.transit_pending_stats();
        assert_eq!(tp.demand_total, 1, "demand_total must count before unreachable filter");
        assert_eq!(tp.queued, 0);

        // If a live session exists for that same peer, the message is delivered normally.
        let (tx, mut rx) = tokio::sync::mpsc::channel(8);
        ctx.register_session(peer, tx).await;
        assert_eq!(
            fq.enqueue(
                Arc::clone(&sink),
                peer,
                sink_filler(),
                ForwardRole::BuildRelay,
                0,
                0,
            ),
            ForwardOutcome::Queued
        );
        let got = tokio::time::timeout(std::time::Duration::from_secs(2), rx.recv())
            .await
            .expect("delivered over live session");
        assert!(got.is_some());
    }

    /// Regression: `ShardedTransit::remove_if_generation` never removes a newer
    /// incarnation reusing the same `tunnel_id` and preserves its Proposal 168
    /// `reserved_bw_kbps`.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn remove_if_generation_preserves_reused_tunnel_id_and_prop168_bandwidth() {
        let transit = ShardedTransit::default();
        let tid = 0x9911u32;
        let t1 = TransitTunnel::new_with_prop168(
            None,
            [0x11u8; 32],
            0x9912,
            [0x21u8; 32],
            [0x31u8; 32],
            false,
            false,
            transit.fragment_budget(),
            50,
            None,
        );
        let gen1 = t1.generation;
        assert!(transit.insert(tid, t1));
        assert_eq!(transit.reserved_bw_kbps(), 50);

        // Remove gen1 and install gen2 with a different bandwidth reservation.
        assert!(transit.remove_if_generation(tid, gen1));
        assert_eq!(transit.reserved_bw_kbps(), 0);
        assert_eq!(transit.len(), 0);

        let t2 = TransitTunnel::new_with_prop168(
            None,
            [0x12u8; 32],
            0x9913,
            [0x22u8; 32],
            [0x32u8; 32],
            false,
            false,
            transit.fragment_budget(),
            80,
            None,
        );
        let gen2 = t2.generation;
        assert_ne!(gen1, gen2);
        assert!(transit.insert(tid, t2));
        assert_eq!(transit.reserved_bw_kbps(), 80);

        // A late rollback for gen1 must NOT remove gen2 or subtract its 80 KB/s.
        assert!(!transit.remove_if_generation(tid, gen1));
        assert_eq!(transit.len(), 1);
        assert_eq!(transit.reserved_bw_kbps(), 80);

        // Removing gen2 succeeds and frees 80 KB/s cleanly.
        assert!(transit.remove_if_generation(tid, gen2));
        assert_eq!(transit.len(), 0);
        assert_eq!(transit.reserved_bw_kbps(), 0);
    }

    /// `TunnelManager::reaper_tunnel_peers` pins local outbound first hops, local
    /// inbound last hops, and both sides of Proposal 168 bandwidth-reserved
    /// transit tunnels (`reserved_bw_kbps > 0`), while counting all active
    /// transit tunnel hops for `Utility / Cost` ranking.
    #[cfg(feature = "spec-tunnels")]
    #[tokio::test]
    async fn reaper_tunnel_peers_pins_local_hops_and_prop168_transit_and_counts_hops() {
        let mgr = TunnelManager::new();
        let local_out_hop = [0x10u8; 32];
        let local_in_last_hop = [0x20u8; 32];
        let prop168_prev = [0x31u8; 32];
        let prop168_next = [0x32u8; 32];
        let normal_prev = [0x41u8; 32];
        let normal_next = [0x42u8; 32];

        {
            let mut g = mgr.inner.lock().await;
            g.install_outbound(mk_out_tunnel(501, local_out_hop));
            let mut in_tun = mk_in_tunnel(502, [0x29u8; 32], 503);
            in_tun.hops = vec![HopMeta {
                tunnel_id: 503,
                next_tunnel_id: 502,
                peer_key: local_in_last_hop,
                layer_key: [0; 32],
                layer_iv_key: [0; 32],
                version: String::new(),
            }];
            install_fixture_inbound(&mut g, in_tun);
        }

        // Proposal 168 transit tunnel (`reserved_bw_kbps = 64`): both ends pinned + counted.
        let t_p168 = TransitTunnel::new_with_prop168(
            Some(prop168_prev),
            prop168_next,
            7001,
            [0x11; 32],
            [0x22; 32],
            false,
            false,
            mgr.transit.fragment_budget(),
            64,
            None,
        );
        assert!(mgr.transit.insert(7000, t_p168));

        // Regular transit tunnel (`reserved_bw_kbps = 0`): counted but NOT pinned.
        let t_norm = TransitTunnel::new_with_prop168(
            Some(normal_prev),
            normal_next,
            7003,
            [0x33; 32],
            [0x44; 32],
            false,
            false,
            mgr.transit.fragment_budget(),
            0,
            None,
        );
        assert!(mgr.transit.insert(7002, t_norm));

        let (pinned, counts) = mgr.reaper_tunnel_peers().await;
        assert!(pinned.contains(&local_out_hop));
        assert!(pinned.contains(&local_in_last_hop));
        assert!(pinned.contains(&prop168_prev));
        assert!(pinned.contains(&prop168_next));
        assert!(!pinned.contains(&normal_prev));
        assert!(!pinned.contains(&normal_next));

        assert_eq!(counts.get(&prop168_prev).copied(), Some(1));
        assert_eq!(counts.get(&prop168_next).copied(), Some(1));
        assert_eq!(counts.get(&normal_prev).copied(), Some(1));
        assert_eq!(counts.get(&normal_next).copied(), Some(1));
    }

    #[cfg(feature = "spec-tunnels")]
    #[test]
    fn sharded_transit_snapshot_top_returns_exact_top_n_and_aggregates() {
        let transit = ShardedTransit::default();
        // Insert 2 inactive tunnels (0 messages) and 6 active tunnels with 1..=6 messages.
        for i in 0u32..8 {
            let t = TransitTunnel::new_with_prop168(
                None,
                [i as u8 + 1; 32],
                8000 + i,
                [0x11; 32],
                [0x22; 32],
                false,
                false,
                transit.fragment_budget(),
                10,
                None,
            );
            if i >= 2 {
                for _ in 0..(i - 1) {
                    t.counters.record(1024);
                }
            }
            assert!(transit.insert(9000 + i, t));
        }

        let top3 = transit.snapshot_top(3);
        assert_eq!(top3.inactive, 2);
        assert_eq!(top3.total_active, 6);
        assert_eq!(top3.total_reserved_bw_kbps, 80);
        let msgs: Vec<u64> = top3.active_top.iter().map(|x| x.messages).collect();
        assert_eq!(msgs, vec![6, 5, 4]);
    }
}
