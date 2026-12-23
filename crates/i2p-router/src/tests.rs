#[allow(unused_imports)]
use super::*;

mod sec05_proxy_isolation_tests {
    use super::*;

    /// HTTP and SOCKS proxies receive independent ephemeral destinations
    /// (`publish_leaseset = false`) and isolated tunnel pools, so browser traffic
    /// and SOCKS TCP or UDP applications never share a `FROM` identity.
    #[tokio::test]
    async fn sec05_http_and_socks_proxies_get_isolated_destinations_and_pools() {
        let registry = dest::DestinationRegistry::new();
        let http = register_ephemeral_proxy_destination(&registry, "http-proxy", false);
        let socks = register_ephemeral_proxy_destination(&registry, "socks-proxy", true);

        assert_ne!(
            http.hash(),
            socks.hash(),
            "proxies must not share a destination hash"
        );
        assert!(http.datagram.is_none());
        assert!(socks.datagram.is_some());

        let http_entry = registry.get(&http.hash()).expect("http-proxy registered");
        let socks_entry = registry.get(&socks.hash()).expect("socks-proxy registered");
        assert_eq!(http_entry.name.as_deref(), Some("http-proxy"));
        assert_eq!(socks_entry.name.as_deref(), Some("socks-proxy"));
        assert!(!http_entry.publish_leaseset);
        assert!(!socks_entry.publish_leaseset);

        let pools = TunnelPoolManager::default();
        let cfg = TunnelPoolConfig::default();
        let http_pool = pools.ensure_destination_pool(http.hash(), cfg.clone()).await;
        let socks_pool = pools.ensure_destination_pool(socks.hash(), cfg).await;
        assert_ne!(http_pool.pool_id(), socks_pool.pool_id());
        assert_ne!(http_pool.id(), socks_pool.id());
    }

    /// An idle ephemeral proxy destination rotates its identity, ratchet keys,
    /// registry entry and isolated tunnel pool in place, leaving active proxies
    /// untouched.
    #[tokio::test]
    async fn sec05_idle_proxy_destination_rotates_identity_and_pool_when_idle() {
        let registry = dest::DestinationRegistry::new();
        let http = register_ephemeral_proxy_destination(&registry, "http-proxy", false);
        let old_hash = http.hash();

        let pools = TunnelPoolManager::default();
        let tunnels = TunnelManager::new();
        let cfg = TunnelPoolConfig::default();
        pools.ensure_destination_pool(old_hash, cfg.clone()).await;

        // An unused identity that has never carried traffic must not churn, even when
        // `min_idle = 0`.
        assert!(
            rotate_idle_proxy_destination(
                &http,
                &registry,
                &pools,
                &tunnels,
                cfg.clone(),
                0,
            )
            .await
            .is_none(),
            "unused proxy identity must not rotate"
        );
        assert_eq!(http.hash(), old_hash);

        // Marking traffic on the pool still leaves it below the 30-minute threshold,
        // so no rotation occurs.
        pools.touch_activity(&old_hash).await;
        assert!(
            rotate_idle_proxy_destination(
                &http,
                &registry,
                &pools,
                &tunnels,
                cfg.clone(),
                DEFAULT_PROXY_IDLE_ROTATE_MS,
            )
            .await
            .is_none()
        );
        assert_eq!(http.hash(), old_hash);

        // Once the idle threshold has elapsed with no open streams, the pool
        // rotates.
        let rotated = rotate_idle_proxy_destination(&http, &registry, &pools, &tunnels, cfg.clone(), 0)
            .await
            .expect("idle proxy must rotate");
        assert_eq!(rotated.0, old_hash);
        assert_ne!(rotated.1, old_hash);
        assert_eq!(http.hash(), rotated.1);
        assert_eq!(*http.ctx.lock().await.ident_hash(), rotated.1);
        assert!(registry.get(&old_hash).is_none(), "old hash removed");
        assert!(registry.get(&rotated.1).is_some(), "new hash registered");
        assert!(pools.pool_of(&old_hash).await.is_none(), "old pool removed");
        let new_pool = pools.pool_of(&rotated.1).await.expect("new pool created");
        assert!(
            new_pool.in_standby(),
            "freshly rotated idle proxy pool must stay in standby"
        );
        assert!(
            rotate_idle_proxy_destination(&http, &registry, &pools, &tunnels, cfg, 0)
                .await
                .is_none(),
            "freshly rotated unused identity must not rotate again before carrying traffic"
        );

        // An active SOCKS5 UDP ASSOCIATE receiver must block idle rotation until the
        // association closes.
        let socks = register_ephemeral_proxy_destination(&registry, "socks-proxy", true);
        let socks_hash = socks.hash();
        let cfg2 = TunnelPoolConfig::default();
        pools.ensure_destination_pool(socks_hash, cfg2.clone()).await;
        pools.touch_activity(&socks_hash).await;
        let dg = socks.datagram.as_ref().expect("socks datagram service");
        dg.lock()
            .await
            .set_receiver(40_000, std::sync::Arc::new(|_| {}));
        assert!(
            rotate_idle_proxy_destination(&socks, &registry, &pools, &tunnels, cfg2.clone(), 0)
                .await
                .is_none(),
            "active SOCKS5 UDP receiver must prevent idle proxy rotation"
        );
        dg.lock().await.remove_receiver(40_000);
        assert!(
            rotate_idle_proxy_destination(&socks, &registry, &pools, &tunnels, cfg2, 0)
                .await
                .is_some(),
            "idle SOCKS proxy rotates once UDP association closes"
        );
    }
}

mod session_reaper_tests {
    use super::{select_reap_candidates, SESSION_REAP_FRESH_GUARD_SECS};

    /// The cap must hold even on a busy router. The previous rule stopped at the
    /// first session quieter than 10 min, so on a busy floodfill, where every peer
    /// has recent traffic, it reaped nothing and the pool reached 2 027 sessions
    /// against a `session_max` of 900 during the soak of 2026-11-29.
    #[test]
    fn reaper_evicts_quietest_even_when_no_session_is_fully_idle() {
        let now = 10_000u64;
        let p = |b: u8, last: u64| ([b; 32], last);
        // Every peer saw traffic within the last few minutes, so nothing is idle, yet
        // the pool is over the cap and must be trimmed.
        let ranked = vec![
            p(1, now - 300),
            p(2, now - 200),
            p(3, now - 120),
            p(4, now - 60),
        ];
        let picked = select_reap_candidates(&ranked, now, SESSION_REAP_FRESH_GUARD_SECS, 3);
        assert_eq!(
            picked,
            vec![[1u8; 32], [2u8; 32], [3u8; 32]],
            "the three quietest are evicted; the most recent one is kept"
        );
    }

    /// A session used right now is never closed, because reaping it forces a
    /// re-dial.
    #[test]
    fn reaper_skips_sessions_in_use() {
        let now = 10_000u64;
        let p = |b: u8, last: u64| ([b; 32], last);
        let ranked = vec![
            p(1, now - 2),   // A session used 2 s ago is kept.
            p(2, now - 400), // This session is the quietest usable candidate.
            p(3, 0),         // This session never carried traffic and so becomes a candidate.
        ];
        let picked = select_reap_candidates(&ranked, now, SESSION_REAP_FRESH_GUARD_SECS, 10);
        assert_eq!(picked, vec![[2u8; 32], [3u8; 32]]);
    }

    #[test]
    fn reaper_respects_batch_limit() {
        let now = 10_000u64;
        let ranked: Vec<([u8; 32], u64)> =
            (1u8..=10).map(|b| ([b; 32], now - 2000)).collect();
        let picked = select_reap_candidates(&ranked, now, SESSION_REAP_FRESH_GUARD_SECS, 3);
        assert_eq!(picked.len(), 3);
    }

    #[test]
    fn reap_batch_size_scales_proportionally_for_large_overshoots() {
        assert_eq!(super::reap_batch_size(0), 0);
        assert_eq!(super::reap_batch_size(10), 10);
        assert_eq!(super::reap_batch_size(100), 24);
        assert_eq!(super::reap_batch_size(240), 24);
        assert_eq!(super::reap_batch_size(1000), 100);
        assert_eq!(super::reap_batch_size(5000), 256);
    }
}

mod process_memory_tests {
    use super::process_memory;

    /// Every platform the router runs on must report a real RSS value. A `None`
    /// here is exactly the bug, for Linux servers showed `rss_mb: null` and memory
    /// growth became invisible. FreeBSD appears in the list because `procfs` is
    /// absent there by default.
    #[test]
    fn test_process_memory_returns_value_on_current_platform() {
        let memory = process_memory();
        let rss = memory.rss.expect("RSS must be available on every supported platform");
        assert!(rss > 0, "a running process has a non-zero resident set");
        assert!(!memory.rss_source.is_empty());
        assert!(!memory.rss_native_unit.is_empty());
    }
}

mod heap_tests {
    use super::heap::{live_bytes, peak_bytes};
    use std::sync::atomic::{AtomicUsize, Ordering};

    /// The buffer is large enough that it dominates whatever else the test
    /// process happens to allocate between the two reads.
    const CHUNK: usize = 64 * 1024 * 1024;

    /// The high-water mark must cover a held buffer and must never move backwards
    /// once that buffer is freed. Replaced the unconditional `fetch_max` with a
    /// load-and-compare, which is correct only while the mark still rises when
    /// `LIVE` rises.
    #[test]
    fn test_heap_counters_track_live_and_peak() {
        let peak_before = peak_bytes();

        let buf = vec![0u8; CHUNK];
        let live_held = live_bytes();
        let peak_held = peak_bytes();
        assert!(
            live_held >= CHUNK,
            "LIVE {live_held} lost the held {CHUNK}-byte buffer"
        );
        assert!(peak_held >= live_held, "PEAK {peak_held} below LIVE {live_held}");
        assert!(
            peak_held >= peak_before,
            "PEAK {peak_held} went below its earlier {peak_before}"
        );

        drop(buf);
        let peak_after = peak_bytes();
        let live_after = live_bytes();
        assert!(
            peak_after >= peak_held,
            "PEAK {peak_after} dropped to {peak_held} after a free"
        );
        assert!(peak_after >= live_after, "PEAK {peak_after} below LIVE {live_after}");
    }

    /// Four threads allocate and free in parallel, and the invariant `peak >= live`
    /// must hold after they join even though every thread raced on `LIVE` and
    /// `PEAK`.
    #[test]
    fn test_heap_peak_covers_live_under_parallel_allocation() {
        let max_len = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for t in 0..4usize {
                let max_len = &max_len;
                scope.spawn(move || {
                    for i in 0..64usize {
                        let len = 64 * 1024 + t * 4096 + i * 1024;
                        let buf = vec![(i & 0xff) as u8; len];
                        // The count is exact while the buffer is held, whatever the other threads are
                        // doing.
                        let live = live_bytes();
                        let peak = peak_bytes();
                        assert!(
                            live >= len,
                            "thread {t}: LIVE {live} lost its {len}-byte buffer"
                        );
                        assert!(peak >= len, "thread {t}: PEAK {peak} below {len}");
                        max_len.fetch_max(len, Ordering::Relaxed);
                        assert_eq!(buf.len(), len);
                    }
                });
            }
        });

        let live = live_bytes();
        let peak = peak_bytes();
        let high_water = max_len.load(Ordering::Relaxed);
        assert!(peak >= live, "PEAK {peak} fell below LIVE {live}");
        assert!(
            peak >= high_water,
            "PEAK {peak} lost the {high_water}-byte high-water mark"
        );
    }
}

mod netdb_gc_tests {
    use super::netdb_expiration_timeout_secs;
    use super::note_netdb_refresh_attempt;
    use super::refresh_gave_up;
    use super::refresh_recently_requested;
    use super::time_reseed_applies;
    use super::NETDB_REFRESH_GRACE_MS;
    use super::NETDB_REFRESH_RETRY_MS;
    use super::{gc_unreachable_routers, NetDb, RouterContext};
    use i2p_core::identity::IdentityEx;
    use i2p_core::RouterInfo;
    use i2p_crypto::keys::RouterKeys;

    /// The startup summary must name the source of each address and the families
    /// a bind serves: `none (unknown)` is what tells an operator the router is
    /// firewalled rather than published.
    #[test]
    fn startup_summary_labels() {
        use super::{address_label, endpoint_label, families_label, local_addresses_label};
        use crate::external_ip::Source;
        assert_eq!(address_label(None, Source::Unknown), "none (unknown)");
        assert_eq!(
            address_label(Some("93.184.216.7".parse().unwrap()), Source::Upnp),
            "93.184.216.7 (upnp)"
        );
        assert_eq!(
            address_label(Some("2a01:620:19ed:da00::1".parse().unwrap()), Source::LocalInterface),
            "2a01:620:19ed:da00::1 (local-interface)"
        );
        assert_eq!(
            address_label(Some("93.184.216.7".parse().unwrap()), Source::Config),
            "93.184.216.7 (config)"
        );
        assert_eq!(families_label((true, true)), "v4+v6");
        assert_eq!(families_label((true, false)), "v4");
        assert_eq!(families_label((false, true)), "v6");
        assert_eq!(families_label((false, false)), "none");
        // A bare IPv6 literal must be bracketed, otherwise `:::2082` reads as a
        // malformed host and port pair.
        assert_eq!(endpoint_label("::", 2082), "[::]:2082");
        assert_eq!(endpoint_label("[::]", 2082), "[::]:2082");
        assert_eq!(endpoint_label("0.0.0.0", 2082), "0.0.0.0:2082");
        assert_eq!(endpoint_label("example.com", 2082), "example.com:2082");
        // The local-address line must never print a bare `v4=` or `v6=`.
        assert_eq!(local_addresses_label(&[], false), "none");
        let addrs: Vec<std::net::IpAddr> = ["192.168.13.2", "127.0.0.1", "::1", "2a01:620:19ed:da00::1"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        assert_eq!(local_addresses_label(&addrs, false), "127.0.0.1,192.168.13.2");
        assert_eq!(
            local_addresses_label(&addrs, true),
            "2a01:620:19ed:da00::1,::1"
        );
    }

    /// A bind host must be an address of this machine, while the address peers
    /// dial belongs in `external_ip`. Without this check the OS fails the bind with
    /// `WSAEADDRNOTAVAIL` (10049) midway through startup and the operator receives no
    /// hint about the right field.
    #[test]
    fn bind_hosts_must_be_local_addresses() {
        use super::validate_bind_hosts;
        let local: Vec<std::net::IpAddr> = ["192.168.13.2", "127.0.0.1", "::1"]
            .iter()
            .map(|s| s.parse().unwrap())
            .collect();
        let cfg = |ntcp: &str, ssu2: &str| {
            i2p_config::ConfigBuilder::default()
                .ntcp2_bind_host(ntcp)
                .ssu2_bind_host(ssu2)
                .build()
        };
        // Wildcards, hostnames resolved by the OS, and local literals pass.
        assert!(validate_bind_hosts(&cfg("0.0.0.0", "::"), &local).is_ok());
        assert!(validate_bind_hosts(&cfg("[::]", ""), &local).is_ok());
        assert!(validate_bind_hosts(&cfg("192.168.13.2", "127.0.0.1"), &local).is_ok());
        assert!(validate_bind_hosts(&cfg("example.com", ""), &local).is_ok());
        // A public address in either field is rejected, naming the field, the usable
        // local addresses and the way out.
        let err = validate_bind_hosts(&cfg("34.158.28.164", "::"), &local).unwrap_err();
        let chain = format!("{err:#}");
        assert!(chain.contains("ntcp2_bind_host=34.158.28.164"), "{chain}");
        assert!(chain.contains("192.168.13.2"), "{chain}");
        assert!(chain.contains("external_ip"), "{chain}");
        let err = validate_bind_hosts(&cfg("0.0.0.0", "34.158.28.164"), &local).unwrap_err();
        assert!(
            format!("{err:#}").contains("ssu2_bind_host=34.158.28.164"),
            "{err:#}"
        );
        // Enumeration is unavailable on this platform, so there is nothing to
        // check.
        assert!(validate_bind_hosts(&cfg("34.158.28.164", "34.158.28.164"), &[]).is_ok());
    }

    /// The refresh bookkeeping is process-wide because the router has one NetDB,
    /// and `gc_unreachable_routers` prunes it against its own table. Any GC test could
    /// therefore wipe a concurrent test's records, so the tests touching either side
    /// take this lock.
    async fn refresh_state_guard() -> tokio::sync::MutexGuard<'static, ()> {
        static LOCK: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());
        LOCK.lock().await
    }

    fn make_ctx() -> RouterContext {
        let keys = RouterKeys::generate();
        let (pk, sk) = keys.router_identity();
        let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
        let config = i2p_config::ConfigBuilder::default().build();
        RouterContext::new(identity, keys, config)
    }

    fn gc_ri(version: &str, ts: u64) -> RouterInfo {
        gc_ri_with(&RouterKeys::generate(), version, ts)
    }

    fn gc_ri_with(keys: &RouterKeys, version: &str, ts: u64) -> RouterInfo {
        let (pk, sk) = keys.router_identity();
        let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
        let mut ri = RouterInfo::with_ssu2(
            identity,
            "10.0.0.1".into(),
            12345,
            i2p_core::i2p_base64::encode([5u8; 32]),
            i2p_core::i2p_base64::encode([6u8; 32]),
            String::new(),
        );
        ri.properties.insert("netId".into(), "2".into());
        ri.properties
            .insert("router.version".into(), version.into());
        ri.properties.insert("caps".into(), "L".into());
        ri.timestamp = ts;
        crate::test_support::sign(&mut ri, &keys.ed25519_signing);
        ri
    }

    /// Reachability rules for expired RouterInfos: old-version low-bandwidth
    /// RouterInfos and profile-unreachable peers are **marked unreachable**, not
    /// removed. The entry has to remain so it can still answer next-hop lookups for
    /// tunnel builds and forward `TunnelData` cells, as
    /// `gc_keeps_aged_routers_for_next_hop_resolution` verifies.
    #[tokio::test]
    async fn gc_marks_unreachable_routers() {
        let _guard = refresh_state_guard().await;
        let ctx = make_ctx();
        let netdb = NetDb::new();
        let now = i2p_i2np::msg::now_ms();
        for _ in 0..94 {
            netdb.insert(crate::test_support::seal(gc_ri("0.9.67", now - 60_000))).await;
        }
        // A future-timestamped RouterInfo cannot even be inserted, since the NetDB
        // store rejects it; the GC check remains a safety net for loaded databases.
        let old_version = gc_ri("0.9.20", now - 60_000); // This RouterInfo is old and advertises low bandwidth.
        let old_version_pk = *old_version.identity.ident_hash();
        netdb.insert(crate::test_support::seal(old_version)).await;

        let bad = gc_ri("0.9.67", now - 60_000);
        let bad_hash = *bad.identity.ident_hash();
        let bad_pk = bad_hash;
        netdb.insert(crate::test_support::seal(bad)).await;
        ctx.profiles().set_unreachable(&bad_pk, true).await;

        assert_eq!(netdb.count().await, 96);
        let removed = gc_unreachable_routers(&ctx, &netdb, 3600, false).await;
        assert_eq!(removed, 0, "no rule below the 27 h hard expiry deletes");
        assert_eq!(netdb.count().await, 96);
        assert!(
            netdb.get(&bad_hash).await.is_some(),
            "a profile-unreachable RI must keep answering next-hop lookups"
        );
        assert!(ctx.profiles().is_unreachable(&bad_pk).await);
        assert!(
            ctx.profiles().is_unreachable(&old_version_pk).await,
            "an old-version low-bandwidth RI is marked, not deleted"
        );
    }

    /// The `live94` run, after 73 h on a floodfill, showed that the 1 h expiration
    /// timeout used to delete the entry, so transit builds naming that router as their
    /// next hop were dropped (`next hop unknown` at 2 250 per hour and `next router
    /// not in NetDB` at 43 611) even though the peer was live. The reference rule only
    /// marks it unreachable; here the entry is kept until the 27 h maximum
    /// expiration.
    #[tokio::test]
    async fn gc_keeps_aged_routers_for_next_hop_resolution() {
        let _guard = refresh_state_guard().await;
        let ctx = make_ctx();
        let netdb = NetDb::new();
        let now = i2p_i2np::msg::now_ms();
        for _ in 0..94 {
            netdb.insert(crate::test_support::seal(gc_ri("0.9.67", now - 60_000))).await;
        }
        // Aged past the 1 h timeout while offline, the entry is kept.
        let old = gc_ri("0.9.67", now - 2 * 3600 * 1000);
        let old_hash = *old.identity.ident_hash();
        netdb.insert(crate::test_support::seal(old)).await;
        // Aged and connected, the entry is kept as well.
        let connected = gc_ri("0.9.67", now - 2 * 3600 * 1000);
        let connected_hash = *connected.identity.ident_hash();
        let connected_pk = connected_hash;
        netdb.insert(crate::test_support::seal(connected)).await;
        let (tx, _rx) = tokio::sync::mpsc::channel::<i2p_transport_ntcp2::I2npOutbound>(1);
        ctx.register_session(connected_pk, tx).await;

        assert_eq!(netdb.count().await, 96);
        let removed = gc_unreachable_routers(&ctx, &netdb, 3600, false).await;
        assert_eq!(removed, 0, "the 1 h timeout alone is not a deletion gate");
        assert!(
            netdb.get(&old_hash).await.is_some(),
            "aged RI must keep answering next-hop lookups"
        );
        assert!(
            netdb.get(&connected_hash).await.is_some(),
            "connected peer's aged RI must be rescued"
        );
    }

    /// Reference parity for the working threshold: past it an entry is kept while
    /// the refresh task still has a chance to replace it, and deleted once
    /// re-fetching that exact copy has failed twice. That is how the reference
    /// behaviour gains a short threshold, 1 h on a floodfill, without the mass sweep
    /// observed on 2026-11-29, when 37 500 entries fell to 5 718 in a single pass.
    #[tokio::test]
    async fn gc_deletes_only_after_a_refresh_went_unanswered() {
        let _guard = refresh_state_guard().await;
        let ctx = make_ctx();
        let netdb = NetDb::new();
        let now = i2p_i2np::msg::now_ms();
        for _ in 0..94 {
            netdb.insert(crate::test_support::seal(gc_ri("0.9.67", now - 60_000))).await;
        }
        let aged = gc_ri("0.9.67", now - 2 * 3600 * 1000);
        let aged_hash = *aged.identity.ident_hash();
        let aged_ts = aged.timestamp;
        netdb.insert(crate::test_support::seal(aged)).await;

        // Never asked for yet, the entry is kept so a fresh start cannot delete
        // anything.
        assert_eq!(gc_unreachable_routers(&ctx, &netdb, 3600, false).await, 0);
        assert!(netdb.get(&aged_hash).await.is_some());

        // One attempt, even an old one, is not evidence, for the floodfill may simply
        // not have had the RouterInfo.
        note_netdb_refresh_attempt(&aged_hash, aged_ts, now - NETDB_REFRESH_GRACE_MS - 1, true);
        assert!(
            !refresh_gave_up(&aged_hash, aged_ts, now),
            "one unanswered request must not cost a live RouterInfo"
        );
        assert_eq!(gc_unreachable_routers(&ctx, &netdb, 3600, false).await, 0);
        assert!(netdb.get(&aged_hash).await.is_some());

        // A second attempt for the same copy, once the window opened by the first has
        // expired, proves the owner is gone.
        note_netdb_refresh_attempt(&aged_hash, aged_ts, now - 1, true);
        assert!(refresh_gave_up(&aged_hash, aged_ts, now));
        assert_eq!(gc_unreachable_routers(&ctx, &netdb, 3600, false).await, 1);
        assert!(netdb.get(&aged_hash).await.is_none());
    }

    /// The counterpart: a refresh returning a newer copy resets the age, so the
    /// entry survives even though a request for the old copy is on record and its
    /// grace has expired.
    #[tokio::test]
    async fn gc_keeps_a_router_whose_refresh_returned_a_newer_copy() {
        let _guard = refresh_state_guard().await;
        let ctx = make_ctx();
        let netdb = NetDb::new();
        let now = i2p_i2np::msg::now_ms();
        for _ in 0..94 {
            netdb.insert(crate::test_support::seal(gc_ri("0.9.67", now - 60_000))).await;
        }
        let keys = RouterKeys::generate();
        let mut ri = gc_ri_with(&keys, "0.9.67", now - 2 * 3600 * 1000);
        let hash = *ri.identity.ident_hash();
        let old_ts = ri.timestamp;
        netdb.insert(crate::test_support::seal(ri.clone())).await;
        note_netdb_refresh_attempt(&hash, old_ts, now - NETDB_REFRESH_GRACE_MS - 1, true);
        note_netdb_refresh_attempt(&hash, old_ts, now - NETDB_REFRESH_GRACE_MS - 1, true);

        // The floodfill answers with the same identity and a fresh timestamp.
        ri.timestamp = now - 60_000;
        crate::test_support::sign(&mut ri, &keys.ed25519_signing);
        netdb.insert(crate::test_support::seal(ri)).await;

        assert_eq!(gc_unreachable_routers(&ctx, &netdb, 3600, false).await, 0);
        assert!(netdb.get(&hash).await.is_some());
    }

    /// The unconditional age gate deletes entries at the 27 h maximum expiration.
    #[tokio::test]
    async fn gc_removes_routers_past_maximum_expiration() {
        let _guard = refresh_state_guard().await;
        let ctx = make_ctx();
        let netdb = NetDb::new();
        let now = i2p_i2np::msg::now_ms();
        for _ in 0..94 {
            netdb.insert(crate::test_support::seal(gc_ri("0.9.67", now - 60_000))).await;
        }
        let ancient = gc_ri("0.9.67", now - 28 * 3600 * 1000);
        let ancient_hash = *ancient.identity.ident_hash();
        netdb.insert(crate::test_support::seal(ancient)).await;

        assert_eq!(netdb.count().await, 95);
        let removed = gc_unreachable_routers(&ctx, &netdb, 3600, false).await;
        assert_eq!(removed, 1, "past the 27 h maximum expiration");
        assert!(netdb.get(&ancient_hash).await.is_none());
    }

    #[test]
    fn expiration_timeout_formula_matches_i2pd() {
        // No checks run while the NetDB remains small, at 90 routers or fewer.
        assert_eq!(netdb_expiration_timeout_secs(50, 999_999, false), None);
        assert_eq!(netdb_expiration_timeout_secs(90, 999_999, false), None);
        // No checks run during the first 10 minutes of uptime either.
        assert_eq!(netdb_expiration_timeout_secs(1000, 60, false), None);
        assert_eq!(netdb_expiration_timeout_secs(1000, 600, false), None);

        // During warm-up, after 10 minutes and at most 1 h, the maximum timeout
        // applies regardless of kind.
        assert_eq!(
            netdb_expiration_timeout_secs(1000, 1200, false),
            Some(27 * 3600)
        );
        assert_eq!(
            netdb_expiration_timeout_secs(1000, 1200, true),
            Some(27 * 3600)
        );

        // After 1 h, floodfills keep their entries for 1 h.
        assert_eq!(netdb_expiration_timeout_secs(1000, 4000, true), Some(3600));

        // Regular routers use 5400 + 91800 * 90 / total.
        assert_eq!(
            netdb_expiration_timeout_secs(91, 4000, false),
            Some(5400 + 91800 * 90 / 91)
        );
        assert_eq!(
            netdb_expiration_timeout_secs(900, 4000, false),
            Some(5400 + 91800 * 90 / 900)
        );
        assert_eq!(
            netdb_expiration_timeout_secs(100_000, 4000, false),
            Some(5400 + 91800 * 90 / 100_000)
        );
    }

    /// The deletion gate is per copy: a request for an older timestamp must not
    /// condemn a newer one that arrived in the meantime.
    #[tokio::test]
    async fn refresh_grace_is_tracked_per_copy() {
        let _guard = refresh_state_guard().await;
        let hash = [0x5Au8; 32];
        let ts = 1_000u64;
        let now = 10_000_000u64;
        assert!(!refresh_gave_up(&hash, ts, now), "nothing requested yet");
        note_netdb_refresh_attempt(&hash, ts, now, true);
        assert!(
            !refresh_gave_up(&hash, ts, now),
            "inside the grace window the entry is still trusted"
        );
        assert!(
            !refresh_gave_up(&hash, ts, now + NETDB_REFRESH_GRACE_MS),
            "a single unanswered request is not enough"
        );
        note_netdb_refresh_attempt(&hash, ts, now + NETDB_REFRESH_RETRY_MS, true);
        assert!(
            refresh_gave_up(&hash, ts, now + NETDB_REFRESH_GRACE_MS),
            "a second miss against the same copy is"
        );
        assert!(
            !refresh_gave_up(&hash, ts + 1, now + NETDB_REFRESH_GRACE_MS),
            "a newer copy is a different question"
        );
    }

    /// The refresh task has no cursor and always reads the oldest entries.
    /// Without a retry clock it would keep asking for the same few forever and never
    /// reach the rest of the table, so the clock is what lets a cursor-less pass cover
    /// the whole table.
    #[tokio::test]
    async fn refresh_retry_clock_lets_the_pass_advance() {
        let _guard = refresh_state_guard().await;
        let hash = [0x6Bu8; 32];
        let now = 20_000_000u64;
        note_netdb_refresh_attempt(&hash, 1, now, true);
        assert!(
            refresh_recently_requested(&hash, now),
            "just asked: the pass must skip it and take the next candidate"
        );
        assert!(!refresh_gave_up(&hash, 1, now), "grace has not passed yet");
        assert!(
            !refresh_recently_requested(&hash, now + NETDB_REFRESH_RETRY_MS),
            "retry window over: ask again"
        );
        assert!(
            !refresh_gave_up(&hash, 1, now + NETDB_REFRESH_GRACE_MS),
            "one attempt is never enough"
        );
        note_netdb_refresh_attempt(&hash, 1, now + NETDB_REFRESH_RETRY_MS, true);
        assert!(
            refresh_gave_up(&hash, 1, now + NETDB_REFRESH_GRACE_MS),
            "two unanswered attempts, and the give-up clock runs from the first"
        );
        assert!(
            !refresh_gave_up(&hash, 2, now + NETDB_REFRESH_GRACE_MS),
            "a newer copy is a different question"
        );
        // A request the transport refused proves nothing.
        let unsent = [0x6Cu8; 32];
        for _ in 0..3 {
            note_netdb_refresh_attempt(&unsent, 1, now, false);
        }
        assert!(
            !refresh_gave_up(&unsent, 1, now + NETDB_REFRESH_GRACE_MS),
            "nothing was sent, so the entry was never really asked for"
        );
    }

    /// A start that loaded a healthy `netdb.dat` must not download a reseed bundle
    /// merely because this process has not reseeded yet. On 2026-11-26 the disk held
    /// 40 534 routers and 2 167 floodfills, and the log still opened with `reseed
    /// needed, starting...`.
    #[test]
    fn a_healthy_table_skips_the_start_up_reseed() {
        // Healthy means enough routers and enough floodfills.
        assert!(
            !time_reseed_applies(true, false, true),
            "never-reseeded must not fire while the loaded table is healthy"
        );
        // When unhealthy, the count and floodfill triggers fire on their own, and
        // the time trigger must not mask that by becoming the only reason.
        assert!(time_reseed_applies(true, false, false));
        // After a process has reseeded, the hourly refresh resumes as before.
        assert!(time_reseed_applies(true, true, true));
        // A refresh that is not due remains not due.
        assert!(!time_reseed_applies(false, true, true));
        assert!(!time_reseed_applies(false, false, false));
    }
}

mod builtin_destination_tests {
    use super::builtin_destination_files;

    /// The built-in `echo` destination, and with it a second 3-hop client tunnel
    /// pool plus its NetDB publication, exists only for the loopback streaming
    /// demo; with the demo off the router needs no `echo.keys.json` at all.
    #[test]
    fn echo_destination_exists_only_with_the_streaming_demo() {
        assert_eq!(
            builtin_destination_files(false),
            vec!["destination.keys.json"]
        );
        assert_eq!(
            builtin_destination_files(true),
            vec!["destination.keys.json", "echo.keys.json"]
        );
    }

    /// The demo flag stays off unless `I2P_ENABLE_STREAMING_DEMO` says otherwise,
    /// so the default router does not depend on `echo`.
    #[test]
    fn streaming_demo_is_off_by_default() {
        if std::env::var("I2P_ENABLE_STREAMING_DEMO").is_err() {
            assert!(!crate::streaming::streaming_demo_enabled());
        }
    }

    /// Event-driven `DestinationPeerSyncState` is O(0) when nothing changed,
    /// delivers public LS2s incrementally to new recipients, and strictly isolates
    /// `publish_leaseset == false` identities (Proposal 166 and
    /// `dontPublishLeaseSet`) from `els2_enabled == true` identities.
    #[tokio::test]
    async fn destination_peer_sync_is_incremental_and_isolates_private_destinations() {
        use super::{dest, DestinationPeerSyncState};
        use i2p_client::destination::DestinationContext;
        use i2p_core::destination::LocalDestination;
        use i2p_core::ls2::Lease2;
        use std::sync::Arc;
        use tokio::sync::Mutex;

        let now = dest::now_secs();
        let make_dest = |gw_byte: u8| {
            let local = LocalDestination::generate();
            let hash = *local.ident_hash();
            let mut ctx = DestinationContext::new(local);
            let lease = Lease2 {
                gateway: [gw_byte; 32],
                tunnel_id: 1000 + gw_byte as u32,
                end_secs: (now + 600) as u32,
            };
            ctx.update_our_live_leases(&[lease], now);
            let ls2 = ctx.publish_lease_set(now).unwrap().expect("published LS2");
            (hash, Arc::new(Mutex::new(ctx)), ls2)
        };

        let (pub_hash, pub_ctx, _pub_ls2) = make_dest(0x11);
        let (priv_hash, priv_ctx, priv_ls2) = make_dest(0x22);
        // Even when a non-publishing destination has an externally adopted
        // `published_ls2` through I2CP `dontPublishLeaseSet`, it must NEVER leak.
        priv_ctx.lock().await.adopt_external_leaseset(priv_ls2);
        let (rx1_hash, rx1_ctx, _) = make_dest(0x33);

        let reg = dest::DestinationRegistry::new();
        let mk_entry = |ctx: dest::SharedDestination, publish_leaseset: bool| {
            dest::HostedDestination {
                name: None,
                ctx,
                streaming: None,
                app: None,
                datagram: None,
                i2cp_out: None,
                publish_leaseset,
            }
        };
        reg.add(pub_hash, mk_entry(pub_ctx.clone(), true));
        reg.add(priv_hash, mk_entry(priv_ctx.clone(), false));
        reg.add(rx1_hash, mk_entry(rx1_ctx.clone(), false));

        // `public_contexts()` exposes only destinations with `publish_leaseset ==
        // true`.
        assert_eq!(reg.public_contexts().len(), 1);

        let mut state = DestinationPeerSyncState::default();
        // Nothing is distributed when `els2_enabled == true`.
        assert_eq!(state.sync_once(&reg, true, now).await, 0);
        assert!(rx1_ctx.lock().await.remote_leaseset(&pub_hash).is_none());

        // The first public sync delivers `pub_hash` to `priv_hash` and `rx1_hash` as
        // 2 updates, and NEVER delivers `priv_hash` anywhere.
        assert_eq!(state.sync_once(&reg, false, now).await, 2);
        assert!(rx1_ctx.lock().await.remote_leaseset(&pub_hash).is_some());
        assert!(priv_ctx.lock().await.remote_leaseset(&pub_hash).is_some());
        assert!(rx1_ctx.lock().await.remote_leaseset(&priv_hash).is_none());
        assert!(pub_ctx.lock().await.remote_leaseset(&priv_hash).is_none());

        // A steady-state repeat with no changes does zero work.
        assert_eq!(state.sync_once(&reg, false, now).await, 0);

        // Adding a new recipient delivers only to that recipient as 1 update.
        let (rx2_hash, rx2_ctx, _) = make_dest(0x44);
        reg.add(rx2_hash, mk_entry(rx2_ctx.clone(), false));
        assert_eq!(state.sync_once(&reg, false, now).await, 1);
        assert!(rx2_ctx.lock().await.remote_leaseset(&pub_hash).is_some());
        assert!(rx2_ctx.lock().await.remote_leaseset(&priv_hash).is_none());
        assert_eq!(state.sync_once(&reg, false, now).await, 0);
    }
}

mod inbound_logger_tests {
    use super::{spawn_inbound_logger, JoinSet, RouterContext};
    use i2p_i2np::msg::{I2npMessage, I2npMessageType};

    fn make_ctx() -> RouterContext {
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pk, sk) = keys.router_identity();
        let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pk, &sk);
        let config = i2p_config::ConfigBuilder::default().build();
        RouterContext::new(identity, keys, config)
    }

    /// The inbound logger used to end on the first `Lagged` event: once the
    /// broadcast ring overflowed, every later inbound message went unlogged for the
    /// rest of the run. On this single-threaded runtime the logger cannot drain
    /// while messages are delivered, so the ring overflows for certain, and the
    /// task must still be alive afterwards.
    #[tokio::test(flavor = "current_thread")]
    async fn the_inbound_logger_survives_a_lagged_broadcast() {
        let ctx = make_ctx();
        let mut tasks = JoinSet::new();
        spawn_inbound_logger(&mut tasks, &ctx);

        // The 1100 messages exceed the 1024-slot ring and arrive without a yield in
        // between, so the logger lags.
        let msg = I2npMessage {
            msg_type: I2npMessageType::DeliveryStatus,
            payload: vec![0u8; 8],
        };
        let exp = i2p_i2np::msg::now_ms() + 60_000;
        for id in 1..=1100u32 {
            ctx.deliver_inbound([0x11u8; 32], id, exp, &msg);
        }
        for _ in 0..8 {
            tokio::task::yield_now().await;
        }

        match tokio::time::timeout(std::time::Duration::from_millis(200), tasks.join_next()).await {
            Err(_) => {} // The logger is still waiting for the next message, which is correct.
            Ok(Some(res)) => panic!("the inbound logger ended after a lag: {res:?}"),
            Ok(None) => panic!("the inbound logger task disappeared"),
        }
        tasks.abort_all();
    }
}

/// SSU2 dial selection: a peer that publishes only a native IPv6 SSU2 address must
/// be dialable when the transport's socket can carry IPv6, and the usual address
/// and capability checks still apply.
mod ssu2_dial_selection_tests {
    use super::*;
    use i2p_core::identity::IdentityEx;
    use i2p_crypto::keys::RouterKeys;

    fn router_info_with_ssu2_host(host: &str, port: u16) -> RouterInfo {
        let keys = RouterKeys::generate();
        let (pk, sk) = keys.router_identity();
        let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
        RouterInfo::with_ssu2(
            identity,
            host.to_string(),
            port,
            i2p_core::i2p_base64::encode([0x11u8; 32]),
            i2p_core::i2p_base64::encode([0x22u8; 32]),
            String::new(),
        )
    }

    /// An IPv6-only peer is dialable exactly when the socket carries IPv6, and the
    /// IPv4 preference remains unchanged.
    #[test]
    fn an_ipv6_only_peer_is_dialable_when_the_socket_carries_ipv6() {
        let ri = router_info_with_ssu2_host("2001:db8::7", 29181);
        assert!(
            ri.ssu2_address(true).is_none(),
            "the fixture must be IPv6-only"
        );
        assert!(
            ssu2_dial_address_in(&ri, true).is_some(),
            "an IPv6-only peer must be offered to a dual-stack socket"
        );
        assert!(ssu2_dialable_in(&ri, true));
        assert!(
            ssu2_dial_address_in(&ri, false).is_none(),
            "an IPv4-only socket cannot reach it"
        );
        assert!(!ssu2_dialable_in(&ri, false));

        // A peer offering both families still gives IPv4 its preference.
        let mut dual = router_info_with_ssu2_host("2001:db8::7", 29181);
        dual.add_ssu2_address(
            "93.184.216.34".into(),
            29181,
            i2p_core::i2p_base64::encode([0x11u8; 32]),
            i2p_core::i2p_base64::encode([0x22u8; 32]),
            String::new(),
            &[],
        );
        let picked = ssu2_dial_address_in(&dual, true).expect("some address");
        assert_eq!(picked.host(), Some("93.184.216.34"));
    }

    /// The dialability checks still reject a candidate without a usable host, port
    /// or key material, for family selection does not weaken them.
    #[test]
    fn address_checks_still_apply_to_the_ipv6_candidate() {
        // With port 0, `port` is never published and the peer is not dialable.
        let no_port = router_info_with_ssu2_host("2001:db8::7", 0);
        assert!(!ssu2_dialable_in(&no_port, true));

        // A missing or invalid static key `s` is rejected.
        let mut bad_key = router_info_with_ssu2_host("2001:db8::7", 29181);
        for a in bad_key.addresses.iter_mut() {
            a.options.insert("s".into(), "not-base64".into());
        }
        assert!(!ssu2_dialable_in(&bad_key, true));

        // A missing intro key `i` is rejected.
        let mut no_intro = router_info_with_ssu2_host("2001:db8::7", 29181);
        for a in no_intro.addresses.iter_mut() {
            a.options.remove("i");
        }
        assert!(!ssu2_dialable_in(&no_intro, true));
    }

    fn ssu2_ri_with_unpublished_v4_and_published_v6(v6_first: bool) -> RouterInfo {
        let keys = RouterKeys::generate();
        let (pk, sk) = keys.router_identity();
        let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
        let s = i2p_core::i2p_base64::encode([0x11u8; 32]);
        let i = i2p_core::i2p_base64::encode([0x22u8; 32]);
        let mut ri = if v6_first {
            RouterInfo::with_ssu2(
                identity,
                "2001:db8::7".into(),
                29181,
                s.clone(),
                i.clone(),
                String::new(),
            )
        } else {
            RouterInfo::with_ssu2(identity, String::new(), 0, s.clone(), i.clone(), String::new())
        };
        if v6_first {
            ri.add_ssu2_address(String::new(), 0, s, i, String::new(), &[]);
        } else {
            ri.add_ssu2_address("2001:db8::7".into(), 29181, s, i, String::new(), &[]);
        }
        assert!(
            ri.addresses.iter().any(|a| {
                matches!(a.transport, i2p_core::router_info::Transport::SSU2)
                    && a.host().is_none()
                    && a.cost == 15
            }),
            "fixture must carry the unpublished IPv4 cost-15 record"
        );
        ri
    }

    fn ntcp2_ri_with_unpublished_v4_and_published_v6(v6_first: bool) -> RouterInfo {
        let keys = RouterKeys::generate();
        let (pk, sk) = keys.router_identity();
        let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
        let s = i2p_core::i2p_base64::encode([0x11u8; 32]);
        let iv = i2p_core::i2p_base64::encode([0x33u8; 16]);
        let mut ri = if v6_first {
            RouterInfo::with_ntcp2_version(
                identity,
                "2001:db8::7".into(),
                29181,
                s.clone(),
                iv.clone(),
                0,
            )
        } else {
            RouterInfo::with_ntcp2_version(identity, String::new(), 0, s.clone(), iv.clone(), 0)
        };
        if v6_first {
            ri.add_ntcp2_address_version(String::new(), 0, &s, &iv, 0);
        } else {
            ri.add_ntcp2_address_version("2001:db8::7".into(), 29181, &s, &iv, 0);
        }
        for a in ri.addresses.iter_mut() {
            if a.host().is_none() {
                a.cost = 15;
            }
        }
        ri
    }

    /// An unpublished IPv4 record must not shadow a later published IPv6 record in
    /// either transport, in either address order.
    #[test]
    fn unpublished_ipv4_entry_does_not_shadow_published_ipv6() {
        let expected: std::net::SocketAddr = "[2001:db8::7]:29181".parse().unwrap();
        for v6_first in [false, true] {
            let ssu2 = ssu2_ri_with_unpublished_v4_and_published_v6(v6_first);
            let plan = collect_dial_candidates(
                &ssu2,
                DialFamilyCaps {
                    ssu2_v4: true,
                    ssu2_v6: true,
                    ..Default::default()
                },
            );
            assert_eq!(
                plan.ssu2.len(),
                1,
                "only the published IPv6 SSU2 record is dialable"
            );
            assert_eq!(plan.ssu2[0].addr, expected);
            assert!(ssu2_dialable_in(&ssu2, true));

            let ntcp2 = ntcp2_ri_with_unpublished_v4_and_published_v6(v6_first);
            let plan = collect_dial_candidates(
                &ntcp2,
                DialFamilyCaps {
                    tcp_v4: true,
                    tcp_v6: true,
                    ..Default::default()
                },
            );
            assert_eq!(
                plan.ntcp2.len(),
                1,
                "only the published IPv6 NTCP2 record is dialable"
            );
            assert_eq!(plan.ntcp2[0].addr, expected);
            assert!(ntcp2_dialable(&ntcp2));
        }
    }

    /// An IPv4 SSU2 candidate is gated by the socket family, with
    /// `supports_family(false)` feeding `DialFamilyCaps::ssu2_v4`.
    #[test]
    fn ipv6_only_ssu2_socket_gate_rejects_ipv4_candidate() {
        let ri = router_info_with_ssu2_host("93.184.216.34", 29181);
        let allowed_v6_only = collect_dial_candidates(
            &ri,
            DialFamilyCaps {
                ssu2_v4: false,
                ssu2_v6: true,
                ..Default::default()
            },
        );
        assert!(
            allowed_v6_only.ssu2.is_empty(),
            "IPv6-only SSU2 socket cannot dial an IPv4 address"
        );
        let allowed_v4 = collect_dial_candidates(
            &ri,
            DialFamilyCaps {
                ssu2_v4: true,
                ssu2_v6: false,
                ..Default::default()
            },
        );
        assert_eq!(allowed_v4.ssu2.len(), 1);
    }
}

/// `dial_peer` candidate selection, IPv6 literal parsing, transport fallback and
/// single profile-failure accounting.
mod dial_peer_tests {
    use super::*;
    use i2p_core::identity::IdentityEx;
    use i2p_crypto::keys::RouterKeys;
    use std::sync::{Arc, Mutex};

    fn make_ctx() -> RouterContext {
        let keys = RouterKeys::generate();
        let (pk, sk) = keys.router_identity();
        let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
        RouterContext::new(
            identity,
            keys,
            i2p_config::ConfigBuilder::default().build(),
        )
    }

    fn dual_transport_ipv6_ri() -> (RouterInfo, [u8; 32]) {
        let keys = RouterKeys::generate();
        let (pk, sk) = keys.router_identity();
        let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
        let s = i2p_core::i2p_base64::encode([0x11u8; 32]);
        let ssu2_intro = i2p_core::i2p_base64::encode([0x22u8; 32]);
        let ntcp2_iv = i2p_core::i2p_base64::encode([0x33u8; 16]);
        let mut ri = RouterInfo::with_ntcp2_version(
            identity,
            "2001:db8::7".into(),
            29181,
            s.clone(),
            ntcp2_iv,
            4,
        );
        ri.add_ssu2_address(
            "2001:db8::7".into(),
            29181,
            s,
            ssu2_intro,
            String::new(),
            &[],
        );
        ri.set_ssu2_address_mtu(false, Some(1400));
        ri.set_ssu2_address_pq(false, true);
        crate::test_support::sign(&mut ri, &keys.ed25519_signing);
        let peer_key = *ri.identity.ident_hash();
        (ri, peer_key)
    }

    /// An IPv6 SSU2 literal reaches the SSU2 dialer as a `SocketAddr::V6` with its
    /// own options, and a failed SSU2 handshake falls back to the NTCP2 candidate.
    #[tokio::test]
    async fn dial_peer_parses_ipv6_ssu2_and_falls_back_to_ntcp2() {
        let ctx = make_ctx();
        let (ri, peer_key) = dual_transport_ipv6_ri();
        let netdb = NetDb::new();
        netdb.insert(crate::test_support::seal(ri)).await;
        let seen_ssu2 = Arc::new(Mutex::new(Vec::<Ssu2DialCandidate>::new()));
        let seen_ntcp2 = Arc::new(Mutex::new(Vec::<Ntcp2DialCandidate>::new()));
        let ssu2_seen = Arc::clone(&seen_ssu2);
        let ntcp2_seen = Arc::clone(&seen_ntcp2);
        let connected = dial_peer_with(
            peer_key,
            &ctx,
            &netdb,
            DialFamilyCaps {
                ssu2_v4: true,
                ssu2_v6: true,
                tcp_v4: true,
                tcp_v6: true,
                ..Default::default()
            },
            true,
            move |candidate: Ssu2DialCandidate| -> DialFuture {
                let seen = Arc::clone(&ssu2_seen);
                Box::pin(async move {
                    seen.lock().unwrap().push(candidate);
                    false
                })
            },
            move |candidate: Ntcp2DialCandidate| -> DialFuture {
                let seen = Arc::clone(&ntcp2_seen);
                Box::pin(async move {
                    seen.lock().unwrap().push(candidate);
                    true
                })
            },
        )
        .await;
        assert!(connected, "NTCP2 fallback must establish the session");

        let expected_addr: std::net::SocketAddr = "[2001:db8::7]:29181".parse().unwrap();
        {
            let ssu2 = seen_ssu2.lock().unwrap();
            assert_eq!(ssu2.len(), 1);
            assert_eq!(ssu2[0].addr, expected_addr);
            assert!(ssu2[0].addr.is_ipv6());
            assert_eq!(ssu2[0].static_key, [0x11u8; 32]);
            assert_eq!(ssu2[0].intro_key, [0x22u8; 32]);
            assert_eq!(ssu2[0].mtu, Some(1400));
            assert_eq!(
                ssu2[0].pq_version,
                i2p_transport_ssu2::handshake_spec::SSU2_VERSION_MLKEM768
            );
            assert!(ssu2[0].fallback_pq512);
        }
        {
            let ntcp2 = seen_ntcp2.lock().unwrap();
            assert_eq!(ntcp2.len(), 1);
            assert_eq!(ntcp2[0].addr, expected_addr);
            assert!(ntcp2[0].addr.is_ipv6());
            assert_eq!(ntcp2[0].static_key, [0x11u8; 32]);
            assert_eq!(ntcp2[0].iv, [0x33u8; 16]);
            assert_eq!(ntcp2[0].pq_version, 4);
        }
        assert!(!ctx.profiles().is_unreachable(&peer_key).await);
    }

    /// An SSU2 failure followed by an NTCP2 failure inside one `dial_peer` call
    /// increments `connect_failures` exactly once, so the peer is not marked
    /// unreachable until a second dial fails.
    #[tokio::test]
    async fn dial_peer_charges_one_connect_failure_for_double_failure() {
        let ctx = make_ctx();
        let (ri, peer_key) = dual_transport_ipv6_ri();
        let netdb = NetDb::new();
        netdb.insert(crate::test_support::seal(ri)).await;
        let caps = DialFamilyCaps {
            ssu2_v4: true,
            ssu2_v6: true,
            tcp_v4: true,
            tcp_v6: true,
            ..Default::default()
        };
        for round in 0..2 {
            let counts = Arc::new(Mutex::new((0usize, 0usize)));
            let ssu2_counts = Arc::clone(&counts);
            let ntcp2_counts = Arc::clone(&counts);
            let connected = dial_peer_with(
                peer_key,
                &ctx,
                &netdb,
                caps,
                true,
                move |_candidate: Ssu2DialCandidate| -> DialFuture {
                    let counts = Arc::clone(&ssu2_counts);
                    Box::pin(async move {
                        counts.lock().unwrap().0 += 1;
                        false
                    })
                },
                move |_candidate: Ntcp2DialCandidate| -> DialFuture {
                    let counts = Arc::clone(&ntcp2_counts);
                    Box::pin(async move {
                        counts.lock().unwrap().1 += 1;
                        false
                    })
                },
            )
            .await;
            assert!(!connected);
            assert_eq!(
                *counts.lock().unwrap(),
                (1, 1),
                "SSU2 failure must try the NTCP2 fallback"
            );
            if round == 0 {
                assert!(
                    !ctx.profiles().is_unreachable(&peer_key).await,
                    "one dial_peer failure must not mark the peer unreachable"
                );
            } else {
                assert!(
                    ctx.profiles().is_unreachable(&peer_key).await,
                    "a second dial_peer failure reaches the unreachable threshold"
                );
            }
        }
    }

    /// When every address of a peer is locally unsupported, the peer is skipped
    /// without a dial attempt and without a profile penalty.
    #[tokio::test]
    async fn dial_peer_does_not_penalize_peer_without_locally_usable_family() {
        let ctx = make_ctx();
        let (ri, peer_key) = dual_transport_ipv6_ri();
        let netdb = NetDb::new();
        netdb.insert(crate::test_support::seal(ri)).await;
        let calls = Arc::new(Mutex::new((0usize, 0usize)));
        let ssu2_calls = Arc::clone(&calls);
        let ntcp2_calls = Arc::clone(&calls);
        let connected = dial_peer_with(
            peer_key,
            &ctx,
            &netdb,
            DialFamilyCaps::default(),
            true,
            move |_candidate: Ssu2DialCandidate| -> DialFuture {
                let calls = Arc::clone(&ssu2_calls);
                Box::pin(async move {
                    calls.lock().unwrap().0 += 1;
                    false
                })
            },
            move |_candidate: Ntcp2DialCandidate| -> DialFuture {
                let calls = Arc::clone(&ntcp2_calls);
                Box::pin(async move {
                    calls.lock().unwrap().1 += 1;
                    false
                })
            },
        )
        .await;
        assert!(!connected);
        assert_eq!(*calls.lock().unwrap(), (0, 0));
        assert_eq!(
            ctx.profiles().len().await,
            0,
            "no profile entry is created for a peer with no locally usable family"
        );
        assert!(!ctx.profiles().is_unreachable(&peer_key).await);
    }

    /// Symmetric fallback: when primary choice is NTCP2 (`prefer_ssu2 = false`)
    /// and NTCP2 fails, `dial_peer_with_budget` must fall back to SSU2.
    #[tokio::test]
    async fn dial_peer_falls_back_from_ntcp2_to_ssu2_symmetrically() {
        let ctx = make_ctx();
        let (ri, peer_key) = dual_transport_ipv6_ri();
        let netdb = NetDb::new();
        netdb.insert(crate::test_support::seal(ri)).await;
        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));
        let o_ssu2 = Arc::clone(&order);
        let o_ntcp2 = Arc::clone(&order);
        let budget = crate::context::DialBudget {
            total_timeout: std::time::Duration::from_secs(10),
            candidate_timeout: std::time::Duration::from_secs(5),
            max_candidates: 2,
            allow_ssu2: true,
            second_transport_reserve_ms: 0,
            ipv6_ssu2_cap_ms: None,
            ipv6_ntcp2_cap_ms: None,
        };
        let summary = dial_peer_with_budget(
            peer_key,
            &ctx,
            &netdb,
            DialFamilyCaps {
                ssu2_v6: true,
                tcp_v6: true,
                ..Default::default()
            },
            false, // prefer NTCP2 first
            budget,
            move |_cand, _| {
                let o = Arc::clone(&o_ssu2);
                Box::pin(async move {
                    o.lock().unwrap().push("ssu2");
                    CandidateAttemptOutcome::Succeeded { rtt_ms: 42 }
                })
            },
            move |_cand, _| {
                let o = Arc::clone(&o_ntcp2);
                Box::pin(async move {
                    o.lock().unwrap().push("ntcp2");
                    CandidateAttemptOutcome::Failed
                })
            },
        )
        .await;
        assert_eq!(*order.lock().unwrap(), vec!["ntcp2", "ssu2"]);
        assert_eq!(
            summary.outcome,
            crate::context::DialEnd::Succeeded {
                rtt_ms: 42,
                transport: crate::context::DialTransport::Ssu2,
                is_v6: true,
                fallback_used: true,
            }
        );
        assert!(!ctx.profiles().is_unreachable(&peer_key).await);
    }

    /// `BudgetCancelled` and `HalfOpenLimited` must never charge `connect_failure`
    /// or mark a peer unreachable, even across repeated attempts.
    #[tokio::test]
    async fn dial_peer_budget_cancelled_and_half_open_do_not_penalize_profile() {
        let ctx = make_ctx();
        let (ri, peer_key) = dual_transport_ipv6_ri();
        let netdb = NetDb::new();
        netdb.insert(crate::test_support::seal(ri)).await;
        let caps = DialFamilyCaps {
            ssu2_v6: true,
            tcp_v6: true,
            ..Default::default()
        };
        let budget = crate::context::DialBudget {
            total_timeout: std::time::Duration::from_secs(2),
            candidate_timeout: std::time::Duration::from_secs(1),
            max_candidates: 2,
            allow_ssu2: true,
            second_transport_reserve_ms: 800,
            ipv6_ssu2_cap_ms: None,
            ipv6_ntcp2_cap_ms: None,
        };
        for _ in 0..3 {
            let s = dial_peer_with_budget(
                peer_key,
                &ctx,
                &netdb,
                caps,
                true,
                budget,
                |_, _| Box::pin(async { CandidateAttemptOutcome::BudgetCancelled }),
                |_, _| Box::pin(async { CandidateAttemptOutcome::BudgetCancelled }),
            )
            .await;
            assert_eq!(s.outcome, crate::context::DialEnd::BudgetCancelled);
            assert!(
                !ctx.profiles().is_unreachable(&peer_key).await,
                "BudgetCancelled must never mark a peer unreachable"
            );
        }

        // HalfOpenLimited on SSU2 followed by NTCP2 success must record `half_open_hit`
        // and still return `Succeeded { fallback_used: true }`.
        let s2 = dial_peer_with_budget(
            peer_key,
            &ctx,
            &netdb,
            caps,
            true,
            budget,
            |_, _| Box::pin(async { CandidateAttemptOutcome::HalfOpenLimited }),
            |_, _| Box::pin(async { CandidateAttemptOutcome::Succeeded { rtt_ms: 80 } }),
        )
        .await;
        assert!(s2.half_open_hit);
        assert_eq!(
            s2.outcome,
            crate::context::DialEnd::Succeeded {
                rtt_ms: 80,
                transport: crate::context::DialTransport::Ntcp2,
                is_v6: true,
                fallback_used: true,
            }
        );
        assert!(!ctx.profiles().is_unreachable(&peer_key).await);
    }

    /// Regression: when `max_candidates == 2` and both attempted candidates
    /// return genuine `Failed` (never truncated by timer), the outcome must be
    /// `DialEnd::Failed` and charge `connect_failure` rather than being masked
    /// as `BudgetCancelled`. Conversely, a >=1.5 s IPv6 `BudgetCancelled` still
    /// records `v6_*_fail` so `Ipv6Tracker` detects broken outbound IPv6.
    #[tokio::test]
    async fn dial_peer_reports_real_failure_under_max_candidates_and_tracks_v6_budget_cancel() {
        let ctx = make_ctx();
        let (ri, peer_key) = dual_transport_ipv6_ri();
        let netdb = NetDb::new();
        netdb.insert(crate::test_support::seal(ri)).await;
        let caps = DialFamilyCaps {
            ssu2_v6: true,
            tcp_v6: true,
            ..Default::default()
        };
        let budget = crate::context::DialBudget {
            total_timeout: std::time::Duration::from_secs(4),
            candidate_timeout: std::time::Duration::from_secs(2),
            max_candidates: 2,
            allow_ssu2: true,
            second_transport_reserve_ms: 0,
            ipv6_ssu2_cap_ms: None,
            ipv6_ntcp2_cap_ms: None,
        };

        // Two consecutive real-failure dials must mark the peer unreachable.
        for _ in 0..2 {
            let s = dial_peer_with_budget(
                peer_key,
                &ctx,
                &netdb,
                caps,
                true,
                budget,
                |_, _| Box::pin(async { CandidateAttemptOutcome::Failed }),
                |_, _| Box::pin(async { CandidateAttemptOutcome::Failed }),
            )
            .await;
            assert_eq!(s.outcome, crate::context::DialEnd::Failed);
            assert_eq!(s.v6_ssu2_fail, 1);
            assert_eq!(s.v6_ntcp2_fail, 1);
        }
        assert!(ctx.profiles().is_unreachable(&peer_key).await);

        // On a fresh peer, >=1.5 s IPv6 BudgetCancelled increments v6_*_fail and
        // activates soft backoff after 3 consecutive cancellations without marking
        // PeerProfiles unreachable.
        let (ri2, peer2) = dual_transport_ipv6_ri();
        netdb.insert(crate::test_support::seal(ri2)).await;
        for _ in 0..3 {
            let s = dial_peer_with_budget(
                peer2,
                &ctx,
                &netdb,
                caps,
                true,
                budget,
                |_, _| Box::pin(async { CandidateAttemptOutcome::BudgetCancelled }),
                |_, _| Box::pin(async { CandidateAttemptOutcome::BudgetCancelled }),
            )
            .await;
            assert_eq!(s.outcome, crate::context::DialEnd::BudgetCancelled);
            assert_eq!(s.v6_ssu2_fail, 1);
            assert_eq!(s.v6_ntcp2_fail, 1);
        }
        assert!(ctx.is_transit_dial_backed_off(&peer2));
        assert!(!ctx.profiles().is_unreachable(&peer2).await);
    }

    /// An IPv4-only host still carries `::1` on its loopback interface, yet `::1`
    /// may admit only loopback IPv6 targets and never public IPv6-only peers that
    /// would fail with `ENETUNREACH` and accrue false penalties.
    #[test]
    fn ipv6_loopback_alone_does_not_enable_public_ipv6_ntcp2_dials() {
        let addrs: Vec<std::net::IpAddr> = vec![
            "192.168.1.10".parse().unwrap(),
            "127.0.0.1".parse().unwrap(),
            "::1".parse().unwrap(),
        ];
        let (tcp_v4, tcp_v6, tcp_loopback_v4, tcp_loopback_v6) =
            local_tcp_dial_families_from(&addrs);
        assert_eq!(
            (tcp_v4, tcp_v6, tcp_loopback_v4, tcp_loopback_v6),
            (true, false, true, true)
        );
        let caps = DialFamilyCaps {
            tcp_v4,
            tcp_v6,
            tcp_loopback_v4,
            tcp_loopback_v6,
            ..Default::default()
        };

        let (public_v6_ri, _) = dual_transport_ipv6_ri();
        assert!(
            collect_dial_candidates(&public_v6_ri, caps).ntcp2.is_empty(),
            "loopback ::1 alone must not admit a public IPv6 NTCP2 target"
        );

        let mut loopback_v6_ri = public_v6_ri.clone();
        for a in loopback_v6_ri.addresses.iter_mut() {
            if matches!(a.transport, i2p_core::router_info::Transport::NTCP2) {
                a.options.insert("host".into(), "::1".into());
            }
        }
        assert_eq!(
            collect_dial_candidates(&loopback_v6_ri, caps).ntcp2.len(),
            1,
            "loopback ::1 still admits a local ::1 NTCP2 listener"
        );

        let mut with_global_v6 = addrs;
        with_global_v6.push("2001:db8::1".parse().unwrap());
        let (tcp_v4, tcp_v6, tcp_loopback_v4, tcp_loopback_v6) =
            local_tcp_dial_families_from(&with_global_v6);
        assert!(tcp_v6);
        let dual_caps = DialFamilyCaps {
            tcp_v4,
            tcp_v6,
            tcp_loopback_v4,
            tcp_loopback_v6,
            ..Default::default()
        };
        assert_eq!(
            collect_dial_candidates(&public_v6_ri, dual_caps)
                .ntcp2
                .len(),
            1,
            "a non-loopback IPv6 interface admits public IPv6 NTCP2 targets"
        );
    }

    /// Untrusted NetDB RouterInfos advertising loopback, RFC1918 private,
    /// link-local, CGNAT, unspecified, or IPv4-mapped private endpoints must
    /// never become outbound dial targets under production `DialFamilyCaps`.
    #[test]
    fn dial_candidates_reject_non_routable_and_loopback_targets_in_production() {
        let (base_ri, _) = dual_transport_ipv6_ri();
        let prod_caps = DialFamilyCaps {
            ssu2_v4: true,
            ssu2_v6: true,
            tcp_v4: true,
            tcp_v6: true,
            tcp_loopback_v4: false,
            tcp_loopback_v6: false,
        };
        for hostile_host in [
            "127.0.0.1",
            "::1",
            "10.0.0.5",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "0.0.0.0",
            "::",
            "fe80::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:10.0.0.1",
        ] {
            let mut ri = base_ri.clone();
            for a in ri.addresses.iter_mut() {
                a.options.insert("host".into(), hostile_host.into());
            }
            let cands = collect_dial_candidates(&ri, prod_caps);
            assert!(
                cands.ssu2.is_empty(),
                "SSU2 must reject hostile host {hostile_host}"
            );
            assert!(
                cands.ntcp2.is_empty(),
                "NTCP2 must reject hostile host {hostile_host}"
            );
        }

        // Public IPv4 target is accepted normally.
        let mut pub_ri = base_ri;
        for a in pub_ri.addresses.iter_mut() {
            a.options.insert("host".into(), "93.184.216.34".into());
        }
        let ok = collect_dial_candidates(&pub_ri, prod_caps);
        assert_eq!(ok.ssu2.len(), 1);
        assert_eq!(ok.ntcp2.len(), 1);
    }

    /// Happy Eyeballs staggered race: under a short 2 s budget, when the primary
    /// transport stalls past the 400 ms stagger window, the secondary transport
    /// starts concurrently, wins without waiting for the primary's timeout, and
    /// cancels the stalled primary cleanly.
    #[tokio::test]
    async fn dial_peer_with_budget_happy_eyeballs_races_secondary_after_stagger() {
        let ctx = make_ctx();
        let netdb = NetDb::new();
        let (ri, peer_key) = dual_transport_ipv6_ri();
        netdb.insert(crate::test_support::seal(ri)).await;

        let caps = DialFamilyCaps {
            tcp_v6: true,
            ssu2_v6: true,
            ..Default::default()
        };
        let budget = crate::context::DialBudget {
            total_timeout: std::time::Duration::from_millis(2_000),
            candidate_timeout: std::time::Duration::from_millis(1_800),
            max_candidates: 2,
            allow_ssu2: true,
            second_transport_reserve_ms: 800,
            ipv6_ssu2_cap_ms: None,
            ipv6_ntcp2_cap_ms: None,
        };

        let started = std::time::Instant::now();
        let summary = dial_peer_with_budget(
            peer_key,
            &ctx,
            &netdb,
            caps,
            true, // prefer SSU2 primary
            budget,
            |_, _| {
                // Primary SSU2 hangs for 5 s (would burn the whole 2 s budget sequentially).
                Box::pin(async {
                    tokio::time::sleep(std::time::Duration::from_secs(5)).await;
                    CandidateAttemptOutcome::BudgetCancelled
                })
            },
            |_, _| {
                // Secondary NTCP2 succeeds in 30 ms once staggered race launches it.
                Box::pin(async {
                    tokio::time::sleep(std::time::Duration::from_millis(30)).await;
                    CandidateAttemptOutcome::Succeeded { rtt_ms: 30 }
                })
            },
        )
        .await;
        let elapsed = started.elapsed();

        assert_eq!(
            summary.outcome,
            crate::context::DialEnd::Succeeded {
                rtt_ms: 30,
                transport: crate::context::DialTransport::Ntcp2,
                is_v6: true,
                fallback_used: true,
            }
        );
        assert!(
            elapsed < std::time::Duration::from_millis(1_200),
            "Happy Eyeballs must finish shortly after 400 ms stagger, took {elapsed:?}"
        );
    }
}

/// The periodic scan must not build the NetDB key snapshot (nor walk a single
/// value) once the session pool is at its cap, while a tick with room still
/// receives the complete, unfiltered key list; the per-peer exclusions stay in the
/// scan loop.
mod periodic_scan_tests {
    use super::{periodic_scan_keys, preemptive_dial_capped, NetDb};
    use i2p_config::defaults::DEFAULT_SESSION_DIAL_CAP;
    use i2p_core::identity::IdentityEx;
    use i2p_core::RouterInfo;
    use i2p_crypto::keys::RouterKeys;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn ri(ts: u64) -> RouterInfo {
        let keys = RouterKeys::generate();
        let (pk, sk) = keys.router_identity();
        let signing = keys.ed25519_signing.clone();
        let identity = IdentityEx::new_ed25519_x25519(&pk, &sk);
        let mut ri = RouterInfo::with_ntcp2(
            identity,
            "10.0.0.1".into(),
            12345,
            i2p_core::i2p_base64::encode([5u8; 32]),
            i2p_core::i2p_base64::encode([6u8; 16]),
            false,
        );
        ri.properties.insert("netId".into(), "2".into());
        ri.properties
            .insert("router.version".into(), "0.9.67".into());
        ri.timestamp = ts;
        crate::test_support::sign(&mut ri, &signing);
        ri
    }

    /// A snapshot future that notes whether any poll reached it.
    async fn counted_snapshot(netdb: &NetDb, polls: &AtomicU64) -> Vec<[u8; 32]> {
        polls.fetch_add(1, Ordering::Relaxed);
        netdb.snapshot_keys().await
    }

    /// Sixty-four capped ticks poll the snapshot future zero times; before the fix
    /// every tick materialised all 32-byte keys and dropped the list unused.
    #[tokio::test]
    async fn a_capped_pool_neither_builds_nor_walks_the_key_snapshot() {
        let netdb = NetDb::new();
        let now = i2p_i2np::msg::now_ms();
        for _ in 0..3 {
            netdb.insert(crate::test_support::seal(ri(now - 1_000))).await;
        }
        assert_eq!(netdb.count().await, 3, "fixture peers must be stored");

        let polls = AtomicU64::new(0);
        for _ in 0..64 {
            let scan = periodic_scan_keys(true, counted_snapshot(&netdb, &polls)).await;
            assert!(scan.is_none(), "a capped tick has no key list");
        }
        assert_eq!(
            polls.load(Ordering::Relaxed),
            0,
            "a capped tick must not build the key snapshot"
        );
    }

    /// The same NetDB with room in one tick: every stored key is present, so the
    /// snapshot stays unfiltered, while own, connected and unreachable peers are
    /// still excluded per candidate by the unchanged scan loop.
    #[tokio::test]
    async fn a_tick_with_room_still_gets_every_stored_key() {
        let netdb = NetDb::new();
        let now = i2p_i2np::msg::now_ms();
        let mut expected = Vec::new();
        for _ in 0..3 {
            let entry = ri(now - 1_000);
            expected.push(*entry.identity.ident_hash());
            netdb.insert(crate::test_support::seal(entry)).await;
        }

        let polls = AtomicU64::new(0);
        let keys = periodic_scan_keys(false, counted_snapshot(&netdb, &polls))
            .await
            .expect("a tick with room gets its snapshot");
        assert_eq!(polls.load(Ordering::Relaxed), 1);
        assert_eq!(keys.len(), expected.len());
        for hash in &expected {
            assert!(
                keys.contains(hash),
                "the snapshot must keep every stored key"
            );
        }
    }

    /// The cap boundary is the one the scan used before the reorder: `0`
    /// disables the cap, and a pool of exactly `cap` sessions is capped.
    #[test]
    fn the_cap_decision_keeps_its_previous_boundaries() {
        assert!(preemptive_dial_capped(
            DEFAULT_SESSION_DIAL_CAP,
            DEFAULT_SESSION_DIAL_CAP
        ));
        assert!(!preemptive_dial_capped(
            DEFAULT_SESSION_DIAL_CAP - 1,
            DEFAULT_SESSION_DIAL_CAP
        ));
        assert!(!preemptive_dial_capped(0, 1));
        assert!(
            !preemptive_dial_capped(usize::MAX, 0),
            "0 disables the cap"
        );
    }
}

mod router_tracing_report_tests {
    use super::{
        bandwidth_report_tick, floodfill_report_tick, log_profile_stats, log_resource_report,
        BandwidthReportBaseline, RouterContext,
    };
    use crate::dest::DestinationRegistry;
    use crate::hooks::FloodfillStats;
    use crate::tunnel::TunnelManager;
    use crate::tunnel_pool::TunnelPoolManager;
    use i2p_netdb::NetDb;
    use std::io::Write;
    use std::sync::{Arc, Mutex};
    use tracing_subscriber::fmt::MakeWriter;
    use tracing_subscriber::layer::SubscriberExt;

    #[derive(Clone)]
    struct Sink(Arc<Mutex<Vec<u8>>>);

    impl Write for Sink {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().expect("sink").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Sink {
        type Writer = Sink;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    fn sink_text(sink: &Sink) -> String {
        String::from_utf8(sink.0.lock().expect("sink").clone()).expect("utf8")
    }

    fn clear_sink(sink: &Sink) {
        sink.0.lock().expect("sink").clear();
    }

    fn field_value(text: &str, name: &str) -> Option<String> {
        let needle = format!("{name}=");
        text.split_whitespace()
            .rev()
            .find_map(|token| token.strip_prefix(&needle))
            .map(str::to_string)
    }

    fn test_ctx() -> RouterContext {
        let keys = i2p_crypto::keys::RouterKeys::generate();
        let (pub_key, sign_key) = keys.router_identity();
        let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
        let cfg = i2p_config::ConfigBuilder::default().build();
        RouterContext::new(identity, keys, cfg)
    }

    /// The periodic INFO reports check the live filter on every firing, before any
    /// lock or snapshot work, and the cheap atomic reports advance their interval
    /// baselines while suppressed.
    #[test]
    fn router_tracing_periodic_reports_follow_filter_switches_and_keep_baselines() {
        let sink = Sink(Arc::new(Mutex::new(Vec::new())));
        let (filter_layer, handle) = tracing_subscriber::reload::Layer::new(
            crate::router_tracing::build("info").expect("info filter"),
        );
        let subscriber = tracing_subscriber::registry()
            .with(filter_layer)
            .with(
                tracing_subscriber::fmt::layer()
                    .with_ansi(false)
                    .with_writer(sink.clone()),
            );
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("test runtime");

        tracing::subscriber::with_default(subscriber, || {
            rt.block_on(async {
                let ctx = test_ctx();
                let netdb = NetDb::new();
                let tunnels = TunnelManager::new();
                let destinations = DestinationRegistry::new();
                let pools = TunnelPoolManager::default();

                // For the resource report, INFO collects and logs.
                clear_sink(&sink);
                assert!(
                    log_resource_report(&ctx, &tunnels, &netdb, &destinations, &pools, None)
                        .await
                );
                assert!(
                    sink_text(&sink).contains("router resources "),
                    "INFO must still emit the resource line"
                );

                // When the level is OFF, the gate skips the capture before it starts.
                handle
                    .reload(crate::router_tracing::build("off").expect("off"))
                    .expect("reload off");
                clear_sink(&sink);
                assert!(
                    !log_resource_report(&ctx, &tunnels, &netdb, &destinations, &pools, None)
                        .await,
                    "an OFF filter must skip the resource snapshot"
                );
                assert!(sink_text(&sink).is_empty());

                // Disabling only the `metrics_view` target must suppress the resource summary
                // without touching the crate-root reports.
                handle
                    .reload(
                        crate::router_tracing::build("info,i2p_router::metrics_view=off")
                            .expect("target-off filter"),
                    )
                    .expect("reload target off");
                clear_sink(&sink);
                assert!(
                    !log_resource_report(&ctx, &tunnels, &netdb, &destinations, &pools, None)
                        .await,
                    "target-only OFF must skip the resource snapshot"
                );
                assert!(sink_text(&sink).is_empty());

                clear_sink(&sink);
                assert!(
                    log_profile_stats(&ctx).await,
                    "disabling metrics_view must not disable the root target"
                );
                assert!(sink_text(&sink).contains("peer profile stats"));

                // The OFF level suppresses the profile walk as well.
                handle
                    .reload(crate::router_tracing::build("off").expect("off again"))
                    .expect("reload off again");
                assert!(!log_profile_stats(&ctx).await);

                // Back at INFO, both reports resume.
                handle
                    .reload(crate::router_tracing::build("info").expect("info again"))
                    .expect("reload info");
                clear_sink(&sink);
                assert!(
                    log_resource_report(&ctx, &tunnels, &netdb, &destinations, &pools, None)
                        .await
                );
                assert!(sink_text(&sink).contains("router resources "));

                // The floodfill 5-minute baseline advances on an INFO tick and also on an OFF
                // tick while output is suppressed, so the next INFO tick reports only its own
                // delta.
                let ff = FloodfillStats::default();
                let mut ff_last = [0u64; 17];
                ff.lookups_received
                    .store(100, std::sync::atomic::Ordering::Relaxed);
                clear_sink(&sink);
                floodfill_report_tick(&ff, &mut ff_last);
                assert_eq!(
                    field_value(&sink_text(&sink), "d_lookups").as_deref(),
                    Some("100")
                );

                handle
                    .reload(crate::router_tracing::build("off").expect("off floodfill"))
                    .expect("reload off for floodfill");
                ff.lookups_received
                    .store(600, std::sync::atomic::Ordering::Relaxed);
                clear_sink(&sink);
                floodfill_report_tick(&ff, &mut ff_last);
                assert!(
                    sink_text(&sink).is_empty(),
                    "OFF must suppress floodfill output"
                );

                handle
                    .reload(crate::router_tracing::build("info").expect("info floodfill"))
                    .expect("reload info for floodfill");
                ff.lookups_received
                    .store(607, std::sync::atomic::Ordering::Relaxed);
                clear_sink(&sink);
                floodfill_report_tick(&ff, &mut ff_last);
                let text = sink_text(&sink);
                assert_eq!(
                    field_value(&text, "d_lookups").as_deref(),
                    Some("7"),
                    "the suppressed interval must not leak into the next 5-minute delta: {text}"
                );
                assert!(
                    !text.contains("d_lookups=507"),
                    "the old baseline must not survive suppression: {text}"
                );

                // The bandwidth 5-minute baseline follows the same rule.
                let mut bw_last = BandwidthReportBaseline::default();
                ctx.bandwidth().note_in(1024 * 1024);
                clear_sink(&sink);
                bandwidth_report_tick(&ctx, &mut bw_last);
                assert_eq!(
                    field_value(&sink_text(&sink), "in_5min_kb").as_deref(),
                    Some("1024")
                );

                handle
                    .reload(crate::router_tracing::build("off").expect("off bandwidth"))
                    .expect("reload off for bandwidth");
                ctx.bandwidth().note_in(5 * 1024 * 1024);
                clear_sink(&sink);
                bandwidth_report_tick(&ctx, &mut bw_last);
                assert!(
                    sink_text(&sink).is_empty(),
                    "OFF must suppress bandwidth output"
                );

                handle
                    .reload(crate::router_tracing::build("info").expect("info bandwidth"))
                    .expect("reload info for bandwidth");
                ctx.bandwidth().note_in(3 * 1024);
                clear_sink(&sink);
                bandwidth_report_tick(&ctx, &mut bw_last);
                let text = sink_text(&sink);
                assert_eq!(
                    field_value(&text, "in_5min_kb").as_deref(),
                    Some("3"),
                    "the suppressed interval must not leak into the next 5-minute delta: {text}"
                );
                assert!(
                    !text.contains("in_5min_kb=5123"),
                    "the old baseline must not survive suppression: {text}"
                );
            });
        });
    }
}
