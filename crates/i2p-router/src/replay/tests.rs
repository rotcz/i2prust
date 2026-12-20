#[allow(unused_imports)]
use super::*;

#[cfg(feature = "spec-tunnels")]
mod core_tests {
    use super::*;

    #[test]
    fn duplicate_key_within_hour_is_replay() {
        let mut f = ReplayFilter::default();
        assert!(!f.check_then_insert(100, &[3u8; 32]));
        assert!(f.check_then_insert(100, &[3u8; 32]));
        // A different key seen in the same hour is not treated as a replay.
        assert!(!f.check_then_insert(100, &[4u8; 32]));
    }

    #[test]
    fn previous_hour_keys_still_count_as_replay() {
        let mut f = ReplayFilter::default();
        assert!(!f.check_then_insert(100, &[5u8; 32]));
        // The ring keeps the previous hour, so the key is still caught one
        // hour later.
        assert!(f.check_then_insert(101, &[5u8; 32]));
    }

    #[test]
    fn keys_age_out_after_two_hours() {
        let mut f = ReplayFilter::default();
        assert!(!f.check_then_insert(100, &[6u8; 32]));
        // Once the hour has moved beyond the previous one, bucket 100 is
        // retired and the key becomes free again in hour 102.
        assert!(!f.check_then_insert(102, &[6u8; 32]));
    }

    /// Two filters place the same reply key in different bits, because the Bloom
    /// indices derive from a per-instance SipHash key and a peer therefore cannot
    /// choose reply keys that steer the filter.
    #[test]
    fn indices_are_keyed_per_instance() {
        let key = [0x5Au8; 32];
        let a = ReplayFilter::default();
        let b = ReplayFilter::default();
        assert_ne!(a.secret_key, b.secret_key, "secret keys must be random");
        assert_ne!(
            indices(&a.secret_key, &key),
            indices(&b.secret_key, &key),
            "the same reply key must not land on the same bits everywhere"
        );
        // Within one filter the mapping remains stable, so deduplication
        // still works.
        assert_eq!(indices(&a.secret_key, &key), indices(&a.secret_key, &key));
    }

    /// A bucket stamped in the future, as a backward wall-clock jump would produce,
    /// must be removed by `rotate` rather than lingering forever.
    #[test]
    fn future_buckets_are_retired() {
        let mut f = ReplayFilter::default();
        f.rotate(100);
        f.ring.push(BloomHour::new(110));
        f.rotate(100);
        assert!(
            f.ring.iter().all(|b| b.start_hour <= 100),
            "bucket from the future survived rotate: {:?}",
            f.ring.iter().map(|b| b.start_hour).collect::<Vec<_>>()
        );
        assert!(
            f.ring.iter().any(|b| b.start_hour == 100),
            "the current hour must still exist"
        );
    }

    /// Regression for the false-positive storm seen in earlier live runs: the
    /// original 4096-bit single-index filter flagged 37 of 571 distinct short
    /// builds as "replays" (about N^2/8192), and the first resize to `1 << 17`
    /// still flagged 165 of 11121 builds once the live rate reached roughly
    /// 200 per minute, because the first index window was capped at 2^16. At
    /// a full 20000-key hour the current `1 << 22`-bit filter with four keyed
    /// probes must stay near zero on fresh keys.
    #[test]
    fn sizing_keeps_false_positives_at_bay() {
        let key = |i: u32| {
            let mut k = [0u8; 32];
            k[..4].copy_from_slice(&i.to_le_bytes());
            k[4..8].copy_from_slice(&i.wrapping_mul(0x9E37_79B9).to_le_bytes());
            k
        };
        let mut f = ReplayFilter::default();
        const N: u32 = 20000;
        for i in 0..N {
            // Distinct keys feed the filter; a hit during this fill only sets
            // bits, and its own expected false positives form part of the
            // statistic.
            let _ = f.check_then_insert(100, &key(i));
        }
        let fp = (N..N + 1000)
            .filter(|&i| f.check_then_insert(100, &key(i)))
            .count();
        assert!(
            fp <= 10,
            "false positives too high: {fp}/1000 after {N} inserts"
        );
    }

    /// At 30 requests per second, or 108 000 unique build keys per hour, the
    /// resized `2^22`-bit filter with k = 4 keeps false positives well below 0.1%
    /// across the hour boundary while catching every genuine replay from the
    /// previous hour.
    #[test]
    fn perf01_build_replay_filter_low_fp_at_30_rps_and_hour_boundary() {
        let key = |i: u64| {
            let mut k = [0u8; 32];
            k[..8].copy_from_slice(&i.to_le_bytes());
            k
        };
        let mut f = ReplayFilter::default();
        const HOUR_KEYS: u64 = 108_000;
        let mut fp_h1 = 0usize;
        for i in 0..HOUR_KEYS {
            if f.check_then_insert(100, &key(i)) {
                fp_h1 += 1;
            }
        }
        assert!(
            fp_h1 < 50,
            "hour-1 false positives too high at 30 req/s: {fp_h1}/{HOUR_KEYS}"
        );
        // Every key recorded near the end of hour 100 must still be
        // recognised as a replay during hour 101.
        for i in (HOUR_KEYS - 500)..HOUR_KEYS {
            assert!(
                f.check_then_insert(101, &key(i)),
                "replay across hour boundary missed for key {i}"
            );
        }
        // Fresh keys in hour 101, with the full previous hour retained, must
        // stay below 0.1%.
        const PROBES: u64 = 10_000;
        let fp_h2 = (HOUR_KEYS..HOUR_KEYS + PROBES)
            .filter(|&i| f.check_then_insert(101, &key(i)))
            .count();
        assert!(
            fp_h2 <= 10,
            "hour-2 false positives too high at 30 req/s: {fp_h2}/{PROBES}"
        );
    }
}

mod iv_tests {
    use super::*;

    fn iv(i: u32) -> [u8; 16] {
        let mut v = [0u8; 16];
        v[..4].copy_from_slice(&i.to_be_bytes());
        v
    }

    /// The rule requires the record to remain valid for the tunnel lifetime. The
    /// earlier exact window held 4096 IVs and evicted the oldest under load, so a
    /// repeat was accepted again after roughly one second; the Bloom filter has no
    /// such eviction.
    #[test]
    fn ivs_survive_a_full_generation_of_traffic() {
        let mut w = IvReplayWindow::default();
        let base = 7 * IV_REPLAY_BUCKET_MS + 1_234;
        const N: u32 = 8_192;
        for i in 0..N {
            assert!(w.first_seen(iv(i), base + u64::from(i % 1_000)));
        }
        for i in 0..N {
            assert!(
                !w.first_seen(iv(i), base + 1_000),
                "IV {i} was evicted inside the generation"
            );
        }
    }

    /// A replayed IV is caught in this generation and the previous one, and
    /// is forgotten once two generations have passed.
    #[test]
    fn duplicate_iv_is_caught_for_two_generations() {
        let mut w = IvReplayWindow::default();
        let base = 3 * IV_REPLAY_BUCKET_MS;
        let seen = [7u8; 16];
        assert!(w.first_seen(seen, base));
        assert!(!w.first_seen(seen, base + IV_REPLAY_BUCKET_MS / 2));
        assert!(
            !w.first_seen(seen, base + IV_REPLAY_BUCKET_MS),
            "the previous generation still remembers the IV"
        );
        assert!(
            w.first_seen(seen, base + 2 * IV_REPLAY_BUCKET_MS),
            "two generations later the IV is forgotten"
        );
        assert!(w.first_seen([8u8; 16], base + 2 * IV_REPLAY_BUCKET_MS));
    }

    /// A clock jump must not leave stale generations behind, so the filter
    /// begins empty after any gap.
    #[test]
    fn clock_gap_clears_both_generations() {
        let mut w = IvReplayWindow::default();
        let base = 5 * IV_REPLAY_BUCKET_MS;
        let seen = [4u8; 16];
        assert!(w.first_seen(seen, base));
        assert!(
            w.first_seen(seen, base + 4 * IV_REPLAY_BUCKET_MS),
            "a gap must drop stale generations"
        );
    }

    /// The sizing test verifies that after a full generation of inserts,
    /// fresh IVs stay clear of false positives; the earlier table's eviction
    /// dropped valid cells, and the Bloom filter must not repeat that
    /// failure.
    #[test]
    fn sizing_keeps_iv_false_positives_at_bay() {
        let mut w = IvReplayWindow::default();
        let base = 9 * IV_REPLAY_BUCKET_MS;
        for i in 0..20_000u32 {
            // A collision during the fill costs only the one cell involved;
            // the measurement asks how many fresh IVs the full filter
            // rejects.
            let _ = w.first_seen(iv(i), base);
        }
        let fp = (20_000..21_000u32)
            .filter(|&i| !w.first_seen(iv(i), base))
            .count();
        assert!(fp <= 3, "false positives too high: {fp}/1000");
    }

    /// At 4 000 IVs per second across 32 shards, or roughly 75 000 IVs per shard
    /// per 10-minute generation, the resized `2^21`-bit window keeps false
    /// positives well below 0.15% while preserving 100% replay detection across the
    /// generation boundary, including the effect of lazy bucket allocation.
    #[test]
    fn perf01_iv_replay_low_fp_at_4000_ivs_per_shard_and_generation_boundary() {
        let mut w = IvReplayWindow::default();
        let base = 10 * IV_REPLAY_BUCKET_MS;
        const PER_SHARD_GEN: u32 = 75_000;
        let mut fp_gen1 = 0usize;
        for i in 0..PER_SHARD_GEN {
            if !w.first_seen(iv(i), base + u64::from(i % 60_000)) {
                fp_gen1 += 1;
            }
        }
        assert!(
            fp_gen1 < 100,
            "gen-1 false positives too high at 4 000 IV/s equivalent: {fp_gen1}/{PER_SHARD_GEN}"
        );
        // At the generation boundary, replays from the end of generation 10
        // must be caught in generation 11.
        let next_gen = base + IV_REPLAY_BUCKET_MS;
        for i in (PER_SHARD_GEN - 500)..PER_SHARD_GEN {
            assert!(
                !w.first_seen(iv(i), next_gen + 10),
                "IV replay missed across generation boundary for {i}"
            );
        }
        // Fresh IVs in generation 11, with generation 10 full, must stay
        // below 0.2%.
        const PROBES: u32 = 10_000;
        let fp_gen2 = (PER_SHARD_GEN..PER_SHARD_GEN + PROBES)
            .filter(|&i| !w.first_seen(iv(i), next_gen + 1_000))
            .count();
        assert!(
            fp_gen2 <= 20,
            "gen-2 false positives too high: {fp_gen2}/{PROBES}"
        );
    }
}
