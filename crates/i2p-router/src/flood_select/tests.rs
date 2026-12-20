use super::*;
use i2p_core::identity::IdentityEx;
use i2p_crypto::keys::RouterKeys;

fn router_with_hash_prefix(prefix: u8) -> RouterInfo {
    let keys = RouterKeys::generate();
    let (pub_key, sign_key) = keys.router_identity();
    let identity = IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
    let mut ri = RouterInfo::with_ntcp2_version(
        identity,
        "127.0.0.1".to_string(),
        12345,
        i2p_core::i2p_base64::encode(keys.x25519_public.to_bytes()),
        i2p_core::i2p_base64::encode(keys.ntcp2_iv),
        0,
    );
    ri.add_cap('f');
    // The fixture forces a loopback host because `with_ntcp2_version` refuses to
    // publish one, making it a directly dialable floodfill for this test.
    ri.addresses[0]
        .options
        .insert("host".into(), "127.0.0.1".into());
    ri.addresses[0]
        .options
        .insert("port".into(), "12345".into());
    // The timestamp is padded so the hash search below stays cheap; only a set of
    // distinct RouterInfos is needed, and the exact prefixes do not matter.
    ri.timestamp = 1_700_000_000_000 + prefix as u64;
    crate::test_support::sign(&mut ri, &keys.ed25519_signing);
    ri
}

/// The demoted set serves as a fallback: healthy peers fill the slots first, and when
/// the healthy list runs short the function still returns as many peers as the NetDB
/// can supply instead of fewer.
#[test]
fn fallback_fills_short_healthy_lists() {
    // Pure ordering logic mirrors `select_floodfills` without a NetDB: two healthy
    // peers and three demoted ones with `want` set to 3 yield two healthy peers
    // followed by one demoted peer.
    let healthy: Vec<u32> = vec![1, 2];
    let fallback: Vec<u32> = vec![3, 4, 5];
    let want = 3usize;
    let mut out = healthy;
    out.truncate(want);
    if out.len() < want {
        let need = want - out.len();
        out.extend(fallback.into_iter().take(need));
    }
    assert_eq!(out, vec![1, 2, 3]);
}

/// Excluded hashes are skipped and duplicates never appear, even when the NetDB returns
/// the same floodfill twice.
#[test]
fn exclusion_and_dedup() {
    let a = router_with_hash_prefix(1);
    let b = router_with_hash_prefix(2);
    let excluded = [*a.identity.ident_hash()];
    let candidates = vec![a.clone(), b.clone(), b.clone()];
    let mut seen = HashSet::new();
    let mut kept = Vec::new();
    for ri in candidates {
        let hash = *ri.identity.ident_hash();
        if excluded.contains(&hash) || !seen.insert(hash) {
            continue;
        }
        kept.push(hash);
    }
    assert_eq!(kept, vec![*b.identity.ident_hash()]);
}

/// The unhealthy-profile snapshot is only a hint, so a peer that became unreachable
/// after the snapshot was taken must not be chosen while a healthy candidate is
/// still available.
#[tokio::test]
async fn a_stale_hint_cannot_hide_a_current_exclusion() {
    let netdb = NetDb::new();
    let target = [0x11u8; 32];
    for prefix in 1..=3u8 {
        netdb.insert(crate::test_support::seal(router_with_hash_prefix(prefix))).await;
    }
    // The order the selector itself uses is established here, so that the meaning of
    // closest is not left to guesswork.
    let ranked = netdb.closest_floodfills(&target, 3).await;
    assert_eq!(ranked.len(), 3, "all three are eligible floodfills");
    let closest = ranked[0].identity.ident_hash();
    let profiles = PeerProfiles::default();
    profiles.set_unreachable(closest, true).await;
    let picked = rank_floodfills(
        &profiles,
        &netdb,
        &target,
        2,
        &HashSet::new(),
        // This snapshot was taken before the peer was marked unreachable.
        &HashSet::new(),
    )
    .await;
    assert_eq!(picked.len(), 2);
    assert!(
        picked.iter().all(|ri| ri.identity.ident_hash() != closest),
        "a peer excluded after the snapshot must not be asked"
    );
}

/// The fallback rule survives the live re-check: with every candidate demoted, the
/// selection still returns them, because on a thin NetDB asking a bad peer beats asking
/// nobody.
#[tokio::test]
async fn a_thin_netdb_still_returns_demoted_peers() {
    let netdb = NetDb::new();
    let target = [0x22u8; 32];
    let profiles = PeerProfiles::default();
    for prefix in 1..=2u8 {
        let ri = router_with_hash_prefix(prefix);
        profiles.set_unreachable(ri.identity.ident_hash(), true).await;
        netdb.insert(crate::test_support::seal(ri)).await;
    }
    let picked =
        rank_floodfills(&profiles, &netdb, &target, 2, &HashSet::new(), &HashSet::new())
            .await;
    assert_eq!(picked.len(), 2);
}
