//! Floodfill selection for lookups and publications, as prepared.
//!
//! `NetDb::closest_floodfills` orders candidates by XOR distance alone, which is the
//! right primary key for Kademlia routing, yet it leaves unread two facts the profiles
//! already know: a floodfill may be **dead**, unreachable or duplicated on a host, or
//! **chronically silent**, asked and never heard from again. Sending a LeaseSet to
//! three dead floodfills spends a whole publication cycle, and a lookup that walks
//! through them burns the time budget it was given.
//!
//! [`select_floodfills`] keeps distance as the primary order and lets peers marked bad
//! by their profiles fall to a fallback tail, so that:
//!
//! * A healthy NetDB yields healthy peers only, still in XOR order.
//! * A thin NetDB still yields *something*, since refusing to ask anyone would be
//!   worse than asking a slow peer, the same "prefer healthy, never starve" rule
//!   the tunnel pool keeps.
//!
//! The lookup-success EWMA (`PeerProfiles::record_lookup`) is the tie-breaker
//! requests: it never reorders peers whose distances differ and decides only which
//! of them are demoted.

use crate::context::RouterContext;
use crate::profiles::PeerProfiles;
use i2p_core::router_info::RouterInfo;
use i2p_netdb::floodfill::{daily_routing_key, find_closest};
use i2p_netdb::NetDb;
use std::collections::HashSet;

/// Extra candidates are fetched beyond `want`, so that excluded and demoted peers can
/// be skipped without a second pass through the NetDB.
const SLACK: usize = 4;

/// Returns up to `want` floodfills closest to `target`, with healthy peers first.
/// `excluded` names the RouterHashes to omit outright, such as peers a lookup has
/// already questioned, and the result never contains a duplicate or an excluded hash.
pub(crate) async fn select_floodfills(
    ctx: &RouterContext,
    netdb: &NetDb,
    target: &[u8; 32],
    want: usize,
    excluded: &[[u8; 32]],
) -> Vec<RouterInfo> {
    let excluded: HashSet<[u8; 32]> = excluded.iter().copied().collect();
    select_floodfills_avoiding(ctx, netdb, target, want, &excluded).await
}

/// Variant of [`select_floodfills`] that receives the exclusion list already
/// resolved into a set: a `DatabaseLookup` may carry up to 512 exclusions, and the
/// caller checks the same list against the exploratory candidate scan, so building
/// the set once is part of the fix.
pub(crate) async fn select_floodfills_avoiding(
    ctx: &RouterContext,
    netdb: &NetDb,
    target: &[u8; 32],
    want: usize,
    excluded: &HashSet<[u8; 32]>,
) -> Vec<RouterInfo> {
    if want == 0 {
        return Vec::new();
    }
    let profiles = ctx.profiles();
    // Blocklisted RouterHashes are excluded outright, and Sybil-flagged floodfills are
    // kept out of primary selection, falling back to them only when the entire
    // unflagged floodfill index cannot satisfy `want`, because a lookup must never
    // starve.
    let blocked = ctx.blocklist().blocked_hashes();
    let sybil_flagged = ctx.sybil().flagged_snapshot();
    let mut hard_excluded;
    let hard_ref: &HashSet<[u8; 32]> = if blocked.is_empty() {
        excluded
    } else {
        hard_excluded = excluded.clone();
        hard_excluded.extend(blocked);
        &hard_excluded
    };
    let mut primary_excluded;
    let primary_ref: &HashSet<[u8; 32]> = if sybil_flagged.is_empty() {
        hard_ref
    } else {
        primary_excluded = hard_ref.clone();
        primary_excluded.extend(sybil_flagged.iter().copied());
        &primary_excluded
    };
    // A single lock covers the whole pass, following pattern, whereas the per-peer
    // accessor would take the profile mutex once for every candidate; the result is
    // only a hint, since `rank_floodfills` re-checks the peers it is about to
    // return.
    let hint = profiles.flood_avoid_snapshot().await;
    let mut picked = rank_floodfills(profiles, netdb, target, want, primary_ref, &hint).await;
    if picked.len() < want && !sybil_flagged.is_empty() {
        let mut fallback_excl = hard_ref.clone();
        fallback_excl.extend(picked.iter().map(|ri| *ri.identity.ident_hash()));
        let extra = rank_floodfills(
            profiles,
            netdb,
            target,
            want - picked.len(),
            &fallback_excl,
            &hint,
        )
        .await;
        picked.extend(extra);
    }
    picked
}

/// The selection itself ranks by distance, demotes those peers marked by the `hint`,
/// and then re-checks each winner against the live profile state before returning it.
///
/// The hint is deliberately a parameter: it is only a snapshot, and a peer's state
/// can change between taking it and asking the peer, while keeping that snapshot
/// outside the algorithm also lets a test prove that a stale hint cannot hide a
/// current exclusion.
///
/// When the near candidate pool is used up, as 512 exclusions can cover it
/// entirely, the top-up ranks **only the eligible floodfill index** through
/// [`NetDb::floodfill_hashes`], never sorting the whole NetDB and never allowing a
/// plain router into the result.
pub(crate) async fn rank_floodfills(
    profiles: &PeerProfiles,
    netdb: &NetDb,
    target: &[u8; 32],
    want: usize,
    excluded: &HashSet<[u8; 32]>,
    hint: &HashSet<[u8; 32]>,
) -> Vec<RouterInfo> {
    if want == 0 {
        return Vec::new();
    }
    let candidates = netdb
        .closest_floodfill_hashes(target, want + SLACK + excluded.len().min(8))
        .await;
    let mut healthy: Vec<[u8; 32]> = Vec::with_capacity(want);
    let mut fallback: Vec<[u8; 32]> = Vec::new();
    let mut seen: HashSet<[u8; 32]> = HashSet::with_capacity(candidates.len());
    for hash in candidates {
        if excluded.contains(&hash) || !seen.insert(hash) {
            continue;
        }
        if hint.contains(&hash) {
            fallback.push(hash);
        } else {
            healthy.push(hash);
        }
    }
    // Distance order is preserved inside both lists: healthy peers always receive the
    // first chance at the available slots, and hinted peers fill only what remains. The
    // healthy list is kept whole because the live re-check below may demote one of its
    // first `want` entries, leaving the next candidate to take that vacated place.
    let mut picked: Vec<[u8; 32]> = Vec::with_capacity(want);
    let mut demoted: Vec<[u8; 32]> = Vec::new();
    for hash in healthy.into_iter().chain(fallback) {
        if picked.len() == want {
            break;
        }
        if profiles.flood_avoid_now(&hash).await {
            demoted.push(hash);
        } else {
            picked.push(hash);
        }
    }
    // When the bounded near pool has not filled the request, the remaining slots
    // are ranked over the floodfill subset alone through its hash index rather than
    // touching every stored router.
    if picked.len() + demoted.len() < want {
        let mut covered: HashSet<[u8; 32]> = picked
            .iter()
            .chain(demoted.iter())
            .copied()
            .collect();
        covered.extend(seen);
        let rest: Vec<[u8; 32]> = netdb
            .floodfill_hashes()
            .await
            .into_iter()
            .filter(|hash| !excluded.contains(hash) && !covered.contains(hash))
            .collect();
        let dht_key = daily_routing_key(target);
        let need = want - picked.len() - demoted.len();
        for hash in find_closest(&dht_key, &rest, need) {
            demoted.push(hash);
        }
    }
    // The selector never starves: on a thin NetDB, asking a demoted peer is better
    // than asking nobody.
    if picked.len() < want {
        let need = want - picked.len();
        picked.extend(demoted.into_iter().take(need));
    }
    // Decode/fetch `RouterInfo` only for the final `want` selected winners,
    // preserving their exact ranked order.
    let mut by_hash: std::collections::HashMap<[u8; 32], RouterInfo> = netdb
        .get_many(&picked)
        .await
        .into_iter()
        .map(|ri| (*ri.identity.ident_hash(), ri))
        .collect();
    picked
        .into_iter()
        .filter_map(|h| by_hash.remove(&h))
        .collect()
}

#[cfg(test)]
mod tests;
