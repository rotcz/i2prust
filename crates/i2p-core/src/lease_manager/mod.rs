//! Lease selection and republish policy for a local destination.
//!
//! A destination receives through a handful of inbound tunnels, and each of
//! them becomes a lease in its LeaseSet2, described by a gateway, a tunnel
//! identifier and an absolute end date. As tunnels are built and expire, the
//! lease set must be refreshed and republished before the cached copies held
//! by senders expire.
//!
//! The policy is deterministic:
//! - freshly built leases are merged with the still-valid old ones, so that
//!   senders using the previous lease set keep working, while expired leases
//!   are dropped;
//! - at most [`MAX_LEASES`] leases are kept, preferring the later end dates;
//! - a republication is due when the set has changed or when the current
//!   lease set approaches expiry ([`PUBLISH_BEFORE_EXPIRY_SECS`]).

use crate::ls2::Lease2;

/// The default lease lifetime of ten minutes, the published lease set expiration interval.
pub const DEFAULT_LEASE_LIFETIME_SECS: u32 = 600;
/// The number of seconds remaining before expiry below which a republication becomes due.
pub const PUBLISH_BEFORE_EXPIRY_SECS: u32 = 60;
/// The maximum number of leases in a lease set, the limit set by LS2.
pub const MAX_LEASES: usize = 16;

/// The leases of the last published lease set, remembered together with the time of their publication.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Published {
    leases: Vec<Lease2>,
    published_secs: u32,
}

/// The lease rotation state of one local destination, holding the active leases and the last publication.
#[derive(Debug, Clone)]
pub struct LeaseManager {
    leases: Vec<Lease2>,
    lifetime_secs: u32,
    published: Option<Published>,
}

impl LeaseManager {
    pub fn new(lifetime_secs: u32) -> Self {
        Self {
            leases: Vec::new(),
            lifetime_secs: lifetime_secs.max(1),
            published: None,
        }
    }

    /// The lease lifetime used when publishing, so that the set expires at `published + lifetime`.
    pub fn lifetime_secs(&self) -> u32 {
        self.lifetime_secs
    }

    /// The current leases, of which only valid ones are kept; the list may be empty.
    pub fn leases(&self) -> &[Lease2] {
        &self.leases
    }

    /// Reports whether at least one lease is currently usable.
    pub fn has_leases(&self) -> bool {
        !self.leases.is_empty()
    }

    /// Merges candidate leases from freshly built inbound tunnels into the
    /// active set, keeping the still-valid old leases and dropping the expired
    /// ones. Returns `true` when the effective set has changed.
    pub fn update(&mut self, candidates: &[Lease2], now_secs: u64) -> bool {
        let mut merged: Vec<Lease2> = self
            .leases
            .iter()
            .filter(|l| l.is_valid_at(now_secs))
            .copied()
            .collect();
        for c in candidates {
            if !c.is_valid_at(now_secs) {
                continue;
            }
            if !merged
                .iter()
                .any(|l| l.gateway == c.gateway && l.tunnel_id == c.tunnel_id)
            {
                merged.push(*c);
            }
        }
        if merged.len() > MAX_LEASES {
            merged.sort_by_key(|l| std::cmp::Reverse(l.end_secs));
            merged.truncate(MAX_LEASES);
        }
        let changed = merged != self.leases;
        self.leases = merged;
        changed
    }

    /// Updates the set by liveness pruning: the active set becomes exactly the
    /// valid candidates, so the leases of failed or removed inbound tunnels
    /// disappear at once instead of lingering until their end date. Candidate
    /// end dates derive from the time at which each tunnel was established, so
    /// an unchanged live set compares equal and does not trigger a
    /// republication. Returns `true` when the set has changed.
    pub fn update_live(&mut self, candidates: &[Lease2], now_secs: u64) -> bool {
        let mut next: Vec<Lease2> = Vec::with_capacity(candidates.len());
        for c in candidates {
            if !c.is_valid_at(now_secs) {
                continue;
            }
            if !next
                .iter()
                .any(|l| l.gateway == c.gateway && l.tunnel_id == c.tunnel_id)
            {
                next.push(*c);
            }
        }
        if next.len() > MAX_LEASES {
            next.sort_by_key(|l| std::cmp::Reverse(l.end_secs));
            next.truncate(MAX_LEASES);
        }
        let changed = next != self.leases;
        self.leases = next;
        changed
    }

    /// Reports whether a publication or republication is due at `now_secs`:
    /// the set has never been published, it has changed since the last
    /// publication, or its expiry is near.
    pub fn should_publish(&self, now_secs: u64) -> bool {
        if self.leases.is_empty() {
            return false;
        }
        match &self.published {
            None => true,
            Some(p) => {
                if p.leases != self.leases {
                    return true;
                }
                let expires = p.published_secs as u64 + self.lifetime_secs as u64;
                now_secs + PUBLISH_BEFORE_EXPIRY_SECS as u64 >= expires
            }
        }
    }

    /// The time at which the current lease set was last published, in seconds
    /// since the Unix epoch, if it was published at all.
    ///
    /// This read-only view serves the console's Services tab: `None` means
    /// that the set has never been delivered to the floodfills, or that a
    /// failed delivery reset the record, and not that the destination is
    /// offline.
    pub fn published_secs(&self) -> Option<u32> {
        self.published.as_ref().map(|p| p.published_secs)
    }

    /// Records that the current lease set was published at `published_secs`.
    pub fn mark_published(&mut self, published_secs: u32) {
        self.published = Some(Published {
            leases: self.leases.clone(),
            published_secs,
        });
    }

    /// Forgets the last publication attempt, which is used when the lease set
    /// could not actually be delivered, for instance because no live session
    /// with the floodfills existed yet; the next maintenance tick will then
    /// retry.
    pub fn mark_unpublished(&mut self) {
        self.published = None;
    }
}

#[cfg(test)]
mod tests;
