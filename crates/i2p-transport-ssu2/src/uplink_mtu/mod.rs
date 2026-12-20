//! A consensus estimator of the WAN uplink MTU we call our own.
//!
//! Every established SSU2 session sends dedicated empty Padding-Pings along the
//! path to its peer; when several peers in *different* subnets agree upon the same
//! low ceiling, the hand that restrains us is our own uplink -- PPPoE behind an
//! Ethernet router, 6in4, a VPN, an IPv6 RA cap -- rather than any of those peers.
//! Per address family the estimator holds a small deduplicated window of such
//! results and obeys the maximum rule: **one** peer that proves the configured
//! ceiling dissolves the inferred cap entirely, whereas a cap demands several
//! independent witnesses, for a single slow or narrow peer must never lower the
//! estimate of our own uplink (rule 4).
//!
//! Every `now_ms` below is a **monotonic** millisecond timestamp, so that sample
//! ages and the re-probe interval survive a `SystemTime` correction without
//! expiring every witness at once.

use crate::wire::{SSU2_MAX_PACKET_SIZE, SSU2_MIN_PACKET_SIZE};
use std::collections::VecDeque;
use std::net::IpAddr;

/// Upper bound, per address family, on the distinct-subnet samples retained.
const MAX_UPLINK_SAMPLES: usize = 16;
/// Number of independent subnets that must agree before a below-ceiling result is
/// trusted.
const MIN_UPLINK_SAMPLES: usize = 4;
/// Lifetime for which a single sample remains authoritative.
const UPLINK_SAMPLE_TTL_MS: u64 = 30 * 60 * 1000;
/// Once a ceiling has been inferred, a full re-probe becomes due every 15 minutes.
const UPLINK_REPROBE_INTERVAL_MS: u64 = 15 * 60 * 1000;

/// A single observation that a peer's path carried `proven_mtu` bytes; because it is
/// keyed by the peer's subnet, several hosts behind one network together cast but one
/// vote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct UplinkSample {
    prefix: u128,
    proven_mtu: usize,
    /// Monotonic millisecond instant at which the sample was observed.
    at_ms: u64,
}

/// The per-family consensus estimator described in the module docs.
///
/// `base_mtu` is the path MTU configured for this family, which [`SpecUdp`] keeps in
/// sync through `set_mtu`; whatever lies below that figure is evidence about the uplink
/// itself, and nothing more.
///
/// [`SpecUdp`]: crate::transport::SpecUdp
#[derive(Debug, Clone)]
pub(crate) struct UplinkMtuEstimator {
    base_mtu: usize,
    samples: VecDeque<UplinkSample>,
    inferred: Option<usize>,
    /// Monotonic millisecond instant of the last full-range re-probe, or `0` if none
    /// has yet occurred.
    last_reprobe_ms: u64,
}

impl UplinkMtuEstimator {
    pub(crate) fn new(base_mtu: usize) -> Self {
        Self {
            base_mtu,
            samples: VecDeque::new(),
            inferred: None,
            last_reprobe_ms: 0,
        }
    }

    /// Follows a configuration change of the base path MTU: the samples already kept
    /// remain valid observations, while the re-probe clock starts over so that the new
    /// configuration receives a fresh full-range scan without waiting out the old
    /// interval.
    pub(crate) fn set_base_mtu(&mut self, base_mtu: usize) {
        if self.base_mtu == base_mtu {
            return;
        }
        self.base_mtu = base_mtu;
        self.last_reprobe_ms = 0;
    }

    /// Records one proven ceiling for a peer and returns the consensus in force
    /// afterwards.
    pub(crate) fn observe(
        &mut self,
        peer_ip: IpAddr,
        proven_mtu: usize,
        now_ms: u64,
    ) -> Option<usize> {
        self.prune(now_ms);
        let prefix = subnet_prefix(peer_ip);
        let proven_mtu = proven_mtu.clamp(SSU2_MIN_PACKET_SIZE, SSU2_MAX_PACKET_SIZE);
        // Each subnet speaks with one voice, so the existing entry is refreshed rather
        // than stacking further hosts behind the same router.
        self.samples.retain(|s| s.prefix != prefix);
        self.samples.push_back(UplinkSample {
            prefix,
            proven_mtu,
            at_ms: now_ms,
        });
        while self.samples.len() > MAX_UPLINK_SAMPLES {
            self.samples.pop_front();
        }
        self.inferred = self.compute();
        self.inferred
    }

    /// Returns the consensus for the current window, dropping every expired sample
    /// along the way.
    pub(crate) fn infer(&mut self, now_ms: u64) -> Option<usize> {
        self.prune(now_ms);
        self.inferred = self.compute();
        self.inferred
    }

    /// Counts the distinct subnets currently held in the window, for snapshots and
    /// diagnostics.
    pub(crate) fn sample_count(&mut self, now_ms: u64) -> usize {
        self.prune(now_ms);
        self.samples.len()
    }

    /// Presents a read-only view of the consensus: `(inferred ceiling, live samples)`.
    ///
    /// Unlike [`Self::infer`], this neither prunes nor stores anything and never
    /// notifies the uplink callback, so `/api/status` can consult it without
    /// disturbing the estimator.
    pub(crate) fn peek(&self, now_ms: u64) -> (Option<usize>, usize) {
        let mut count = 0usize;
        let mut max = 0usize;
        let mut proves_base = false;
        for s in &self.samples {
            if now_ms.saturating_sub(s.at_ms) >= UPLINK_SAMPLE_TTL_MS {
                continue;
            }
            count += 1;
            if s.proven_mtu >= self.base_mtu {
                proves_base = true;
            } else {
                max = max.max(s.proven_mtu);
            }
        }
        let consensus = (count >= MIN_UPLINK_SAMPLES && !proves_base).then_some(max);
        (consensus, count)
    }

    /// Tells whether enough independent subnets (`>= MIN_UPLINK_SAMPLES`) have been
    /// measured to know our own uplink ceiling, whether that ceiling lies below
    /// `base_mtu` or rests at the full `base_mtu`.
    pub(crate) fn has_consensus(&self, now_ms: u64) -> bool {
        self.peek(now_ms).1 >= MIN_UPLINK_SAMPLES
    }

    /// Drops every witness: once a network interface or socket has changed, the old
    /// samples describe a path that no longer exists, and the re-probe ticket
    /// begins again alongside them.
    pub(crate) fn reset(&mut self) {
        self.samples.clear();
        self.inferred = None;
        self.last_reprobe_ms = 0;
    }

    /// Tells whether a new session may again scan up to the configured base MTU: while
    /// a ceiling is inferred, at most one full-range re-probe is allowed per interval,
    /// so that a removed PPPoE, 6in4 or VPN limit lifts itself as soon as a single ping
    /// proves the base size.
    pub(crate) fn allow_full_scan(&mut self, now_ms: u64) -> bool {
        if self.infer(now_ms).is_none() {
            return false;
        }
        if self.last_reprobe_ms != 0
            && now_ms.saturating_sub(self.last_reprobe_ms) < UPLINK_REPROBE_INTERVAL_MS
        {
            return false;
        }
        self.last_reprobe_ms = now_ms;
        true
    }

    fn prune(&mut self, now_ms: u64) {
        self.samples
            .retain(|s| now_ms.saturating_sub(s.at_ms) < UPLINK_SAMPLE_TTL_MS);
    }

    fn compute(&self) -> Option<usize> {
        // A single witness at or above the configured ceiling proves that the uplink
        // carries the base size, leaving nothing capped below it.
        if self.samples.iter().any(|s| s.proven_mtu >= self.base_mtu) {
            return None;
        }
        if self.samples.len() < MIN_UPLINK_SAMPLES {
            return None;
        }
        self.samples.iter().map(|s| s.proven_mtu).max()
    }
}

/// Deduplication key of a sample, being `/16` for IPv4 and `/32` for IPv6.
fn subnet_prefix(ip: IpAddr) -> u128 {
    match ip {
        IpAddr::V4(v4) => u128::from(u32::from(v4) >> 16),
        IpAddr::V6(v6) => u128::from(v6) >> 96,
    }
}

#[cfg(test)]
mod tests;
