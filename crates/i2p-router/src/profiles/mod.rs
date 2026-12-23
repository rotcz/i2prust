//! Peer profiles, kept under the peer's RouterHash and persisted to
//! `peerProfiles.json` across restarts.
//!
//! Each profile remembers how a peer has taken part in tunnel building -- how
//! many requests it agreed to, how many it declined, and how many received no
//! reply at all -- together with what the router has learned of its
//! reachability. Selection consults [`PeerProfiles::is_bad`] and
//! [`PeerProfiles::is_unreachable`] before offering a hop, just as the
//! reference implementation refuses any peer whose profile is bad, and the
//! profile follows the peer through quiet hours and active ones so that a
//! single bad afternoon does not outweigh a reliable history.

use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::sync::Mutex;

/// The window, in seconds, during which a recent decline marks a peer as bad,
/// fixed at 330 seconds.
const DECLINED_RECENTLY_INTERVAL: u64 = 330;
/// The window, in seconds, during which an unreachable marker remains active,
/// fixed at 480 seconds.
const UNREACHABLE_INTERVAL: u64 = 480;
/// The persistence interval of 22 minutes: on each pass, in-memory profiles
/// untouched for longer are dropped, and this router prunes them from the
/// organizer tick rather than during a disk write.
const PROFILE_IDLE_PRUNE_SECS: u64 = 22 * 60;
/// The baseline capacity value given to peers about whom nothing is known;
/// the selection threshold is never allowed to fall below this value.
const CAPACITY_GROWTH_FACTOR: f32 = 5.0;
// Capacity penalties and bonuses, kept in 1:1 proportion to the reference
// constants: a new profile loses 4.0, an established connection gains 0.65,
// an unreachable peer loses 2.0, bandwidth class `L` loses 1.0, and a recent
// send success gains 1.0.
const CAP_PENALTY_NEW: f32 = 4.0;
const CAP_BONUS_ESTABLISHED: f32 = 0.65;
const CAP_PENALTY_UNREACHABLE: f32 = 2.0;
const CAP_PENALTY_L_CAP: f32 = 1.0;
const CAP_BONUS_LAST_SEND_SUCCESS: f32 = 1.0;
/// The reorganize window of 351 seconds: a rejection inside this interval
/// halves the 10-minute capacity estimate.
const CAP_REORGANIZE_TIME_LONG_SECS: u64 = 351;
/// The minimum number of high-capacity peers the organizer expects before it
/// trusts the mean, set to 10.
const MIN_HIGH_CAPACITY_PEERS: usize = 10;
/// The absolute ceiling on high-capacity peers used when averaging speed, set
/// to 150.
const MAX_HIGH_CAP_PEERS: usize = 150;
/// The smoothing factor, trust threshold, and demotion threshold of the floodfill
/// lookup-success EWMA: the estimate is smoothed by 0.25, trusted after 3 samples,
/// and considered poor below 0.5.
const LOOKUP_EWMA_ALPHA: f32 = 0.25;
const LOOKUP_SAMPLES_FOR_TRUST: u32 = 3;
const LOOKUP_POOR_THRESHOLD: f32 = 0.5;

fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// Ranks advertised bandwidth-class letters from `K` at 12 KBps through `X`
/// for unlimited service, with 0 reserved for an unknown class.
fn bw_class_rank(c: char) -> u8 {
    match c {
        'K' => 1,
        'L' => 2,
        'M' => 3,
        'N' => 4,
        'O' => 5,
        'P' => 6,
        'X' => 7,
        _ => 0,
    }
}

/// Fetches or creates a profile, stamping the first-seen time when the
/// profile is new and the access time on every touch.
fn entry<'a>(map: &'a mut HashMap<[u8; 32], PeerProfile>, pk: &[u8; 32]) -> &'a mut PeerProfile {
    let now = now_secs();
    let p = map.entry(*pk).or_default();
    if p.first_seen_secs == 0 {
        p.first_seen_secs = now;
    }
    p.last_access_secs = now;
    p
}

/// The half-life of a lookup penalty after its last sample, fixed at 30 minutes.
///
/// The EWMA is refreshed only when a lookup finishes, so a floodfill that
/// looked bad during a local tunnel outage could remain demoted indefinitely.
/// The penalty now fades toward "unknown or good" by half every half-life,
/// and the next real sample takes over again.
const LOOKUP_PENALTY_DECAY_SECS: u64 = 30 * 60;

/// The floodfill-avoidance verdict for one peer: it is avoided when unreachable,
/// duplicated, or marked by a poor lookup-success EWMA. The parameter is `&mut`
/// because `PeerProfile::unreachable_at` expires a stale marker and the EWMA fades
/// with the passage of time.
fn flood_avoiding(p: &mut PeerProfile, now: u64) -> bool {
    let down = p.unreachable_at(now) || p.duplicated;
    if p.lookup_samples >= LOOKUP_SAMPLES_FOR_TRUST {
        let half_lives = (now.saturating_sub(p.lookup_last_sample_secs)
            / LOOKUP_PENALTY_DECAY_SECS)
            .min(8) as i32;
        if half_lives > 0 {
            let factor = 0.5f32.powi(half_lives);
            p.lookup_ewma = 1.0 - (1.0 - p.lookup_ewma) * factor;
            p.lookup_last_sample_secs = now;
        }
    }
    let poor =
        p.lookup_samples >= LOOKUP_SAMPLES_FOR_TRUST && p.lookup_ewma < LOOKUP_POOR_THRESHOLD;
    down || poor
}

/// Learns the capabilities advertised in a RouterInfo `caps` string: the
/// bandwidth class from `K` through `X`, the floodfill flag `f`, and the
/// reject-all congestion cap `G`.
///
/// `G` is a transient congestion cap (Proposal 162), so a fresh non-empty `caps`
/// string without `G` clears a previously latched `rejected_all` flag.
fn learn_caps(p: &mut PeerProfile, caps: &str) {
    if caps.is_empty() {
        return;
    }
    let mut has_g = false;
    for c in caps.chars() {
        if bw_class_rank(c) > p.bw_rank() {
            p.bw_class = c;
        }
        if c == 'f' || c == 'F' {
            p.is_floodfill_peer = true;
        }
        if c == 'G' {
            // The reject-all congestion cap `G` removes all capacity, leaving
            // the peer with none to offer.
            has_g = true;
        }
    }
    p.rejected_all = has_g;
}

/// Appends a build outcome to the rolling history window, dropping the oldest
/// events once the window reaches its cap.
fn push_build_event(p: &mut PeerProfile, now: u64, outcome: BuildOutcome) {
    const BUILD_EVENT_CAP: usize = 512;
    if p.build_events.len() >= BUILD_EVENT_CAP {
        p.build_events.pop_front();
    }
    p.build_events.push_back((now, outcome));
}

/// One test-failure point ages out after 600 seconds of quiet.
const TEST_FAIL_DECAY_SECS: u64 = 600;

/// Ages out the test-failure penalty before a new one is charged.
///
/// The reference implementation does not charge peers for tunnel-test
/// timeouts at all, but this router does, because a hop that accepts builds
/// and then drops test traffic must not keep being chosen (live51). That
/// penalty was once a **lifetime** counter, so a peer with one bad hour
/// remained penalized for the rest of the run, and at the observed 43%
/// test-failure rate the candidate set steadily shrank. Decaying one point
/// per `TEST_FAIL_DECAY_SECS` preserves the "recent behaviour" intent for
/// which the skip rule was written.
fn decay_test_fails(p: &mut PeerProfile, now: u64) {
    if p.last_test_fail_secs == 0 {
        p.tunnel_test_fails = 0;
        return;
    }
    let quiet = now.saturating_sub(p.last_test_fail_secs);
    let decay = (quiet / TEST_FAIL_DECAY_SECS) as u32;
    p.tunnel_test_fails = p.tunnel_test_fails.saturating_sub(decay);
}

/// Per-peer statistics, mirroring the fields a router profile keeps.
#[derive(Clone, Debug, Default)]
pub struct PeerProfile {
    /// The number of tunnels this peer agreed to participate in.
    pub tunnels_agreed: u32,
    /// The number of tunnels this peer declined.
    pub tunnels_declined: u32,
    /// Tunnel-test timeouts attributed to this hop, a deliberate departure
    /// from the reference behaviour because test failures feed selection
    /// here. The count stays separate from `tunnels_declined` so the
    /// Profiling tab still reports true build declines, while
    /// [`PeerProfile::is_bad_roll`] adds them when deciding to skip the peer.
    pub tunnel_test_fails: u32,
    /// When `tunnel_test_fails` was last charged, in seconds since the epoch,
    /// or 0 when it never was. The timestamp drives the time decay of the
    /// penalty, so the count reflects recent behaviour rather than the whole
    /// run.
    last_test_fail_secs: u64,
    /// Build requests that went unanswered, each weighted by `1/len`.
    pub tunnels_non_replied: f32,
    /// The last decline time in seconds since the epoch, or 0 when there was
    /// none.
    last_decline_secs: u64,
    /// The last unreachable time in seconds since the epoch, or 0 when there
    /// was none.
    last_unreachable_secs: u64,
    /// Whether a successful connection, incoming or outgoing, has ever been
    /// seen.
    pub has_connected: bool,
    /// The number of consecutive failed connection attempts made by our own
    /// dials.
    pub connect_failures: u8,
    /// The total bytes sent to the peer, estimated from I2NP message size.
    pub bytes_sent: u64,
    /// Every byte received from the peer.
    pub bytes_received: u64,
    /// The first time this profile was created, in seconds since the epoch.
    first_seen_secs: u64,
    /// The last successful outbound send, in seconds since the epoch.
    last_send_success_secs: u64,
    /// The last time a message arrived from the peer, in seconds since the
    /// epoch.
    last_heard_from_secs: u64,
    /// An EWMA of outbound dial RTT in milliseconds, with 0 meaning unknown.
    dial_rtt_ms: f32,
    /// An EWMA of this hop's share of a tunnel-test round trip in milliseconds,
    /// with 0 meaning unknown. Unlike `dial_rtt_ms`, which covers only session
    /// setup, it measures actual message forwarding.
    tunnel_hop_rtt_ms: f32,
    /// An EWMA of observed sustained session throughput in KB/s (synced in
    /// batches from lock-free `SessionActivity`), with 0 meaning no active-flow
    /// sample yet.
    goodput_kbps: f32,
    /// Count of recent backlogged drops against this peer's session, decaying
    /// by one point every [`TEST_FAIL_DECAY_SECS`] seconds of quiet.
    backlog_drops: u32,
    last_backlog_drop_secs: u64,
    /// The highest bandwidth class letter seen in the peer's `caps`: `K`,
    /// `L`, `M`, `N`, `O`, `P`, or `X`, with `'\0'` meaning unknown.
    bw_class: char,
    /// Whether the peer publishes itself as a floodfill through the `f` cap.
    pub is_floodfill_peer: bool,
    /// The last time the profile was read or written, in seconds since the
    /// epoch; this timestamp drives the idle-profile prune.
    last_access_secs: u64,
    /// Whether a live connection presented a published address that did not
    /// match its actual endpoint while the RouterInfo was stale, the
    /// duplicated case treated as bad and kept permanently for the profile's
    /// lifetime in memory.
    duplicated: bool,
    /// Rolling tunnel-build outcomes used to estimate accept, reject, and
    /// failure rates, stored as `(seconds since epoch, outcome)` with the
    /// oldest first and capped in length.
    build_events: VecDeque<(u64, BuildOutcome)>,
    /// Whether the peer advertises the `G` congestion cap, meaning it rejects
    /// all requests and therefore offers zero capacity.
    rejected_all: bool,
    /// An EWMA of whether this peer answered our DatabaseLookup, in the range 0..1,
    /// together with its sample count. It is used only to break ties between
    /// floodfills of equal XOR distance and to demote those that remain chronically
    /// silent.
    lookup_ewma: f32,
    lookup_samples: u32,
    /// When the lookup EWMA last took a sample, in seconds since the epoch, or 0
    /// when it never did. The timestamp drives the decay of the penalty, without
    /// which a peer that looked bad during one outage remained demoted for the
    /// whole run.
    lookup_last_sample_secs: u64,
}

/// The format version written into the peer profile store.
///
/// Version 1 stored a bare `{hex key: snapshot}` map indexed by the peer's
/// encryption public key. That scheme predates RouterHash identifiers, so its
/// keys now address nothing, and it carried the sharper hazard that a
/// stranger copying a router's public key could inherit the router's recorded
/// penalties. The version header lets an old file load as empty, after which
/// the next save writes the new format.
const PROFILE_STORE_VERSION: u32 = 2;

/// The envelope written to disk for the peer profile store.
#[derive(serde::Serialize, serde::Deserialize)]
struct ProfileStoreFile {
    version: u32,
    /// A hex-encoded RouterHash mapped to its snapshot.
    profiles: std::collections::HashMap<String, ProfileSnapshot>,
}

/// The persisted shape of one peer profile, limited to fields that shape
/// selection after a restart. Penalties carry absolute timestamps, so a peer
/// that misbehaved an hour before shutdown is not treated as bad forever; the
/// passage of time is allowed to soften them.
#[derive(Clone, Debug, Default, serde::Serialize, serde::Deserialize)]
struct ProfileSnapshot {
    tunnels_agreed: u32,
    tunnels_declined: u32,
    tunnel_test_fails: u32,
    tunnels_non_replied: f32,
    has_connected: bool,
    connect_failures: u8,
    bytes_sent: u64,
    bytes_received: u64,
    dial_rtt_ms: f32,
    #[serde(default)]
    tunnel_hop_rtt_ms: f32,
    #[serde(default)]
    goodput_kbps: f32,
    #[serde(default)]
    backlog_drops: u32,
    #[serde(default)]
    last_backlog_drop_secs: u64,
    bw_class: char,
    is_floodfill_peer: bool,
    duplicated: bool,
    rejected_all: bool,
    lookup_ewma: f32,
    lookup_samples: u32,
    #[serde(default)]
    lookup_last_sample_secs: u64,
    #[serde(default)]
    last_decline_secs: u64,
    #[serde(default)]
    last_unreachable_secs: u64,
    #[serde(default)]
    last_test_fail_secs: u64,
    #[serde(default)]
    first_seen_secs: u64,
    #[serde(default)]
    last_heard_from_secs: u64,
    #[serde(default)]
    last_send_success_secs: u64,
}

impl ProfileSnapshot {
    fn from_profile(p: &PeerProfile) -> Self {
        Self {
            tunnels_agreed: p.tunnels_agreed,
            tunnels_declined: p.tunnels_declined,
            tunnel_test_fails: p.tunnel_test_fails,
            tunnels_non_replied: p.tunnels_non_replied,
            has_connected: p.has_connected,
            connect_failures: p.connect_failures,
            bytes_sent: p.bytes_sent,
            bytes_received: p.bytes_received,
            dial_rtt_ms: p.dial_rtt_ms,
            tunnel_hop_rtt_ms: p.tunnel_hop_rtt_ms,
            goodput_kbps: p.goodput_kbps,
            backlog_drops: p.backlog_drops,
            last_backlog_drop_secs: p.last_backlog_drop_secs,
            bw_class: p.bw_class,
            is_floodfill_peer: p.is_floodfill_peer,
            duplicated: p.duplicated,
            rejected_all: p.rejected_all,
            lookup_ewma: p.lookup_ewma,
            lookup_samples: p.lookup_samples,
            lookup_last_sample_secs: p.lookup_last_sample_secs,
            last_decline_secs: p.last_decline_secs,
            last_unreachable_secs: p.last_unreachable_secs,
            last_test_fail_secs: p.last_test_fail_secs,
            first_seen_secs: p.first_seen_secs,
            last_heard_from_secs: p.last_heard_from_secs,
            last_send_success_secs: p.last_send_success_secs,
        }
    }

    fn apply_to(&self, p: &mut PeerProfile) {
        p.tunnels_agreed = self.tunnels_agreed;
        p.tunnels_declined = self.tunnels_declined;
        p.tunnel_test_fails = self.tunnel_test_fails;
        p.tunnels_non_replied = self.tunnels_non_replied;
        p.has_connected = self.has_connected;
        p.connect_failures = self.connect_failures;
        p.bytes_sent = self.bytes_sent;
        p.bytes_received = self.bytes_received;
        p.dial_rtt_ms = self.dial_rtt_ms;
        p.tunnel_hop_rtt_ms = self.tunnel_hop_rtt_ms;
        p.goodput_kbps = self.goodput_kbps;
        p.backlog_drops = self.backlog_drops;
        p.last_backlog_drop_secs = self.last_backlog_drop_secs;
        p.bw_class = self.bw_class;
        p.is_floodfill_peer = self.is_floodfill_peer;
        p.duplicated = self.duplicated;
        p.rejected_all = self.rejected_all;
        p.lookup_ewma = self.lookup_ewma;
        p.lookup_samples = self.lookup_samples;
        p.lookup_last_sample_secs = self.lookup_last_sample_secs;
        p.last_decline_secs = self.last_decline_secs;
        p.last_unreachable_secs = self.last_unreachable_secs;
        p.last_test_fail_secs = self.last_test_fail_secs;
        p.first_seen_secs = self.first_seen_secs;
        p.last_heard_from_secs = self.last_heard_from_secs;
        p.last_send_success_secs = self.last_send_success_secs;
        p.last_access_secs = now_secs();
    }
}

/// The tunnel-build outcome tracked for the capacity rate windows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum BuildOutcome {
    Accepted,
    Rejected,
    Failed,
}

impl PeerProfile {
    /// The most recent activity timestamp, which the idle-profile prune
    /// consults.
    fn last_activity_secs(&self) -> u64 {
        self.last_access_secs
            .max(self.last_send_success_secs)
            .max(self.last_heard_from_secs)
            .max(self.last_decline_secs)
            .max(self.last_unreachable_secs)
            .max(self.first_seen_secs)
    }

    /// The last traffic timestamp, covering any I2NP message sent to or
    /// received from the peer, while ignoring bookkeeping fields and profile
    /// reads. It drives idle-session rotation (`spawn_session_reaper`), where
    /// a session becomes a reaping candidate only after long silence on this
    /// clock; a session that never carried traffic is judged by when the
    /// router first learned of the peer.
    pub fn last_traffic_secs(&self) -> u64 {
        let t = self.last_send_success_secs.max(self.last_heard_from_secs);
        if t == 0 {
            self.first_seen_secs
        } else {
            t
        }
    }
    /// A non-mutating form of the 8-minute unreachable check.
    fn unreachable_active(&self, now: u64) -> bool {
        if self.last_unreachable_secs == 0 {
            return false;
        }
        !(now > self.last_unreachable_secs + UNREACHABLE_INTERVAL
            || now + UNREACHABLE_INTERVAL < self.last_unreachable_secs)
    }

    /// The redirecting unreachable check, with the 8-minute auto-expiry
    /// applied by clearing a stale timestamp.
    fn unreachable_at(&mut self, now: u64) -> bool {
        if self.last_unreachable_secs == 0 {
            return false;
        }
        if now > self.last_unreachable_secs + UNREACHABLE_INTERVAL
            || now + UNREACHABLE_INTERVAL < self.last_unreachable_secs
        {
            self.last_unreachable_secs = 0;
        }
        self.last_unreachable_secs != 0
    }

    /// The redirecting recently-declined check, with the 5.5-minute
    /// auto-expiry applied.
    fn declined_recently_at(&mut self, now: u64) -> bool {
        if self.last_decline_secs == 0 {
            return false;
        }
        if now > self.last_decline_secs + DECLINED_RECENTLY_INTERVAL
            || now + DECLINED_RECENTLY_INTERVAL < self.last_decline_secs
        {
            self.last_decline_secs = 0;
        }
        self.last_decline_secs != 0
    }

    /// The bad-peer decision with an injected random roll in `0..total`,
    /// leaving the production wrapper to draw the roll from `rand`.
    /// `creation_rate_permille` is the router's tunnel creation success rate
    /// in per-mille.
    fn is_bad_roll(&mut self, now: u64, roll: u32, creation_rate_permille: u64) -> bool {
        if self.unreachable_at(now) {
            return true;
        }
        // An unreachable or duplicated peer is always bad.
        if self.duplicated {
            return true;
        }
        if self.declined_recently_at(now) {
            return true;
        }
        // When the router's own tunnel creation success rate is low, peers
        // with no build history at all are treated as bad, because nothing
        // positive is known about them.
        if self.tunnels_agreed == 0 && self.tunnels_declined == 0 {
            let border = u64::from(roll % 100) * 10;
            if creation_rate_permille < border {
                return true;
            }
        }
        let declines = self
            .tunnels_declined
            .saturating_add(self.tunnel_test_fails);
        // Silent build timeouts (`TunnelNonReplied`) weigh like declines for
        // hop selection: a hop that agrees to some builds while never
        // answering requests for others would otherwise keep an agreed-only
        // ratio and be picked again and again (live51 saw 35 022 outbound
        // builds pruned without a reply).
        let non_replied = self.tunnels_non_replied.round() as u32;
        let total = self
            .tunnels_agreed
            .saturating_add(declines)
            .saturating_add(non_replied);
        if total > 0 {
            // A peer skips selection with probability 1 - agreed/total.
            // Tunnel-test failures and silent timeouts count as declines only
            // here (see [`Self::tunnel_test_failed`]); the Profiling tab
            // continues to display the real build counters.
            self.tunnels_agreed < roll % total
        } else {
            false
        }
    }

    /// Whether a **temporary** penalty is the only reason
    /// [`Self::is_bad_roll`] may skip this peer: a recent decline, failed
    /// tunnel tests, silent non-replies, or the unknown-peer draw under a low
    /// creation rate. A permanent verdict such as `duplicated` or an active
    /// `unreachable` marker returns `false`, because such a peer stays out
    /// even when the alternative is an empty pool.
    ///
    /// Hop selection uses this as its last-resort fallback: a local failure can
    /// temporarily penalize every reachable peer, as when a broken reply path
    /// charges every hop, and returning an empty chain for the entire 330-second
    /// penalty window would stop tunnel building altogether.
    fn soft_bad_at(&mut self, now: u64) -> bool {
        if self.unreachable_at(now) || self.duplicated {
            return false;
        }
        // Because `declined_recently_at` also expires a stale timestamp, it
        // must run first for that side effect before the remaining arms are
        // tested.
        let declined = self.declined_recently_at(now);
        declined
            || self.tunnel_test_fails > 0
            || self.tunnels_non_replied > 0.0
            || self.tunnels_declined > 0
            || (self.tunnels_agreed == 0 && self.tunnels_declined == 0)
    }

    /// Estimates tunnel accepts per hour over the 10-minute, 60-minute, and
    /// 24-hour windows, applying the `GROWTH_FACTOR` baseline, rejection and
    /// failure penalties, the new-profile penalty, the established bonus, the
    /// unreachable penalty, and the bandwidth-class `L` penalty. Unlike the
    /// reference calculation, there is no XOR-distance bonus, no live
    /// RouterInfo lookup, because the stored bandwidth class stands in for
    /// the caps, and no uptime gating on the age checks.
    fn capacity_value(&self, now: u64) -> f32 {
        // A profile inactive for an hour is treated as too old and receives
        // capacity 1.
        let active = [
            self.last_access_secs,
            self.last_send_success_secs,
            self.last_heard_from_secs,
            self.first_seen_secs,
        ]
        .into_iter()
        .max()
        .unwrap_or(0);
        if now.saturating_sub(active) > 60 * 60 {
            return 1.0;
        }

        // Single reverse pass across the chronologically ordered `build_events`
        // accumulates the 10-minute, 60-minute, and 24-hour windows simultaneously
        // (stopping as soon as events fall older than 24 h).
        let since_10m = now.saturating_sub(10 * 60);
        let since_60m = now.saturating_sub(60 * 60);
        let since_1d = now.saturating_sub(24 * 60 * 60);
        let (mut a10, mut r10, mut f10) = (0.0f32, 0.0f32, 0.0f32);
        let (mut a60, mut r60, mut f60) = (0.0f32, 0.0f32, 0.0f32);
        let (mut a1d, mut r1d, mut f1d) = (0.0f32, 0.0f32, 0.0f32);
        for &(ts, outcome) in self.build_events.iter().rev() {
            if ts < since_1d {
                break;
            }
            match outcome {
                BuildOutcome::Accepted => {
                    a1d += 1.0;
                    if ts >= since_60m {
                        a60 += 1.0;
                        if ts >= since_10m {
                            a10 += 1.0;
                        }
                    }
                }
                BuildOutcome::Rejected => {
                    r1d += 1.0;
                    if ts >= since_60m {
                        r60 += 1.0;
                        if ts >= since_10m {
                            r10 += 1.0;
                        }
                    }
                }
                BuildOutcome::Failed => {
                    f1d += 1.0;
                    if ts >= since_60m {
                        f60 += 1.0;
                        if ts >= since_10m {
                            f10 += 1.0;
                        }
                    }
                }
            }
        }
        let finalize = |accepted: f32, rejected: f32, failed: f32, period_secs: u64| -> f32 {
            // Accepts are attenuated by rejects as `A * A/(A + 2R)`,
            // stretched to the one-hour estimate period, reduced by `4 * F`,
            // and lifted by the `GROWTH_FACTOR` baseline.
            let stretch = 3600.0 / period_secs as f32;
            let mut val = if accepted > 0.0 && rejected > 0.0 {
                accepted * (accepted / (accepted + 2.0 * rejected))
            } else {
                accepted
            };
            val *= stretch;
            val -= 4.0 * failed * stretch;
            val += CAPACITY_GROWTH_FACTOR;
            val.max(0.0)
        };

        let mut c10m = finalize(a10, r10, f10, 10 * 60);
        if c10m <= 0.0 {
            return 0.0;
        }
        let c60m = finalize(a60, r60, f60, 60 * 60);
        let c1d = finalize(a1d, r1d, f1d, 24 * 60 * 60);
        // A rejection inside the reorganize window halves the recent
        // estimate; the probabilistic rejection flag is examined first.
        if self.last_decline_secs != 0
            && now.saturating_sub(self.last_decline_secs) <= CAP_REORGANIZE_TIME_LONG_SECS
        {
            c10m /= 2.0;
        }
        let mut capacity = c10m * 0.4 + c60m * 0.5 + c1d * 0.1;

        // New profiles are penalized linearly over their first 2 hours.
        let ago = now.saturating_sub(self.first_seen_secs);
        if ago < 2 * 60 * 60 {
            capacity -= CAP_PENALTY_NEW * (2 * 60 * 60 - ago) as f32 / (2 * 60 * 60) as f32;
        }
        // A peer that has connected at least once receives the established
        // bonus.
        if self.has_connected {
            capacity += CAP_BONUS_ESTABLISHED;
        }
        // An actively unreachable peer receives the unreachable penalty.
        if self.unreachable_active(now) {
            capacity -= CAP_PENALTY_UNREACHABLE;
        }
        // Bandwidth class `L` (12 KBps) incurs a 1.0 penalty, while the `G`
        // reject-all congestion cap removes capacity entirely.
        if self.bw_class == 'L' {
            capacity -= CAP_PENALTY_L_CAP;
        }
        if self.rejected_all {
            return 0.0;
        }
        // A recent successful send adds a small bonus, with an extra point
        // when the success occurred within the last 30 minutes.
        if self.last_send_success_secs > 0 {
            capacity += CAP_BONUS_LAST_SEND_SUCCESS;
            if self.last_send_success_secs > now.saturating_sub(30 * 60) {
                capacity += 1.0;
            }
        }
        capacity.max(0.0)
    }

    /// A speed value where higher means faster and 0 means no sample yet.
    ///
    /// The tunnel-test share of a hop dominates dial RTT when both are known;
    /// measured sustained `goodput_kbps` smoothly boosts high-throughput peers
    /// (up to 2x at >= 128 KB/s) while recent `backlog_drops` attenuate peers
    /// whose transport channel stalls. Peers with RTT samples only keep the
    /// exact `1000.0 / eff_rtt_ms` value.
    fn speed_value(&self) -> f32 {
        self.speed_value_at(now_secs())
    }

    fn speed_value_at(&self, now: u64) -> f32 {
        let eff_rtt_ms = match (self.tunnel_hop_rtt_ms > 0.0, self.dial_rtt_ms > 0.0) {
            (true, true) => 0.7 * self.tunnel_hop_rtt_ms + 0.3 * self.dial_rtt_ms,
            (true, false) => self.tunnel_hop_rtt_ms,
            (false, true) => self.dial_rtt_ms,
            (false, false) => {
                if self.goodput_kbps > 0.0 {
                    // Fallback speed estimate when a peer carried measured traffic
                    // on an inbound session with no outbound dial RTT sample yet.
                    let decayed = self.decayed_backlog_drops(now) as f32;
                    return (self.goodput_kbps / 16.0).min(10.0) / (1.0 + 0.25 * decayed);
                }
                return 0.0;
            }
        };
        let base = 1000.0 / eff_rtt_ms;
        let throughput_boost = 1.0 + (self.goodput_kbps / 64.0).clamp(0.0, 2.0) * 0.5;
        let decayed_backlog = self.decayed_backlog_drops(now) as f32;
        let backlog_factor = 1.0 / (1.0 + 0.25 * decayed_backlog);
        base * throughput_boost * backlog_factor
    }

    fn decayed_backlog_drops(&self, now: u64) -> u32 {
        if self.backlog_drops == 0 || self.last_backlog_drop_secs == 0 {
            return 0;
        }
        let quiet = now.saturating_sub(self.last_backlog_drop_secs);
        let decay = (quiet / TEST_FAIL_DECAY_SECS) as u32;
        self.backlog_drops.saturating_sub(decay)
    }

    /// True when this profile has any real network interaction beyond a mere
    /// caps observation from a NetDB scan.
    fn has_interaction(&self) -> bool {
        self.has_connected
            || !self.build_events.is_empty()
            || self.dial_rtt_ms > 0.0
            || self.tunnel_hop_rtt_ms > 0.0
            || self.goodput_kbps > 0.0
            || self.bytes_sent > 0
            || self.bytes_received > 0
    }

    /// True when a connected peer has no active failure, duplication, congestion
    /// reject-all (`G`), or chronic tunnel-test failure flags.
    fn is_reliable_at(&self, connected: bool, now: u64) -> bool {
        connected
            && self.has_connected
            && !self.duplicated
            && self.connect_failures == 0
            && !self.unreachable_active(now)
            && !self.rejected_all
            && !(self.tunnel_test_fails >= 3 && self.tunnels_agreed == 0)
    }

    /// A measure of how long the router has been hearing from the peer,
    /// capped at one hour and augmented by a connected bonus.
    fn integration_value(&self, _now: u64) -> f32 {
        let mut v = self
            .last_heard_from_secs
            .saturating_sub(self.first_seen_secs)
            .min(3600) as f32
            / 3600.0;
        if self.has_connected {
            v += 0.25;
        }
        v.min(1.0)
    }

    /// The advertised bandwidth-class rank, with 0 meaning unknown and `K`
    /// through `X` ordered from slowest to fastest.
    pub fn bw_rank(&self) -> u8 {
        bw_class_rank(self.bw_class)
    }

    /// Whether the peer belongs to the high-bandwidth class, which requires
    /// caps class `O` (256 KBps) or better: `O`, `P`, or `X`.
    pub fn is_high_bandwidth_class(&self) -> bool {
        self.bw_rank() >= bw_class_rank('O')
    }
}

/// Per-candidate flags needed by tunnel hop selection
/// ([`PeerProfiles::selection_snapshot`]).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct SelectionFlags {
    /// The bad-peer verdict for this query, probabilistic as in
    /// [`PeerProfiles::is_bad`].
    pub bad: bool,
    /// Whether the peer is bad, or would be, for no reason **other** than a
    /// temporary penalty that will expire on its own; see
    /// [`PeerProfile::soft_bad_at`].
    pub soft_bad: bool,
    /// Whether the peer advertises caps class `O` or better.
    pub high_bandwidth: bool,
    /// The advertised `RouterInfo` bandwidth class from `K` through `X`, or
    /// `'\0'` when unknown, used to match peers against Proposal 168 `m` and
    /// `r` requests.
    pub bw_class: char,
}

/// Tier thresholds, expressed as the averages of speed, capacity, and
/// integration values that separate the selection tiers.
#[derive(Clone, Copy, Debug, Default)]
pub struct TierThresholds {
    /// The speed value separating fast peers from slow ones.
    pub speed: f32,
    /// The capacity value separating high-capacity peers from the rest.
    pub capacity: f32,
    /// The integration value separating well-integrated peers from the rest.
    pub integration: f32,
}

/// One peer's lock-free traffic, goodput, and backlog delta synced periodically
/// from [`crate::context::RouterContext`] into [`PeerProfiles`].
#[derive(Clone, Copy, Debug, Default)]
pub struct SessionTrafficDelta {
    pub peer: [u8; 32],
    pub sent_bytes: u64,
    pub received_bytes: u64,
    pub elapsed_secs: u64,
    pub backlogged_drops: u32,
}

/// Aggregated live peer-profiling numbers for the web console and i2pcontrol.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct ProfileStats {
    /// The number of profiles known to the router through any interaction.
    pub total_peers: usize,
    /// The number of peers that completed at least one session, incoming or
    /// outgoing.
    pub connected_peers: usize,
    /// The number of connected peers that are neither duplicates nor
    /// dial-failing.
    pub reliable_peers: usize,
    /// The mean dial RTT over peers that have an RTT sample, or 0 when there
    /// are none.
    pub avg_rtt_ms: f64,
    /// The number of tunnel-build records with `ret == 0`, counted by
    /// `tunnels_agreed`.
    pub tunnel_successes: u64,
    /// The number of declined builds plus weighted non-replies.
    pub tunnel_failures: u64,
}

/// One peer in the console's peer monitor: the profiling counters used by tunnel
/// selection merged with the live session metadata that [`PeerProfiles::peer_rows`]
/// receives.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct PeerRow {
    /// A short peer key formed from the hex of the first eight bytes, in the
    /// same form used by log lines.
    pub short_hash: String,
    /// The key under which the profile is stored: the peer's session identity
    /// public key.
    pub public_key: [u8; 32],
    /// Whether a live transport session is registered for this peer.
    pub connected: bool,
    /// The transport of the live session, or `None` when the peer is
    /// disconnected or the session was registered without metadata.
    pub transport: Option<crate::context::SessionTransport>,
    /// Whether the live session was dialed by us.
    pub outbound: bool,
    /// The number of seconds since the live session was registered, or 0 when
    /// there is no session.
    pub session_age_secs: u64,
    /// An EWMA of outbound dial RTT in milliseconds, or 0 when no sample
    /// exists.
    pub rtt_ms: f32,
    /// The advertised bandwidth class letter, or `'\0'` when unknown.
    pub bandwidth_class: char,
    pub tunnels_agreed: u32,
    pub tunnels_declined: u32,
    pub tunnels_non_replied: f32,
    /// Whether the peer publishes itself as a floodfill.
    pub floodfill: bool,
    /// Whether the peer is connected, is not a duplicate identity, and is not
    /// dial-failing.
    pub reliable: bool,
    /// Whether the peer is excluded from hop selection because its identity
    /// is duplicated or it is currently unreachable; this is the
    /// deterministic part of the bad-peer verdict, while the probabilistic
    /// part is deliberately not shown.
    pub banned: bool,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    /// The number of seconds since the peer last sent us anything, or 0 when
    /// it never has.
    pub last_heard_secs: u64,
    /// The number of seconds since the last successful send to the peer, or 0
    /// when there has never been one.
    pub last_send_secs: u64,
}

/// Registry of peer profiles, shared through `RouterContext`.
///
/// The registry also hosts the profile organizer: a periodic
/// [`Self::organize`] call recomputes the tier thresholds, and
/// [`Self::select_peers`] provides the fast, then high-capacity, then
/// not-failing fallback chain used by tunnel hop selection.
#[derive(Clone)]
pub struct PeerProfiles {
    inner: Arc<Mutex<HashMap<[u8; 32], PeerProfile>>>,
    /// The tier thresholds presently in force, as recomputed by
    /// [`Self::organize`].
    thresholds: Arc<std::sync::Mutex<TierThresholds>>,
    /// The router-level tunnel creation success rate in per-mille, set to
    /// 1000 per-mille (100%) until the router reports its own figure.
    creation_rate_permille: Arc<std::sync::atomic::AtomicU64>,
}

impl Default for PeerProfiles {
    fn default() -> Self {
        Self {
            inner: Arc::new(Mutex::new(HashMap::new())),
            thresholds: Arc::new(std::sync::Mutex::new(TierThresholds::default())),
            // The default stays at 100% until the router reports its own
            // rate, so startup does not treat every peer as unknown and
            // therefore bad.
            creation_rate_permille: Arc::new(std::sync::atomic::AtomicU64::new(1000)),
        }
    }
}

impl PeerProfiles {
    /// Returns a snapshot of one peer's profile, or a default profile when
    /// the peer is unknown.
    pub async fn get(&self, pk: &[u8; 32]) -> PeerProfile {
        self.inner.lock().await.get(pk).cloned().unwrap_or_default()
    }

    /// Reads `last_traffic_secs()` for all `peers` under a single lock
    /// acquisition without cloning any [`PeerProfile`], avoiding thousands of
    /// back-to-back mutex acquisitions during session reaping.
    pub async fn last_traffic_secs_batch(&self, peers: &[[u8; 32]]) -> Vec<([u8; 32], u64)> {
        let map = self.inner.lock().await;
        peers
            .iter()
            .map(|pk| {
                let last = map.get(pk).map_or(0, PeerProfile::last_traffic_secs);
                (*pk, last)
            })
            .collect()
    }

    /// Records the return code of a build reply from this hop, updating its
    /// agreement or decline history.
    pub async fn build_response(&self, pk: &[u8; 32], ret: u8) {
        let mut map = self.inner.lock().await;
        let now = now_secs();
        let p = entry(&mut map, pk);
        if ret > 0 {
            // The distribution of decline return codes is logged for live
            // diagnostics.
            tracing::debug!(
                ret,
                peer = %hex::encode(&pk[..8]),
                "tunnel build record declined"
            );
            p.tunnels_declined = p.tunnels_declined.saturating_add(1);
            p.last_decline_secs = now;
            push_build_event(p, now, BuildOutcome::Rejected);
        } else {
            p.tunnels_agreed = p.tunnels_agreed.saturating_add(1);
            p.last_decline_secs = 0;
            push_build_event(p, now, BuildOutcome::Accepted);
        }
    }

    /// Charges a tunnel-test timeout to a hop, deliberately departing from
    /// the reference behaviour, which penalizes only failed builds: a hop
    /// that accepts builds while dropping test traffic would otherwise keep
    /// an agreed-only history and never be skipped. The charge is recorded in
    /// its own counter so the Profiling tab still reports true build declines
    /// (live51, where charging declines directly made "Build records
    /// declined/timeout" meaningless).
    pub async fn tunnel_test_failed(&self, pk: &[u8; 32]) {
        let mut map = self.inner.lock().await;
        let now = now_secs();
        let p = entry(&mut map, pk);
        decay_test_fails(p, now);
        p.tunnel_test_fails = p.tunnel_test_fails.saturating_add(1);
        p.last_test_fail_secs = now;
        push_build_event(p, now, BuildOutcome::Failed);
    }

    /// Records a non-replied build request, weighted by tunnel length.
    pub async fn non_replied(&self, pk: &[u8; 32], tunnel_len: usize) {
        if tunnel_len == 0 {
            return;
        }
        let mut map = self.inner.lock().await;
        let now = now_secs();
        let p = entry(&mut map, pk);
        p.tunnels_non_replied += 1.0 / tunnel_len as f32;
        push_build_event(p, now, BuildOutcome::Failed);
        if p.tunnels_non_replied > (p.tunnels_agreed + p.tunnels_declined) as f32
            && p.tunnels_non_replied > 3.0
        {
            p.last_decline_secs = now;
        }
    }

    /// Sets or clears the peer's unreachable marker.
    pub async fn set_unreachable(&self, pk: &[u8; 32], unreachable: bool) {
        let mut map = self.inner.lock().await;
        let p = entry(&mut map, pk);
        p.last_unreachable_secs = if unreachable { now_secs() } else { 0 };
        if !unreachable {
            p.connect_failures = 0;
        }
    }

    /// Records a failed connection attempt and marks the peer unreachable
    /// after two failures in a row, following the reference rule that a
    /// router whose connection attempts fail is unreachable.
    pub async fn connect_failure(&self, pk: &[u8; 32]) {
        let mut map = self.inner.lock().await;
        let p = entry(&mut map, pk);
        p.connect_failures = p.connect_failures.saturating_add(1);
        if p.connect_failures >= 2 {
            p.last_unreachable_secs = now_secs();
        }
    }

    /// Records a successful connection and clears both the unreachable marker
    /// and the consecutive failure count.
    pub async fn connected(&self, pk: &[u8; 32]) {
        let mut map = self.inner.lock().await;
        let p = entry(&mut map, pk);
        p.has_connected = true;
        p.connect_failures = 0;
        p.last_unreachable_secs = 0;
    }

    /// Evaluates the probabilistic bad-peer verdict without inserting an empty
    /// profile for unknown peers.
    pub async fn is_bad(&self, pk: &[u8; 32]) -> bool {
        let roll = rand::random::<u32>();
        let rate = self.creation_rate_permille();
        let now = now_secs();
        let mut map = self.inner.lock().await;
        if let Some(p) = map.get_mut(pk) {
            p.is_bad_roll(now, roll, rate)
        } else {
            let border = u64::from(roll % 100) * 10;
            rate < border
        }
    }

    /// Returns the precise tunnel creation success rate in per-mille.
    fn creation_rate_permille(&self) -> u64 {
        self.creation_rate_permille
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Feeds the router-level tunnel creation success rate, supplied as a
    /// percentage.
    pub async fn set_creation_success_rate_percent(&self, percent: f64) {
        let permille = (percent.clamp(0.0, 100.0) * 10.0) as u64;
        self.creation_rate_permille
            .store(permille, std::sync::atomic::Ordering::Relaxed);
    }

    /// Reports whether the peer is currently marked unreachable without
    /// inserting an empty profile for unknown peers.
    pub async fn is_unreachable(&self, pk: &[u8; 32]) -> bool {
        let mut map = self.inner.lock().await;
        map.get_mut(pk)
            .is_some_and(|p| p.unreachable_at(now_secs()))
    }

    /// Collects all peers currently marked unreachable in a single lock
    /// acquisition, where the NetDB GC once acquired this mutex once per stored
    /// router.
    pub async fn unreachable_snapshot(&self) -> std::collections::HashSet<[u8; 32]> {
        let now = now_secs();
        let mut map = self.inner.lock().await;
        let mut out = std::collections::HashSet::new();
        for (pk, profile) in map.iter_mut() {
            // `unreachable_at` also clears the expired marker, which is why
            // the map is iterated mutably.
            if profile.unreachable_at(now) {
                out.insert(*pk);
            }
        }
        out
    }

    /// Lists peers that a floodfill request should not go, gathered in one lock:
    /// those that are unreachable, duplicated, or have a poor lookup-success EWMA,
    /// meaning at least [`LOOKUP_SAMPLES_FOR_TRUST`] samples below
    /// [`LOOKUP_POOR_THRESHOLD`].
    ///
    /// Callers keep this list as a **fallback**, because on a thin NetDB
    /// refusing to ask anyone is worse than asking a slow peer.
    ///
    /// The result is a snapshot and only a **hint**: a peer's state can change
    /// between the snapshot and the moment it is actually asked, so candidates that
    /// win a slot are rechecked live with [`Self::flood_avoid_now`].
    pub async fn flood_avoid_snapshot(&self) -> std::collections::HashSet<[u8; 32]> {
        let now = now_secs();
        let mut map = self.inner.lock().await;
        let mut out = std::collections::HashSet::new();
        for (pk, p) in map.iter_mut() {
            if flood_avoiding(p, now) {
                out.insert(*pk);
            }
        }
        out
    }

    /// Gives a live verdict for one peer using the same rule as
    /// [`Self::flood_avoid_snapshot`]. Selection consults it immediately before
    /// asking a candidate, so an exclusion recorded after the snapshot is still
    /// honoured.
    pub async fn flood_avoid_now(&self, pk: &[u8; 32]) -> bool {
        let now = now_secs();
        let mut map = self.inner.lock().await;
        // The rule keeps a peer with no profile from being avoided: it has no
        // failure history and nothing to decay, and it must not be created here.
        // Selection consults every candidate it may return, and touching an unseen
        // floodfill stamped its idle clock, so `prune_idle` could never remove it
        // and the profile table grew with every floodfill the router merely looked.
        let Some(p) = map.get_mut(pk) else {
            return false;
        };
        flood_avoiding(p, now)
    }

    /// Notes whether this peer answered our DatabaseLookup.
    ///
    /// Floodfill selection compares this EWMA only as a tie-breaker among
    /// peers at equal XOR distance: a floodfill that answered 3 of 4 lookups
    /// ranks ahead of one that silently discarded them, without ever
    /// displacing distance itself.
    pub async fn record_lookup(&self, pk: &[u8; 32], success: bool) {
        let mut map = self.inner.lock().await;
        let p = entry(&mut map, pk);
        p.lookup_samples = p.lookup_samples.saturating_add(1);
        p.lookup_last_sample_secs = now_secs();
        let x = if success { 1.0f32 } else { 0.0 };
        p.lookup_ewma = if p.lookup_samples == 1 {
            x
        } else {
            p.lookup_ewma * (1.0 - LOOKUP_EWMA_ALPHA) + x * LOOKUP_EWMA_ALPHA
        };
    }

    /// Returns the lookup-success EWMA in `0.0..=1.0`, or `None` until the
    /// first sample.
    #[allow(dead_code)] // Retained.
    pub async fn lookup_score(&self, pk: &[u8; 32]) -> Option<f32> {
        let map = self.inner.lock().await;
        let p = map.get(pk)?;
        (p.lookup_samples > 0).then_some(p.lookup_ewma)
    }

    /// Marks the peer as duplicated after it presented a published address
    /// that mismatched its actual endpoint (see the field documentation).
    pub async fn mark_duplicated(&self, pk: &[u8; 32]) {
        let mut map = self.inner.lock().await;
        entry(&mut map, pk).duplicated = true;
    }

    /// Reports whether the peer is marked as duplicated.
    pub async fn is_duplicated(&self, pk: &[u8; 32]) -> bool {
        self.inner
            .lock()
            .await
            .get(pk)
            .map(|p| p.duplicated)
            .unwrap_or(false)
    }

    /// Adds to the bytes sent to a peer and is called from the `send_i2np`
    /// choke point.
    pub async fn record_bytes_sent(&self, pk: &[u8; 32], n: u64) {
        let mut map = self.inner.lock().await;
        let p = entry(&mut map, pk);
        p.bytes_sent = p.bytes_sent.saturating_add(n);
        p.last_send_success_secs = now_secs();
    }

    /// Best-effort outbound accounting for the `send_i2np` hot path, dropping
    /// the sample when the profile lock is contended.
    ///
    /// `send_i2np` is the single per-cell choke point, so an awaiting record would
    /// make every send wait for whoever held the profile mutex. A dropped sample
    /// only leaves `last_send_success_secs` one send behind, because the next send
    /// refreshes it.
    #[allow(dead_code)]
    pub fn record_bytes_sent_try(&self, pk: &[u8; 32], n: u64) {
        if let Ok(mut map) = self.inner.try_lock() {
            let p = entry(&mut map, pk);
            p.bytes_sent = p.bytes_sent.saturating_add(n);
            p.last_send_success_secs = now_secs();
        }
    }

    /// Best-effort inbound accounting for the synchronous transport hooks,
    /// dropping the sample when the profile lock is contended.
    #[allow(dead_code)]
    pub fn record_bytes_received_try(&self, pk: &[u8; 32], n: u64) {
        if let Ok(mut map) = self.inner.try_lock() {
            let p = entry(&mut map, pk);
            p.bytes_received = p.bytes_received.saturating_add(n);
            p.last_heard_from_secs = now_secs();
        }
    }

    /// Applies batched lock-free traffic, sustained goodput, and backlog-drop
    /// deltas harvested from live [`crate::context::RouterContext`] sessions
    /// under **one** mutex acquisition, replacing per-packet `try_lock` calls.
    pub async fn sync_session_traffic_batch(&self, deltas: &[SessionTrafficDelta]) {
        if deltas.is_empty() {
            return;
        }
        let now = now_secs();
        let mut map = self.inner.lock().await;
        for d in deltas {
            if d.sent_bytes == 0 && d.received_bytes == 0 && d.backlogged_drops == 0 {
                continue;
            }
            let p = entry(&mut map, &d.peer);
            if d.sent_bytes > 0 {
                p.bytes_sent = p.bytes_sent.saturating_add(d.sent_bytes);
                p.last_send_success_secs = now;
            }
            if d.received_bytes > 0 {
                p.bytes_received = p.bytes_received.saturating_add(d.received_bytes);
                p.last_heard_from_secs = now;
            }
            let total_bytes = d.sent_bytes.saturating_add(d.received_bytes);
            if total_bytes >= 2_048 && d.elapsed_secs > 0 {
                let sample_kbps = (total_bytes as f32 / 1024.0) / (d.elapsed_secs as f32);
                p.goodput_kbps = if p.goodput_kbps > 0.0 {
                    0.75 * p.goodput_kbps + 0.25 * sample_kbps
                } else {
                    sample_kbps
                };
            }
            if d.backlogged_drops > 0 {
                let decayed = p.decayed_backlog_drops(now);
                p.backlog_drops = decayed.saturating_add(d.backlogged_drops).min(32);
                p.last_backlog_drop_secs = now;
            }
        }
    }

    /// Records the observed outbound dial RTT with an EWMA whose alpha is
    /// 0.3.
    pub async fn record_dial_rtt(&self, pk: &[u8; 32], rtt_ms: u64) {
        let mut map = self.inner.lock().await;
        let p = entry(&mut map, pk);
        let v = rtt_ms as f32;
        p.dial_rtt_ms = if p.dial_rtt_ms > 0.0 {
            0.7 * p.dial_rtt_ms + 0.3 * v
        } else {
            v
        };
    }

    /// Records a tunnel-test round trip against every hop of the tested path,
    /// charging each hop its share of the RTT with an EWMA whose alpha is
    /// 0.25. One mutex acquisition covers the whole hop list, since
    /// `process_tunnel_test` calls this once per tested pair.
    pub async fn record_tunnel_hop_rtt(&self, hops: &[[u8; 32]], per_hop_rtt_ms: f32) {
        if hops.is_empty() || !per_hop_rtt_ms.is_finite() || per_hop_rtt_ms <= 0.0 {
            return;
        }
        let mut map = self.inner.lock().await;
        for pk in hops {
            let p = entry(&mut map, pk);
            p.tunnel_hop_rtt_ms = if p.tunnel_hop_rtt_ms > 0.0 {
                0.75 * p.tunnel_hop_rtt_ms + 0.25 * per_hop_rtt_ms
            } else {
                per_hop_rtt_ms
            };
        }
    }

    /// Learns a peer's advertised capabilities, the bandwidth class from `K`
    /// through `X` and the floodfill flag `f`, from its RouterInfo.
    pub async fn observe_caps(&self, pk: &[u8; 32], caps: &str) {
        let mut map = self.inner.lock().await;
        learn_caps(entry(&mut map, pk), caps);
    }

    /// Recomputes the tier thresholds from the tracked profiles.
    ///
    /// The capacity threshold is the mean when at least
    /// [`MIN_HIGH_CAPACITY_PEERS`] peers exceed it; otherwise it is the value
    /// of the minimum high-capacity peer when the mean beats the median, then
    /// the median, then the best available value, always floored just above
    /// `GROWTH_FACTOR`. The speed threshold is the mean over peers at or
    /// above the capacity threshold, and the integration threshold is a plain
    /// average that becomes 1.0 when nobody has signal, keeping the organizer
    /// from calling everyone well-integrated by default.
    ///
    /// One deviation follows from this router's capacity metric: because it
    /// measures byte throughput, the fixed floor can leave the high-capacity
    /// set empty for sparse data, and in that case the speed threshold falls
    /// back to the average over all sampled speeds so the tier remains
    /// meaningful.
    pub async fn organize(&self) -> TierThresholds {
        let now = now_secs();
        // The optimization drops `self.inner` before sorting and computing
        // thresholds in O(N log N) time, leaving hot-path accounting and hop
        // selection free to proceed rather than queue behind the organizer.
        let mut entries: Vec<(f32, f32, f32)> = {
            let map = self.inner.lock().await;
            if map.is_empty() {
                drop(map);
                let t = TierThresholds::default();
                if let Ok(mut g) = self.thresholds.lock() {
                    *g = t;
                }
                return t;
            }
            let interacted: Vec<(f32, f32, f32)> = map
                .values()
                .filter(|p| p.has_interaction())
                .map(|p| {
                    (
                        p.capacity_value(now),
                        p.speed_value_at(now),
                        p.integration_value(now),
                    )
                })
                .collect();
            if interacted.is_empty() {
                map.values()
                    .map(|p| {
                        (
                            p.capacity_value(now),
                            p.speed_value_at(now),
                            p.integration_value(now),
                        )
                    })
                    .collect()
            } else {
                interacted
            }
        };
        let mut t = TierThresholds::default();
        // The entries are ordered by capacity, highest first.
        entries.sort_by(|a, b| b.0.partial_cmp(&a.0).unwrap_or(std::cmp::Ordering::Equal));
        let n = entries.len();

        // The capacity threshold is derived next.
        let mean = entries.iter().map(|e| e.0).sum::<f32>() / n as f32;
        let num_exceeding_mean = entries.iter().filter(|e| e.0 > mean).count();
        let threshold_at_median = entries[n / 2].0;
        let threshold_at_min_highcap =
            entries[MIN_HIGH_CAPACITY_PEERS.saturating_sub(1).min(n - 1)].0;
        let threshold_at_lowest = entries[n - 1].0;
        let mut capacity = if num_exceeding_mean >= MIN_HIGH_CAPACITY_PEERS {
            mean
        } else if mean > threshold_at_median && n / 2 > MIN_HIGH_CAPACITY_PEERS {
            threshold_at_min_highcap
        } else if n / 2 >= MIN_HIGH_CAPACITY_PEERS {
            threshold_at_median
        } else {
            threshold_at_min_highcap.max(threshold_at_lowest)
        };
        if capacity <= CAPACITY_GROWTH_FACTOR {
            capacity = CAPACITY_GROWTH_FACTOR + 0.0001;
        }

        // The speed threshold is computed from peers at or above the capacity
        // threshold.
        let mut total = 0.0f32;
        let mut count = 0usize;
        for e in &entries {
            if e.0 >= capacity {
                total += e.1;
                count += 1;
                if count >= MAX_HIGH_CAP_PEERS {
                    break;
                }
            }
        }
        let speed = if count > 0 {
            total / count as f32
        } else {
            // The fallback, specific to this metric, averages every sampled
            // speed.
            let mut total = 0.0f32;
            let mut samples = 0usize;
            for e in &entries {
                if e.1 > 0.0 {
                    total += e.1;
                    samples += 1;
                }
            }
            if samples > 0 {
                total / samples as f32
            } else {
                0.0
            }
        };

        // Integration is a plain average, or 1.0 when nobody has signal.
        let total_integration: f32 = entries.iter().map(|e| e.2).sum();
        let integration = if total_integration > 0.0 {
            total_integration / n as f32
        } else {
            1.0
        };

        t.speed = speed;
        t.capacity = capacity;
        t.integration = integration;
        if let Ok(mut g) = self.thresholds.lock() {
            *g = t;
        }
        t
    }

    // Persistence (11-16): the reference implementations keep their peer profiles
    // on disk, while this router long kept them only in memory, so every restart
    // forgot which peers were fast, reliable, or flagged bad and selection began
    // from a blank slate -- exactly the information a floodfill relies on to avoid
    // bad hops while the network is still young. Only profiles with actual history
    // are written, since a full NetDB dump of 45k peers would cost megabytes for no
    // benefit.

    /// Lists the profiles worth persisting: each one has learned something
    /// about the peer through a connection, a build outcome, or a lookup
    /// answer, or the peer is flagged bad.
    async fn persistable(&self) -> Vec<([u8; 32], ProfileSnapshot)> {
        let map = self.inner.lock().await;
        map.iter()
            .filter(|(_, p)| {
                p.has_connected
                    || p.tunnels_agreed > 0
                    || p.tunnels_declined > 0
                    || p.tunnel_test_fails > 0
                    || p.duplicated
                    || p.lookup_samples > 0
            })
            .map(|(pk, p)| (*pk, ProfileSnapshot::from_profile(p)))
            .collect()
    }

    /// Saves the profile store to `path` through a temporary file and a rename, so
    /// a crash during the write cannot truncate the previous copy, and returns the
    /// number of peers written. Serialization and disk I/O happen on the blocking
    /// pool, preventing a periodic save from stalling a Tokio worker.
    pub async fn save_to(&self, path: &std::path::Path) -> anyhow::Result<usize> {
        let entries = self.persistable().await;
        let path = path.to_path_buf();
        tokio::task::spawn_blocking(move || -> anyhow::Result<usize> {
            let mut out = std::collections::HashMap::with_capacity(entries.len());
            for (pk, snap) in entries {
                out.insert(hex::encode(pk), snap);
            }
            let file = ProfileStoreFile {
                version: PROFILE_STORE_VERSION,
                profiles: out,
            };
            let json = serde_json::to_vec(&file)?;
            let tmp = path.with_extension("json.tmp");
            std::fs::write(&tmp, &json)?;
            std::fs::rename(&tmp, &path)?;
            Ok(file.profiles.len())
        })
        .await?
    }

    /// Loads a profile store written by [`Self::save_to`]. Unknown, corrupt,
    /// or legacy files keyed by public key are skipped, and the number of
    /// profiles applied is returned.
    pub async fn load_from(&self, path: &std::path::Path) -> anyhow::Result<usize> {
        let bytes = match std::fs::read(path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
            Err(e) => return Err(e.into()),
        };
        let stored: ProfileStoreFile = match serde_json::from_slice(&bytes) {
            Ok(file) => file,
            Err(e) => {
                // A version-1 file is a bare map and arrives here, as does a
                // truncated write; neither deserves to abort startup.
                tracing::info!(
                    error = %e,
                    "peer profile store ignored (not a versioned store; it will be rewritten)"
                );
                return Ok(0);
            }
        };
        if stored.version != PROFILE_STORE_VERSION {
            tracing::info!(
                version = stored.version,
                expected = PROFILE_STORE_VERSION,
                "peer profile store ignored (different format version)"
            );
            return Ok(0);
        }
        let mut map = self.inner.lock().await;
        let mut applied = 0usize;
        for (hex_key, snap) in stored.profiles {
            let Ok(raw) = hex::decode(&hex_key) else {
                continue;
            };
            let Ok(pk) = <[u8; 32]>::try_from(raw.as_slice()) else {
                continue;
            };
            let mut profile = PeerProfile::default();
            snap.apply_to(&mut profile);
            // Whatever this run has already learned about the peer is kept.
            if let Some(existing) = map.get(&pk) {
                profile.has_connected |= existing.has_connected;
                profile.bytes_sent = profile.bytes_sent.max(existing.bytes_sent);
                profile.bytes_received = profile.bytes_received.max(existing.bytes_received);
            }
            map.insert(pk, profile);
            applied += 1;
        }
        Ok(applied)
    }

    /// Drops profiles untouched for [`PROFILE_IDLE_PRUNE_SECS`], following
    /// the persistence pass rule that erases profiles not updated during the
    /// persist interval. The number of profiles removed is returned.
    pub async fn prune_idle(&self) -> usize {
        let now = now_secs();
        let mut map = self.inner.lock().await;
        let before = map.len();
        map.retain(|_, p| now.saturating_sub(p.last_activity_secs()) <= PROFILE_IDLE_PRUNE_SECS);
        before - map.len()
    }

    /// Returns the current tier thresholds, updated by [`Self::organize`].
    pub fn thresholds(&self) -> TierThresholds {
        self.thresholds.lock().map(|g| *g).unwrap_or_default()
    }

    /// Reports whether the peer is fast: it must have an RTT sample whose
    /// speed value reaches the average threshold and must not be bad or
    /// unreachable.
    #[allow(dead_code)] // Retained.
    pub async fn is_fast(&self, pk: &[u8; 32]) -> bool {
        let roll = rand::random::<u32>();
        let now = now_secs();
        let rate = self.creation_rate_permille();
        let th = self.thresholds();
        let mut map = self.inner.lock().await;
        let p = entry(&mut map, pk);
        if p.is_bad_roll(now, roll, rate) || p.speed_value() <= 0.0 {
            return false;
        }
        p.speed_value() >= th.speed
    }

    /// Reports whether the peer is high-capacity: it must advertise a
    /// bandwidth class of at least `O` (256 KBps) or sustain throughput above
    /// the average threshold, and it must not be bad.
    #[allow(dead_code)] // Retained.
    pub async fn is_high_capacity(&self, pk: &[u8; 32]) -> bool {
        let roll = rand::random::<u32>();
        let now = now_secs();
        let rate = self.creation_rate_permille();
        let th = self.thresholds();
        let mut map = self.inner.lock().await;
        let p = entry(&mut map, pk);
        if p.is_bad_roll(now, roll, rate) {
            return false;
        }
        p.bw_rank() >= bw_class_rank('O')
            || (th.capacity > 0.0 && p.capacity_value(now) >= th.capacity)
    }

    /// Reports whether the peer is well integrated, meaning it is not bad and
    /// its integration value reaches the current threshold.
    #[allow(dead_code)] // Retained.
    pub async fn is_well_integrated(&self, pk: &[u8; 32]) -> bool {
        let roll = rand::random::<u32>();
        let now = now_secs();
        let rate = self.creation_rate_permille();
        let th = self.thresholds();
        let mut map = self.inner.lock().await;
        let p = entry(&mut map, pk);
        !p.is_bad_roll(now, roll, rate) && p.integration_value(now) >= th.integration
    }

    /// Performs tiered peer selection: fast and well-integrated peers are
    /// chosen first, high-capacity peers next, and then any peer that is not
    /// bad, with order randomized within each tier.
    pub async fn select_peers(&self, candidates: &[[u8; 32]], count: usize) -> Vec<[u8; 32]> {
        if count == 0 || candidates.is_empty() {
            return Vec::new();
        }
        let mut order: Vec<[u8; 32]> = candidates.to_vec();
        let mut i = order.len();
        while i > 1 {
            let j = (rand::random::<u64>() as usize) % i;
            order.swap(i - 1, j);
            i -= 1;
        }
        let now = now_secs();
        let th = self.thresholds();
        let rate = self.creation_rate_permille();
        let mut selected: Vec<[u8; 32]> = Vec::with_capacity(count);
        let mut taken: std::collections::HashSet<[u8; 32]> = std::collections::HashSet::new();
        let mut map = self.inner.lock().await;
        // The first pass selects fast peers that are also well integrated.
        // Unknown peers are never inserted on read so NetDB scans do not bloat the map.
        for &pk in &order {
            if selected.len() == count {
                break;
            }
            let Some(p) = map.get_mut(&pk) else {
                continue;
            };
            let roll = rand::random::<u32>();
            if p.is_bad_roll(now, roll, rate) {
                continue;
            }
            let spd = p.speed_value_at(now);
            let fast = spd > 0.0 && spd >= th.speed;
            if fast && p.integration_value(now) >= th.integration && taken.insert(pk) {
                selected.push(pk);
            }
        }
        // The second pass selects high-capacity peers, recognized by
        // bandwidth class or sustained throughput.
        for &pk in &order {
            if selected.len() == count {
                break;
            }
            if taken.contains(&pk) {
                continue;
            }
            let Some(p) = map.get_mut(&pk) else {
                continue;
            };
            let roll = rand::random::<u32>();
            if p.is_bad_roll(now, roll, rate) {
                continue;
            }
            let high = p.bw_rank() >= bw_class_rank('O')
                || (th.capacity > 0.0 && p.capacity_value(now) >= th.capacity);
            if high && taken.insert(pk) {
                selected.push(pk);
            }
        }
        // The third pass selects any remaining peer that is not bad (including
        // unseen peers without inserting empty stub profiles).
        for &pk in &order {
            if selected.len() == count {
                break;
            }
            if taken.contains(&pk) {
                continue;
            }
            let roll = rand::random::<u32>();
            let bad = if let Some(p) = map.get_mut(&pk) {
                p.is_bad_roll(now, roll, rate)
            } else {
                rate < u64::from(roll % 100) * 10
            };
            if bad {
                continue;
            }
            selected.push(pk);
        }
        selected
    }

    /// Learns each candidate's advertised `caps` and reports its
    /// [`SelectionFlags`] for the entire batch under **one** lock
    /// acquisition, without inserting empty stubs or refreshing `last_access_secs`
    /// when caps are unchanged (so `prune_idle` can reclaim untouched NetDB peers).
    pub async fn selection_snapshot(
        &self,
        candidates: &[(&[u8; 32], &str)],
    ) -> HashMap<[u8; 32], SelectionFlags> {
        let now = now_secs();
        let rate = self.creation_rate_permille();
        let mut map = self.inner.lock().await;
        let mut out = HashMap::with_capacity(candidates.len());
        for (pk, caps) in candidates {
            let roll = rand::random::<u32>();
            if let Some(p) = map.get_mut(*pk) {
                let prev = (p.bw_class, p.is_floodfill_peer, p.rejected_all);
                learn_caps(p, caps);
                if (p.bw_class, p.is_floodfill_peer, p.rejected_all) != prev {
                    p.last_access_secs = now;
                }
                out.insert(
                    **pk,
                    SelectionFlags {
                        bad: p.is_bad_roll(now, roll, rate),
                        soft_bad: p.soft_bad_at(now),
                        high_bandwidth: p.is_high_bandwidth_class(),
                        bw_class: p.bw_class,
                    },
                );
            } else if !caps.is_empty() {
                let p = entry(&mut map, pk);
                learn_caps(p, caps);
                out.insert(
                    **pk,
                    SelectionFlags {
                        bad: p.is_bad_roll(now, roll, rate),
                        soft_bad: p.soft_bad_at(now),
                        high_bandwidth: p.is_high_bandwidth_class(),
                        bw_class: p.bw_class,
                    },
                );
            } else {
                let bad = rate < u64::from(roll % 100) * 10;
                out.insert(
                    **pk,
                    SelectionFlags {
                        bad,
                        soft_bad: true,
                        high_bandwidth: false,
                        bw_class: '\0',
                    },
                );
            }
        }
        out
    }

    /// Returns the number of tracked profiles for diagnostics.
    pub async fn len(&self) -> usize {
        self.inner.lock().await.len()
    }

    /// Aggregates live profiling statistics for the console `/api/status` and
    /// i2pcontrol, replacing the old standalone profiling database that was
    /// never fed and always reported zeros. This legacy helper counts every
    /// peer that was *ever* connected as connected and reliable; prefer
    /// [`Self::stats_with_active`].
    #[allow(dead_code)] // Retained.
    pub async fn stats(&self) -> ProfileStats {
        self.stats_with_active(&std::collections::HashSet::new()).await
    }

    /// Like [`Self::stats`], but counts as "connected" and "reliable" only
    /// peers that currently hold a live transport session, rather than every
    /// peer that ever connected. The console once showed the all-time figure
    /// (live48 reported 10 533 "connected" peers while only about 1 700
    /// sessions existed).
    pub async fn stats_with_active(
        &self,
        active: &std::collections::HashSet<[u8; 32]>,
    ) -> ProfileStats {
        let now = now_secs();
        let map = self.inner.lock().await;
        let mut connected = 0usize;
        let mut reliable = 0usize;
        let mut rtt_sum = 0.0f64;
        let mut rtt_samples = 0usize;
        let mut successes = 0u64;
        let mut failures = 0u64;
        for (pk, p) in map.iter() {
            if active.contains(pk) && p.has_connected {
                connected += 1;
                if p.is_reliable_at(true, now) {
                    reliable += 1;
                }
            }
            if p.dial_rtt_ms > 0.0 {
                rtt_sum += p.dial_rtt_ms as f64;
                rtt_samples += 1;
            }
            successes += p.tunnels_agreed as u64;
            failures += p.tunnels_declined as u64 + p.tunnels_non_replied.round() as u64;
        }
        ProfileStats {
            total_peers: map.len(),
            connected_peers: connected,
            reliable_peers: reliable,
            avg_rtt_ms: if rtt_samples > 0 {
                rtt_sum / rtt_samples as f64
            } else {
                0.0
            },
            tunnel_successes: successes,
            tunnel_failures: failures,
        }
    }

    /// Builds a per-peer snapshot for the console's peer monitor.
    ///
    /// There is one row for each tracked profile plus one for every peer that
    /// holds a session but has no profile yet, because a connection that has
    /// not carried traffic creates no profile and the monitor must still list
    /// it. Both maps are read under the one profile lock, so the counters of
    /// a row remain consistent with the selection data.
    pub async fn peer_rows(
        &self,
        active: &std::collections::HashSet<[u8; 32]>,
        sessions: &std::collections::HashMap<[u8; 32], crate::context::SessionMeta>,
    ) -> Vec<PeerRow> {
        let now = now_secs();
        let map = self.inner.lock().await;
        let mut rows: Vec<PeerRow> = Vec::with_capacity(map.len().max(active.len()));
        for (pk, p) in map.iter() {
            rows.push(peer_row(pk, p, active, sessions, now));
        }
        let unknown = PeerProfile::default();
        for pk in active {
            if !map.contains_key(pk) {
                rows.push(peer_row(pk, &unknown, active, sessions, now));
            }
        }
        rows
    }
}

/// Constructs one monitor row (see [`PeerRow`]).
fn peer_row(
    pk: &[u8; 32],
    p: &PeerProfile,
    active: &std::collections::HashSet<[u8; 32]>,
    sessions: &std::collections::HashMap<[u8; 32], crate::context::SessionMeta>,
    now: u64,
) -> PeerRow {
    let connected = active.contains(pk);
    // A session that has ended leaves no metadata behind, and a peer that no
    // longer holds a session is never reported with a transport.
    let meta = if connected { sessions.get(pk) } else { None };
    PeerRow {
        short_hash: hex::encode(&pk[..8]),
        public_key: *pk,
        connected,
        transport: meta.map(|m| m.transport),
        outbound: meta.map(|m| m.outbound).unwrap_or(false),
        session_age_secs: meta
            .map(|m| now.saturating_sub(m.since_secs))
            .unwrap_or(0),
        rtt_ms: p.dial_rtt_ms,
        bandwidth_class: p.bw_class,
        tunnels_agreed: p.tunnels_agreed,
        tunnels_declined: p.tunnels_declined,
        tunnels_non_replied: p.tunnels_non_replied,
        floodfill: p.is_floodfill_peer,
        // This follows the same rule as the aggregate
        // `ProfileStats::reliable_peers`, keeping the summary above the list
        // in agreement with its individual rows.
        reliable: p.is_reliable_at(connected, now),
        banned: p.duplicated || p.unreachable_active(now),
        bytes_sent: p.bytes_sent,
        bytes_received: p.bytes_received,
        last_heard_secs: p.last_heard_from_secs,
        last_send_secs: p.last_send_success_secs,
    }
}

#[cfg(test)]
mod tests;
