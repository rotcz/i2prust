//! Replay protection for tunnel build requests, kept as a ring of hourly
//! Bloom filters over the 32-byte reply keys; the current and previous hours
//! are retained, and a duplicate reply key seen within that window is
//! refused.
//!
//! The sizing has a long memory because each too-small filter left its mark
//! in discarded legitimate builds. The first version used 4096 bits with a
//! single 2-byte index and dropped **37 of 571** legitimate short builds in
//! 46 minutes as false "replays", a count close to the expected Bloom
//! false-positive figure of N^2/8192. A first resizing to `1 << 17` bits
//! remained too small once a live rate of **11121 short builds in 56 minutes,
//! roughly 200 per minute**, produced 165 false drops under the same N^2 law,
//! because one index window was capped at 2^16. The filter settled first on
//! `BLOOM_BITS = 1 << 20` bits with two indices drawn from independent 32-bit
//! key windows, which brought the expected false positives at the observed
//! peak to one or two per hour, and later moved to `BLOOM_BITS = 1 << 22`
//! with `BLOOM_HASHES = 4`, lowering that expectation further. The reference
//! protocol keeps a comparable decaying Bloom filter for the tunnel lifetime,
//! sizing its filter with `m` between 17 and 23 for roughly 6K requests per
//! hour.
//!
//! In the transit build handlers (2026-10-09), the record's 32-byte reply key is
//! passed to `TunnelManager::build_reply_key_is_replay` immediately after the
//! record decrypts, following the rule that the 32-byte AES-256 reply key must be
//! fed into the Bloom filter; a replayed build is dropped without any reply.

/// The number of bits in each hourly filter: 512 KiB per bucket and 1 MiB for
/// the 2-hour ring (`1 << 22` bits).
///
/// And found that with `1 << 20` bits and k = 2, synthetic runs at 30 and 80 unique
/// build requests per second hit 4.43% and 19.25% false positives. Sizing the
/// filter to `1 << 22` bits with k = 4, using two 64-bit keyed SipHash-2-4 outputs
/// split into 32-bit halves so that the same two hashes supply four bit probes,
/// brings false positives below 0.02% at 30 requests per second and to roughly 0.4%
/// at 80 requests per second for 1 MiB total.
#[cfg(feature = "spec-tunnels")]
const BLOOM_BITS: usize = 1 << 22;

/// The number of bit indices probed for each build reply key in
/// [`BloomHour`].
#[cfg(feature = "spec-tunnels")]
const BLOOM_HASHES: usize = 4;

/// The duration, in milliseconds, of one Bloom generation for `TunnelData`
/// IVs.
///
/// The filter exists against fragment corruption: a replayed cell decrypts to the
/// same plaintext and enters the endpoint's `FragmentAssembler` twice, disturbing
/// the order of a multi-cell message. The earlier exact window stored 4096 IVs for
/// 30 seconds and evicted the oldest whenever its capacity filled, so at a few
/// hundred cells per second a repeat became acceptable again after roughly a
/// second. The reference protocol keeps a decaying Bloom filter for the 10-minute
/// tunnel lifetime, and this filter likewise retains the current generation and the
/// one before it.
pub const IV_REPLAY_BUCKET_MS: u64 = 600_000;

/// The number of bit indices derived for each IV: four indices keep each
/// generation usable under high cell rates without extra SipHash passes,
/// because two 64-bit hashes split into four 32-bit halves yield all four.
const IV_REPLAY_HASHES: usize = 4;

/// The number of bits per generation and shard, 256 KiB (`1 << 21` bits).
///
/// [`crate::tunnel::ShardedIvReplay`] keeps 32 shards across 2 generations, a 16
/// MiB whole-router ceiling allocated lazily per shard. Raising the size from
/// `1 << 19` bits (4 MiB) to `1 << 21` bits (16 MiB) cuts false positives at 4 000
/// IVs per second from 4.09% to roughly 0.04%, and at 8 000 IVs per second from
/// 19.22% to roughly 0.46%, while preserving full two-generation replay coverage
/// across epoch boundaries.
pub const IV_REPLAY_BUCKET_BITS: usize = 1 << 21;

/// Salts for the two SipHash passes used by [`IvReplayWindow::iv_indices`]: each
/// 64-bit digest contributes its low and high 32-bit halves, so two keyed hashes
/// supply the four independent bit indices.
const IV_INDEX_SALT: [[u64; 2]; 2] = [
    [0x736f_6d65_7073_6575, 0x646f_7261_6e64_6f6d],
    [0x6c79_6765_6e65_7261, 0x7465_6462_7974_6573],
];

/// A two-generation Bloom filter of recently seen `TunnelData` IVs, where the
/// IV is the 16-byte value that prefixes every cell's payload.
#[derive(Debug)]
pub struct IvReplayWindow {
    /// The current and previous generation, alternating as time advances.
    buckets: [Vec<u64>; 2],
    /// The value `now_ms / IV_REPLAY_BUCKET_MS` for the current generation.
    epoch: u64,
    /// The index of the current generation within `buckets`.
    current: usize,
    /// A per-instance SipHash key drawn from the OS random source (`OsRng`),
    /// so that a peer cannot choose IVs that steer the filter into false
    /// positives, following the same rule as the build-reply filter.
    key: [u64; 2],
    /// The number of IVs accepted in the current generation, kept for
    /// diagnostics only.
    accepted: usize,
}

impl Default for IvReplayWindow {
    fn default() -> Self {
        Self::new()
    }
}

impl IvReplayWindow {
    /// Creates a filter with a fresh random index key. The backing bitsets
    /// are allocated lazily on the first write, so idle shards and
    /// lightweight test instances consume no buffer RAM until cells actually
    /// arrive.
    pub fn new() -> Self {
        use rand::rngs::SysRng;
        use rand::TryRng;
        Self {
            buckets: [Vec::new(), Vec::new()],
            epoch: 0,
            current: 0,
            key: [SysRng.try_next_u64().expect("OS CSPRNG"), SysRng.try_next_u64().expect("OS CSPRNG")],
            accepted: 0,
        }
    }

    fn ensure_bucket(&mut self, bucket: usize) {
        let words = IV_REPLAY_BUCKET_BITS / 64;
        if self.buckets[bucket].len() != words {
            self.buckets[bucket].resize(words, 0);
        }
    }

    /// Derives decorrelated bit indices for `iv` through two keyed SipHash-2-4
    /// passes, splitting each into low and high 32-bit halves.
    ///
    /// The earlier version padded the 16-byte IV to a 32-byte block and
    /// performed four separate hashes. An IV measures exactly two SipHash
    /// words, however, and a 64-bit digest contains two disjoint 32-bit
    /// halves, so two hashes produce four independent indices with half the
    /// compression rounds.
    fn iv_indices(&self, iv: &[u8; 16]) -> [usize; IV_REPLAY_HASHES] {
        let h1 = siphash24_16(
            [
                self.key[0] ^ IV_INDEX_SALT[0][0],
                self.key[1] ^ IV_INDEX_SALT[0][1],
            ],
            iv,
        );
        let h2 = siphash24_16(
            [
                self.key[0] ^ IV_INDEX_SALT[1][0],
                self.key[1] ^ IV_INDEX_SALT[1][1],
            ],
            iv,
        );
        let mask = IV_REPLAY_BUCKET_BITS - 1;
        [
            (h1 as usize) & mask,
            ((h1 >> 32) as usize) & mask,
            (h2 as usize) & mask,
            ((h2 >> 32) as usize) & mask,
        ]
    }

    fn bucket_contains(&self, bucket: usize, indices: &[usize; IV_REPLAY_HASHES]) -> bool {
        let words = &self.buckets[bucket];
        if words.is_empty() {
            return false;
        }
        indices
            .iter()
            .all(|&idx| (words[idx / 64] >> (idx % 64)) & 1 == 1)
    }

    /// Records `iv` and returns `false` when it was already seen in the
    /// current or previous generation, which marks the cell as a duplicate or
    /// replay.
    pub fn first_seen(&mut self, iv: [u8; 16], now_ms: u64) -> bool {
        let epoch = now_ms / IV_REPLAY_BUCKET_MS;
        if epoch != self.epoch {
            if epoch == self.epoch + 1 {
                self.current ^= 1;
                self.buckets[self.current].fill(0);
            } else {
                // A gap or a backward clock jump leaves both generations
                // stale, and neither may filter new cells.
                self.buckets[0].fill(0);
                self.buckets[1].fill(0);
                self.current = 0;
            }
            self.epoch = epoch;
            self.accepted = 0;
        }
        let indices = self.iv_indices(&iv);
        if self.bucket_contains(self.current, &indices)
            || self.bucket_contains(self.current ^ 1, &indices)
        {
            return false;
        }
        self.ensure_bucket(self.current);
        for idx in indices {
            self.buckets[self.current][idx / 64] |= 1u64 << (idx % 64);
        }
        self.accepted += 1;
        true
    }

    /// The number of IVs accepted in the current generation, for diagnostics
    /// and log context.
    pub fn len(&self) -> usize {
        self.accepted
    }
}

/// A single hour's Bloom filter, holding `BLOOM_BITS` bits with k = 4.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone)]
pub struct BloomHour {
    start_hour: u32,
    bits: Vec<u64>,
}

/// The SipHash-2-4 initialization constants through.
const SIP_C0: u64 = 0x736f_6d65_7073_6575;
const SIP_C1: u64 = 0x646f_7261_6e64_6f6d;
const SIP_C2: u64 = 0x6c79_6765_6e65_7261;
const SIP_C3: u64 = 0x7465_6462_7974_6573;

/// A single SipHash-2-4 round performs the permutation that both the
/// compression pass and the finalization pass share.
fn sipround(v: &mut [u64; 4]) {
    v[0] = v[0].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(13);
    v[1] ^= v[0];
    v[0] = v[0].rotate_left(32);
    v[2] = v[2].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(16);
    v[3] ^= v[2];
    v[0] = v[0].wrapping_add(v[3]);
    v[3] = v[3].rotate_left(21);
    v[3] ^= v[0];
    v[2] = v[2].wrapping_add(v[1]);
    v[1] = v[1].rotate_left(17);
    v[1] ^= v[2];
    v[2] = v[2].rotate_left(32);
}

/// SipHash-2-4 over one 32-byte hash block with an explicit 128-bit key.
///
/// The function is inlined rather than supplied by a new dependency, because the
/// workspace `Cargo.lock` must not gain new crates and the filters need only the
/// fixed-length case. The build-reply Bloom filter hashes 32-byte reply keys with
/// this function, while the `TunnelData` IV filter uses [`siphash24_16`].
#[cfg(feature = "spec-tunnels")]
fn siphash24(key: [u64; 2], data: &[u8; 32]) -> u64 {
    let mut v = [
        key[0] ^ SIP_C0,
        key[1] ^ SIP_C1,
        key[0] ^ SIP_C2,
        key[1] ^ SIP_C3,
    ];
    let mut words = [0u64; 4];
    for (i, word) in words.iter_mut().enumerate() {
        let mut b = [0u8; 8];
        b.copy_from_slice(&data[i * 8..i * 8 + 8]);
        *word = u64::from_le_bytes(b);
    }
    for m in words {
        v[3] ^= m;
        sipround(&mut v);
        sipround(&mut v);
        v[0] ^= m;
    }
    // A 32-byte message divides evenly into SipHash words, so the final block
    // carries the length alone.
    let last = 32u64 << 56;
    v[3] ^= last;
    sipround(&mut v);
    sipround(&mut v);
    v[0] ^= last;
    v[2] ^= 0xff;
    for _ in 0..4 {
        sipround(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// SipHash-2-4 over exactly one 16-byte message block, the `TunnelData` IV.
///
/// An IV is two SipHash message words rather than half of a zero-padded 32-byte
/// block: the final block carries only the length (`16 << 56`), so one hash costs
/// two compression rounds instead of four.
fn siphash24_16(key: [u64; 2], iv: &[u8; 16]) -> u64 {
    let mut v = [
        key[0] ^ SIP_C0,
        key[1] ^ SIP_C1,
        key[0] ^ SIP_C2,
        key[1] ^ SIP_C3,
    ];
    let mut words = [0u64; 2];
    for (i, word) in words.iter_mut().enumerate() {
        let mut b = [0u8; 8];
        b.copy_from_slice(&iv[i * 8..i * 8 + 8]);
        *word = u64::from_le_bytes(b);
    }
    for m in words {
        v[3] ^= m;
        sipround(&mut v);
        sipround(&mut v);
        v[0] ^= m;
    }
    // A 16-byte message divides evenly, so the final block carries the length
    // alone.
    let last = 16u64 << 56;
    v[3] ^= last;
    sipround(&mut v);
    sipround(&mut v);
    v[0] ^= last;
    v[2] ^= 0xff;
    for _ in 0..4 {
        sipround(&mut v);
    }
    v[0] ^ v[1] ^ v[2] ^ v[3]
}

/// Derives four decorrelated bit indices from two keyed SipHash-2-4 passes. Each
/// 64-bit digest lends its two independent 32-bit halves; because the four indices
/// cover `BLOOM_BITS` (`1 << 22`, a power of two), bit masking is equivalent to
/// reducing each index modulo `BLOOM_BITS`.
#[cfg(feature = "spec-tunnels")]
fn indices(secret_key: &[u64; 2], h: &[u8; 32]) -> [usize; BLOOM_HASHES] {
    let k2 = [
        secret_key[0] ^ 0x736f_6d65_7073_6575,
        secret_key[1] ^ 0x646f_7261_6e64_6f6d,
    ];
    let h1 = siphash24(*secret_key, h);
    let h2 = siphash24(k2, h);
    let mask = BLOOM_BITS - 1;
    [
        (h1 as usize) & mask,
        ((h1 >> 32) as usize) & mask,
        (h2 as usize) & mask,
        ((h2 >> 32) as usize) & mask,
    ]
}

#[cfg(feature = "spec-tunnels")]
impl BloomHour {
    pub fn new(hour: u32) -> Self {
        Self {
            start_hour: hour,
            bits: vec![0; BLOOM_BITS / 64],
        }
    }

    pub fn add(&mut self, secret_key: &[u64; 2], h: &[u8; 32]) {
        for idx in indices(secret_key, h) {
            let w = idx / 64;
            let bit = idx % 64;
            self.bits[w] |= 1u64 << bit;
        }
    }

    pub fn contains(&self, secret_key: &[u64; 2], h: &[u8; 32]) -> bool {
        indices(secret_key, h).iter().all(|&idx| {
            let w = idx / 64;
            let bit = idx % 64;
            (self.bits[w] >> bit) & 1 == 1
        })
    }
}

/// A ring buffer of hourly Bloom filters for replay detection.
///
/// It keeps at most 2 hours, the current and the previous, and rotates
/// automatically when a new hour is encountered.
#[cfg(feature = "spec-tunnels")]
#[derive(Debug, Clone)]
pub struct ReplayFilter {
    ring: Vec<BloomHour>,
    /// The per-instance SipHash key that keeps Bloom indices unpredictable to a
    /// peer selecting the reply keys.
    secret_key: [u64; 2],
}

#[cfg(feature = "spec-tunnels")]
impl Default for ReplayFilter {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "spec-tunnels")]
impl ReplayFilter {
    /// Creates a filter with a fresh random index key.
    pub fn new() -> Self {
        use rand::rngs::SysRng;
        use rand::TryRng;
        Self {
            ring: Vec::new(),
            secret_key: [SysRng.try_next_u64().expect("OS CSPRNG"), SysRng.try_next_u64().expect("OS CSPRNG")],
        }
    }

    /// Removes hours older than 1 from `cur` and ensures that `cur` itself
    /// exists in the ring.
    pub fn rotate(&mut self, cur: u32) {
        // The `start_hour <= cur` test must be explicit: saturating
        // subtraction would leave buckets stamped in the future by a backward
        // clock jump in the ring forever.
        self.ring
            .retain(|b| b.start_hour <= cur && cur - b.start_hour <= 1);
        if !self.ring.iter().any(|b| b.start_hour == cur) {
            self.ring.push(BloomHour::new(cur));
        }
    }

    /// Checks whether `key_hash` has been seen and inserts it if not,
    /// returning `true` when the key was already present and the request is
    /// therefore a replay.
    pub fn check_then_insert(&mut self, hour: u32, key_hash: &[u8]) -> bool {
        self.rotate(hour);
        let mut key = [0u8; 32];
        let n = key_hash.len().min(32);
        key[..n].copy_from_slice(&key_hash[..n]);
        let secret = self.secret_key;
        let seen = self.ring.iter().any(|b| b.contains(&secret, &key));
        if !seen {
            if let Some(cur) = self.ring.iter_mut().find(|b| b.start_hour == hour) {
                cur.add(&secret, &key);
            }
        }
        seen
    }
}

#[cfg(test)]
mod tests;
