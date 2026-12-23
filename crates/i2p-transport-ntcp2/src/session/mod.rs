//! NTCP2 session management, written to the protocol specification.
//!
//! This module carries the lifecycle of NTCP2 sessions:
//! - on the client side, session establishment in the initiator role (Alice);
//! - on the server side, incoming connection handling in the responder role
//!   (Bob);
//! - data-phase I/O with an idle timeout, under which any send or receive counts
//!   as activity and no periodic keepalive exists. There is no per-session I2NP
//!   duplicate filter; duplicate suppression belongs to the router
//!   (`RouterContext::check_and_insert_dedup`), while SSU2 keeps the per-session
//!   map that its own reference rule describes.
//!
//! # Noise_XK Handshake
//!
//! NTCP2 uses the custom Noise_XK pattern
//! `Noise_XKaesobfse+hs2+hs3_25519_ChaChaPoly_SHA256`.
//!
//! ## Message Flow
//!
//! Every handshake message is sent raw, without any length prefix; the 2-byte
//! obfuscated length field exists only in the data phase.
//!
//! ### SessionRequest (Alice to Bob)
//! 1. The AES-CBC layer encrypts the ephemeral key X with Bob's IdentHash and his
//!    published IV.
//! 2. KDF1Alice mixes X into the hash, performs DH(AliceEphemeral, BobStatic),
//!    and mixes the result into the key.
//! 3. The options block (16 bytes: netID, ver, padLen, m3p2Len, tsA) is sealed
//!    with AEAD.
//! 4. The encrypted options are mixed into the hash, random padding is appended,
//!    and the padding is mixed in turn.
//!
//! ### SessionCreated (Bob to Alice)
//! 1. The AES-CBC layer decrypts X, then KDF1Bob mixes X into the hash, performs
//!    DH(BobStatic, X), and mixes the result into the key.
//! 2. Ephemeral key Y is encrypted with AES-CBC under the chained IV from
//!    message 1.
//! 3. KDF2Bob mixes Y into the hash, performs DH(Y, X), and mixes the result into
//!    the key.
//! 4. The options block (16 bytes: padLen, tsB) is sealed with AEAD.
//! 5. The encrypted options are mixed into the hash, random padding is appended,
//!    and the padding is mixed in turn.
//!
//! ### SessionConfirmed (Alice to Bob)
//! The raw layout is `[m3p1: 48][m3p2: m3p2Len]`, where `m3p2Len` was advertised
//! in the SessionRequest options block.
//! 1. The AES-CBC layer decrypts Y, then KDF2Alice mixes Y into the hash, performs
//!    DH(AliceEphemeral, Y), and mixes the result into the key.
//! 2. The options block is decrypted with AEAD.
//! 3. m3p1 (48 bytes: Alice's static key S plus a 16-byte MAC) is encrypted with
//!    the KDF2 key and nonce 1.
//! 4. m3p1 is mixed into the hash, and KDF3Alice performs
//!    DH(AliceStatic, BobEphemeral) and mixes the result into the key.
//! 5. m3p2 (a RouterInfo block, optionally with Options or Padding blocks) is
//!    encrypted with the KDF3 key and nonce 0.
//! 6. m3p2 is mixed into the hash.
//!
//! ### Bob processes SessionConfirmed
//! 1. m3p1 is decrypted with AEAD under nonce 1, yielding Alice's static key,
//!    which is then mixed into the hash along with m3p1.
//! 2. KDF3Bob performs DH(BobEphemeral, AliceStatic) and mixes the result into the
//!    key.
//! 3. m3p2 is decrypted with AEAD under nonce 0, yielding the RouterInfo, which is
//!    mixed into the hash along with m3p2.

use anyhow::{anyhow, Result};
use i2p_core::router_info::VerifiedRouterInfo;
use i2p_core::RouterInfo;
use i2p_crypto::keys::RouterKeys;
use i2p_crypto::noise::{
    aes_cbc_decrypt_ephemeral, aes_cbc_encrypt_ephemeral, derive_data_phase_keys, x25519_agree,
    NoiseXkState, NTCP2_PROTOCOL_NAME,
};
use i2p_i2np::msg::{default_expiration, next_message_id, I2npMessage};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use tokio::io::BufReader;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tracing::{debug, info, warn};
use x25519_dalek as x25519;

use crate::blocks::{self, Block};
use crate::frame::{
    read_frame_obfs, read_raw, write_frame_obfs_in_place, write_raw, SipLenMask, FRAME_LEN_SLOT,
};
use crate::{I2npOutbound, InboundI2np, PqVariant};

const NTCP2_CLOCK_SKEW: u64 = 60; // Measured in seconds.
const NTCP2_SESSION_HANDSHAKE_MAX_SIZE: usize = 287;
/// This is the network identifier of the public I2P network.
const I2P_NET_ID: u8 = 2;
/// This is the NTCP2 protocol version understood by the implementation.
const NTCP2_VERSION: u8 = 2;
/// This per-read timeout bounds handshake reads: an unfinished NTCP2 handshake is
/// ended after roughly 10 s, matching the reference establish timeout.
const HANDSHAKE_READ_TIMEOUT: Duration = Duration::from_secs(10);
/// This ceiling bounds peer-declared handshake padding, as the reference bounds
/// it against the maximum message size.
const MAX_HANDSHAKE_PADDING: usize = 4096;
/// This ceiling bounds the peer-declared m3p2 length, which carries a RouterInfo
/// of roughly 1 to 3 KB plus its block headers.
const MAX_M3P2_LEN: usize = 8192;
/// The deadline for the hybrid `e1` token. Alice writes X, `e1`, the options
/// block and the padding back to back in one burst, so a legitimate peer delivers
/// it immediately after X. Peers that send only X and then stall (live80: 181
/// requests marked hybrid and never sent `e1`, about 50 % of all hybrid attempts)
/// need not hold the task and socket for the full 10 s handshake deadline.
const HANDSHAKE_E1_TIMEOUT: Duration = Duration::from_secs(3);
/// The inactivity window inside [`HANDSHAKE_E1_TIMEOUT`]: the total budget still
/// applies to a peer that keeps sending, while one that stops mid-token is
/// dropped after this shorter silence. A legitimate peer writes `X`, `e1`, the
/// options block and the padding back to back, so the next bytes arrive within a
/// round trip. Measured on the public port, `hybrid e1` stalls arrive with 32 to
/// 95 bytes and then silence (about 96 per minute), so the 3 s total was the
/// dominant socket cost.
const HANDSHAKE_E1_IDLE: Duration = Duration::from_secs(1);
/// The inactivity window for the classic options block that follows `X`: the same
/// reasoning applies, because the peer writes it in the same buffer, and a second
/// of silence means the request is not a live one.
const HANDSHAKE_OPTIONS_IDLE: Duration = Duration::from_secs(1);
/// The window for peeking at the first 32 bytes after a hybrid-marked `X`, used
/// to recognize peers that set the marker but then speak classic NTCP2: they send
/// 32 to 95 bytes there and never an ML-KEM key, as measured on the live fleet.
const PROBE_OPTIONS_TIMEOUT: Duration = Duration::from_millis(700);

/// This counter counts hybrid-marked `SessionRequest`s rescued as **classic**
/// because the bytes after `X` verified as a classic options block once the `e1`
/// read gave up.
///
/// Peers on the live network set the hybrid marker in `X` and then speak classic
/// NTCP2; strict marker-driven handling would drop them, because it reads a fixed
/// ML-KEM length or assigns the PQ protocol version at once. The probe in
/// [`handle_incoming`]'s caller catches the ones whose options block is already
/// buffered; this counter is the rest, the ones the fallback rescues after the
/// 3 s stall.
pub static NTCP2_CLASSIC_AFTER_MARKER: AtomicU64 = AtomicU64::new(0);
/// This counter counts hybrid-marked requests where **neither** hypothesis
/// verified: the bytes after `X` formed no classic options block, and no ML-KEM
/// variant ever completed, as with broken implementations, sweeps and scanners.
pub static NTCP2_HYBRID_NO_HYPOTHESIS: AtomicU64 = AtomicU64::new(0);

/// This function returns `(classic_after_marker, hybrid_no_hypothesis)`; see
/// [`NTCP2_CLASSIC_AFTER_MARKER`]. The pair is published in the router's resource
/// line so that the two live classes remain distinguishable without a packet
/// capture.
pub fn hybrid_marker_fallback_counts() -> (u64, u64) {
    (
        NTCP2_CLASSIC_AFTER_MARKER.load(Ordering::Relaxed),
        NTCP2_HYBRID_NO_HYPOTHESIS.load(Ordering::Relaxed),
    )
}

/// This counter counts inbound I2NP messages lost between the data-phase frame and
/// the router: expired, undecodable, or refused by the router's inbound channel.
pub static NTCP2_INBOUND_DROPPED: AtomicU64 = AtomicU64::new(0);
/// This counter counts handshakes that ended in error before the data phase:
/// responder rejections (network ID, version, clock, AEAD, or RouterInfo checks)
/// and failed initiator handshakes.
pub static NTCP2_HANDSHAKE_ERRORS: AtomicU64 = AtomicU64::new(0);
/// This counter counts data-phase frames the peer could not deliver intact: shorter
/// than the AEAD tag, carrying a mismatched AEAD tag, or holding a malformed block
/// stream. Any of these kills or truncates the frame.
pub static NTCP2_FRAMING_ERRORS: AtomicU64 = AtomicU64::new(0);

/// This function returns `(inbound_dropped, handshake_errors, framing_errors)`, the
/// NTCP2 counterpart of [`hybrid_marker_fallback_counts`], published in the
/// router's resource line and its I2PControl `resources` block.
pub fn error_counts() -> (u64, u64, u64) {
    (
        NTCP2_INBOUND_DROPPED.load(Ordering::Relaxed),
        NTCP2_HANDSHAKE_ERRORS.load(Ordering::Relaxed),
        NTCP2_FRAMING_ERRORS.load(Ordering::Relaxed),
    )
}

/// This constant sets how long the encrypted `X` block of a `SessionRequest` stays
/// in the replay cache.
const X_REPLAY_TTL: Duration = Duration::from_secs(300);
/// This constant gives the replay cache an absolute cap, so that a flood of
/// unique `X` blocks cannot make it grow without bound.
const X_REPLAY_MAX: usize = 8192;
/// The bounds of the delay between the start of an inbound handshake and the socket
/// close after it fails (probe resistance).
///
/// A classic request fails on the `X` AEAD tag within milliseconds, whereas a
/// hybrid-marked one spends [`HANDSHAKE_E1_IDLE`] waiting for `e1`. The old fixed
/// 250 ms drain plus 50 ms jitter therefore closed classic sockets about 1 s
/// earlier and leaked the marker bit, the 1-bit timing oracle. Anchoring the close
/// on the handshake start puts both classes in the same 1.05 to 1.35 s window.
const ABORT_CLOSE_DELAY_MIN_MS: u64 = 1050;
const ABORT_CLOSE_DELAY_MAX_MS: u64 = 1350;

struct SeenXCache {
    entries: std::collections::HashMap<[u8; 32], Instant>,
    ops_since_prune: u32,
    last_prune: Instant,
}

/// Recently seen `SessionRequest` `X` blocks. A replay is useless to an attacker,
/// since Bob's ephemeral `Y` differs and the options tag never validates, yet the
/// replay is recognizable before the DH work is done.
static SEEN_X: std::sync::OnceLock<std::sync::Mutex<SeenXCache>> = std::sync::OnceLock::new();

/// This helper records `x` and returns `true` when it had already been seen within
/// [`X_REPLAY_TTL`].
///
/// Expiry sweeps are amortized (at most once every 64 handshakes & 5 s, or when
/// the table hits [`X_REPLAY_MAX`]) while hits still verify `elapsed < X_REPLAY_TTL`,
/// avoiding an O(`X_REPLAY_MAX`) full-table `retain` under the global mutex on
/// every incoming `SessionRequest`.
fn x_seen_before(x: &[u8; 32]) -> bool {
    const PRUNE_EVERY_OPS: u32 = 64;
    const PRUNE_MIN_INTERVAL: Duration = Duration::from_secs(5);
    let now = Instant::now();
    let cache = SEEN_X.get_or_init(|| {
        std::sync::Mutex::new(SeenXCache {
            entries: std::collections::HashMap::new(),
            ops_since_prune: 0,
            last_prune: now,
        })
    });
    let mut guard = match cache.lock() {
        Ok(g) => g,
        Err(poisoned) => poisoned.into_inner(),
    };
    if let Some(&seen_at) = guard.entries.get(x) {
        if now.duration_since(seen_at) < X_REPLAY_TTL {
            return true;
        }
        guard.entries.remove(x);
    }
    guard.ops_since_prune = guard.ops_since_prune.saturating_add(1);
    let should_prune = guard.entries.len() >= X_REPLAY_MAX
        || (guard.ops_since_prune >= PRUNE_EVERY_OPS
            && now.duration_since(guard.last_prune) >= PRUNE_MIN_INTERVAL);
    if should_prune {
        guard.entries.retain(|_, t| now.duration_since(*t) < X_REPLAY_TTL);
        guard.ops_since_prune = 0;
        guard.last_prune = now;
    }
    if guard.entries.len() >= X_REPLAY_MAX {
        if let Some(oldest) = guard
            .entries
            .iter()
            .min_by_key(|(_, t)| **t)
            .map(|(k, _)| *k)
        {
            guard.entries.remove(&oldest);
        }
    }
    guard.entries.insert(*x, now);
    false
}

/// This helper absorbs whatever the peer already sent and holds the socket until a
/// randomized deadline measured from `started`, so that a probe cannot read the
/// failure class from the close timing. Only error paths pay this price.
///
/// It runs on the handshake's own socket: the responder handshake borrows the
/// stream and hands it back on failure (where a `try_clone` guard had kept a second
/// OS descriptor open for the whole session lifetime).
async fn drain_before_close(mut stream: TcpStream, started: Instant) {
    use rand::Rng;
    use tokio::io::AsyncReadExt;

    let span = ABORT_CLOSE_DELAY_MAX_MS - ABORT_CLOSE_DELAY_MIN_MS + 1;
    let delay = ABORT_CLOSE_DELAY_MIN_MS + rand::rng().next_u64() % span;
    let deadline = tokio::time::Instant::from_std(started + Duration::from_millis(delay));
    let mut buf = [0u8; 1024];
    let mut drained = 0u64;
    loop {
        match tokio::time::timeout_at(deadline, stream.read(&mut buf)).await {
            Ok(Ok(n)) if n > 0 => drained += n as u64,
            _ => break, // An end of file, an error, or the drain window elapsed ends the reading.
        }
    }
    if drained > 0 {
        i2p_metrics::METRICS.ntcp2_wire_in.add_bytes_only(drained);
    }
    // Keep the socket open even when the peer has already closed: the FIN must leave
    // on the same schedule as for a peer that stays connected.
    let left = deadline.saturating_duration_since(tokio::time::Instant::now());
    if !left.is_zero() {
        tokio::time::sleep(left).await;
    }
}

/// This is `read_raw` with the handshake timeout applied, so that a stalled peer
/// cannot hold a task and a socket indefinitely.
async fn read_raw_timeout(stream: &mut TcpStream, len: usize) -> Result<Vec<u8>> {
    tokio::time::timeout(HANDSHAKE_READ_TIMEOUT, read_raw(stream, len))
        .await
        .map_err(|_| anyhow!("handshake read timeout ({} bytes)", len))?
}

/// This is `read_raw` bounded by an **inactivity** window instead of one long
/// deadline: `total` still caps the whole message, while a peer that stops
/// sending mid-message is dropped after `idle`.
///
/// Every reference peer writes a handshake message as one buffer, so the
/// remaining bytes of a legitimate message follow within a round trip; the
/// measured live classes that hold sockets send 32 to 95 bytes of an
/// undecryptable request and then fall silent (about 96 per minute on the public
/// NTCP2 port). Waiting the full 10 s handshake deadline for them is pure cost.
async fn read_raw_idle(
    stream: &mut TcpStream,
    len: usize,
    idle: Duration,
    total: Duration,
    what: &str,
) -> Result<Vec<u8>> {
    use tokio::io::AsyncReadExt;
    let deadline = Instant::now() + total;
    let mut buf = vec![0u8; len];
    let mut got = 0usize;
    while got < len {
        let left_total = deadline.saturating_duration_since(Instant::now());
        if left_total.is_zero() {
            return Err(anyhow!("{what} timeout ({got} of {len} bytes)"));
        }
        let step = left_total.min(idle);
        match tokio::time::timeout(step, stream.read(&mut buf[got..])).await {
            Ok(Ok(0)) => return Err(anyhow!("{what} closed after {got} of {len} bytes")),
            Ok(Ok(n)) => {
                // Handshake reads have no frame boundary, so raw bytes are counted, and a peer
                // that dies mid-message still shows up on the wire.
                i2p_metrics::METRICS.ntcp2_wire_in.add_bytes_only(n as u64);
                got += n;
            }
            Ok(Err(e)) => return Err(anyhow!("{what} read failed after {got} of {len} bytes: {e}")),
            // Not a single byte arrived within the inactivity window, so the peer stalled.
            Err(_) if step == idle => {
                return Err(anyhow!("{what} idle timeout ({got} of {len} bytes)"))
            }
            Err(_) => return Err(anyhow!("{what} timeout ({got} of {len} bytes)")),
        }
    }
    Ok(buf)
}

/// This function checks that a Diffie-Hellman result is not the all-zero shared
/// secret of a low-order point.
fn check_dh(dh: &[u8; 32]) -> Result<()> {
    if dh.iter().all(|&b| b == 0) {
        return Err(anyhow!(
            "X25519 DH produced all-zero shared secret (low-order point)"
        ));
    }
    Ok(())
}

/// This helper peeks at the next 32 bytes of the stream without consuming them.
///
/// The peek separates a genuine hybrid request from a peer that sets the hybrid
/// marker in `X` and then speaks **classic** NTCP2: `read_e1_adaptive` only ever
/// sees the byte count after the token is consumed, and the live fleet shows 32
/// to 95 bytes there (a classic 32-byte options block with padding) and never a
/// truncated 816-byte ML-KEM key.
async fn peek32(stream: &TcpStream, deadline: Duration) -> Option<[u8; 32]> {
    let mut buf = [0u8; 32];
    match tokio::time::timeout(deadline, stream.peek(&mut buf)).await {
        Ok(Ok(n)) if n >= 32 => Some(buf),
        _ => None,
    }
}

/// This error marks a SessionCreated processing failure that most likely means
/// the peer's advertised static key (`s`) does not match the key it actually used
/// in the handshake. The reference assumes exactly this and marks the router
/// unreachable before terminating; `open_session_with_incoming` looks for this
/// error type to do the same without waiting for two consecutive failures.
#[derive(Debug)]
pub struct SessionCreatedCryptoFailure(pub String);

impl std::fmt::Display for SessionCreatedCryptoFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for SessionCreatedCryptoFailure {}

/// This function returns the current Unix time, in seconds.
fn now_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

/// This structure holds the result of a completed Alice-side handshake: the
/// connected stream together with the derived data-phase material.
pub struct AliceHandshake {
    /// `k_ab` carries traffic from Alice to Bob under AEAD.
    pub k_ab: [u8; 32],
    /// `k_ba` carries traffic from Bob to Alice under AEAD.
    pub k_ba: [u8; 32],
    /// This is the SipHash mask stream for outgoing frames (Alice to Bob).
    pub send_mask: SipLenMask,
    /// This is the SipHash mask stream for incoming frames (Bob to Alice).
    pub recv_mask: SipLenMask,
}

/// This enum holds the ML-KEM key pair used by a hybrid NTCP2 handshake, selected
/// by the negotiated [`PqVariant`].
///
/// Alice generates it for the `e1` token (her encapsulation key is sent
/// encrypted); Bob encapsulates to that key for `ekem1`.
enum PqKem {
    K512(i2p_crypto::pqc::MlKem512Ephemeral),
    K768(i2p_crypto::pqc::MlKem768Ephemeral),
    K1024(i2p_crypto::pqc::MlKem1024Ephemeral),
}

impl PqKem {
    /// This function generates a KEM key pair for the negotiated variant, following
    /// the reference selection rule.
    fn generate(variant: PqVariant) -> Result<Self> {
        Ok(match variant {
            PqVariant::K512 => Self::K512(i2p_crypto::pqc::MlKem512Ephemeral::generate()?),
            PqVariant::K1024 => Self::K1024(i2p_crypto::pqc::MlKem1024Ephemeral::generate()?),
            _ => Self::K768(i2p_crypto::pqc::MlKem768Ephemeral::generate()?),
        })
    }

    /// This method returns the encapsulation key sent (AEAD-encrypted) in the `e1`
    /// token.
    fn ek(&self) -> &[u8] {
        match self {
            Self::K512(k) => k.ek(),
            Self::K768(k) => k.ek(),
            Self::K1024(k) => k.ek(),
        }
    }

    /// This method decapsulates Bob's ciphertext (the `ekem1` token) with our secret
    /// key.
    fn decapsulate(&self, ct: &[u8]) -> Result<[u8; 32]> {
        match self {
            Self::K512(k) => k.decapsulate(ct),
            Self::K768(k) => k.decapsulate(ct),
            Self::K1024(k) => k.decapsulate(ct),
        }
    }
}

/// This function encapsulates to Alice's encapsulation key using the negotiated
/// variant, the Bob side of the `ekem1` token; it returns
/// `(ciphertext, shared_secret)`.
fn pq_encapsulate(variant: PqVariant, ek: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    match variant {
        PqVariant::K512 => i2p_crypto::pqc::mlkem512_encapsulate(ek),
        PqVariant::K1024 => i2p_crypto::pqc::mlkem1024_encapsulate(ek),
        _ => i2p_crypto::pqc::mlkem768_encapsulate(ek),
    }
}

/// This constant lists the hybrid variants ordered by `e1` ciphertext size (800,
/// 1184 and 1568 byte encapsulation keys, each plus a 16-byte AEAD tag).
const HYBRID_E1_ORDER: [PqVariant; 3] = [PqVariant::K512, PqVariant::K768, PqVariant::K1024];

/// This enum records what followed a hybrid-marked `X`.
enum E1Outcome {
    /// This arm holds a real ML-KEM ciphertext: the variant Alice chose and the Noise
    /// state positioned after `e1`, with `h` already mixed with the ciphertext.
    Hybrid {
        variant: PqVariant,
        state: NoiseXkState,
        ek: Vec<u8>,
    },
    /// This arm holds a classic 32-byte options block: the peer set the hybrid marker
    /// and then spoke classic NTCP2 (see [`NTCP2_CLASSIC_AFTER_MARKER`]). `state` has
    /// already decrypted the block, so its cipher sits after the block and only `h`
    /// still needs the ciphertext mixed; `padding_pre` holds padding bytes that came
    /// in the same burst as the options block and therefore count toward
    /// `padding_len`.
    Classic {
        state: NoiseXkState,
        encrypted: Vec<u8>,
        options: Vec<u8>,
        padding_pre: Vec<u8>,
    },
}

/// This function reads the token or tokens after a hybrid-marked `X` and decides
/// **by data** which handshake the peer is really speaking.
///
/// The hybrid specification places Alice's AEAD-encrypted ML-KEM encapsulation
/// key directly after the obfuscated `X`, but its length depends on the variant
/// *she* picked from the advertised `pq` family: 816 bytes for ML-KEM-512, 1200
/// for ML-KEM-768, or 1584 for ML-KEM-1024, each including the 16-byte tag.
/// Reading a fixed `ek_size()` for this router's configured variant makes every
/// peer that chose another family member block until the timeout (live77: 241
/// distinct peers, including routers advertising `pq=4`, set the hybrid marker in
/// `X` and then stalled).
///
/// The read grows monotonically from 816 to 1200 to 1584 bytes and never
/// over-reads the winning prefix, and each candidate is tried under its own
/// protocol name. The **AEAD tag** is the discriminator, so a wrong candidate can
/// never be adopted.
///
/// The classic hypothesis is tested the same way as soon as the first 32 bytes
/// are in: peers that mark `X` and then speak classic NTCP2 send a 32-byte
/// options block there, which decrypts under `XK` at `n = 0`. This is what makes
/// the decision independent of *when* those bytes arrive, since the caller's
/// `peek32` probe sees only the bytes already buffered at the moment it looks.
async fn read_e1_adaptive(
    stream: &mut TcpStream,
    bob_static_pub: &x25519::PublicKey,
    x_bytes: &[u8; 32],
    dh1: &[u8; 32],
) -> Result<E1Outcome> {
    use tokio::io::AsyncReadExt;
    let deadline = Instant::now() + HANDSHAKE_E1_TIMEOUT;
    let mut buf: Vec<u8> = Vec::with_capacity(HYBRID_E1_ORDER[2].ek_size() + 16);
    let mut tried: Vec<PqVariant> = Vec::with_capacity(HYBRID_E1_ORDER.len());
    let mut classic_tested = false;
    let mut closed = false;
    let mut stalled = false;
    let mut next_target = HYBRID_E1_ORDER[0].ek_size() + 16;
    let mut next_variant = 0usize;
    loop {
        if !classic_tested && buf.len() >= 32 {
            classic_tested = true;
            let mut st = NoiseXkState::new_responder(bob_static_pub);
            st.mix_hash(x_bytes);
            st.mix_key(dh1);
            if let Ok(options) = st.decrypt(&buf[..32]) {
                if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Transport) {
                    NTCP2_CLASSIC_AFTER_MARKER.fetch_add(1, Ordering::Relaxed);
                }
                return Ok(E1Outcome::Classic {
                    state: st,
                    encrypted: buf[..32].to_vec(),
                    options,
                    padding_pre: buf[32..].to_vec(),
                });
            }
        }
        while let Some(v) = HYBRID_E1_ORDER.get(next_variant) {
            let need = v.ek_size() + 16;
            if buf.len() < need {
                next_target = need;
                break;
            }
            let mut st = NoiseXkState::new_with_protocol(bob_static_pub, v.protocol_name());
            st.mix_hash(x_bytes);
            st.mix_key(dh1);
            if let Ok(ek) = st.decrypt(&buf[..need]) {
                // The tag verified under this variant's key, so this is the peer's choice. The
                // ciphertext is mixed into the hash exactly as the single-variant path did.
                st.mix_hash(&buf[..need]);
                return Ok(E1Outcome::Hybrid {
                    variant: *v,
                    state: st,
                    ek,
                });
            }
            tried.push(*v);
            next_variant += 1;
        }
        if next_variant >= HYBRID_E1_ORDER.len() {
            break; // Every ML-KEM variant has now been tried without success.
        }
        if closed {
            break;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let mut chunk = vec![0u8; next_target.saturating_sub(buf.len())];
        if chunk.is_empty() {
            break;
        }
        let step = left.min(HANDSHAKE_E1_IDLE);
        match tokio::time::timeout(step, stream.read(&mut chunk)).await {
            Ok(Ok(0)) => closed = true,
            Ok(Ok(n)) => {
                i2p_metrics::METRICS.ntcp2_wire_in.add_bytes_only(n as u64);
                buf.extend_from_slice(&chunk[..n]);
            }
            Ok(Err(e)) => {
                return Err(anyhow!(
                    "hybrid e1 read failed after {} of {} bytes: {e}",
                    buf.len(),
                    next_target
                ))
            }
            // Nothing arrived for a full inactivity window, so the peer stalled, which is
            // the live class (32 to 95 bytes and then silence). Rejecting here instead of
            // waiting out the 3 s total is what keeps that class cheap.
            Err(_) if step == HANDSHAKE_E1_IDLE => {
                stalled = true;
                break;
            }
            Err(_) => {} // The total budget is spent; the hypothesis checks above now decide.
        }
    }
    if buf.len() >= next_target {
        return Err(anyhow!(
            "SessionRequest e1 AEAD failed for every ML-KEM variant (read {} bytes, tried {:?})",
            buf.len(),
            tried
        ));
    }
    if i2p_metrics::diag::is_enabled(i2p_metrics::DiagGroup::Transport) {
        NTCP2_HYBRID_NO_HYPOTHESIS.fetch_add(1, Ordering::Relaxed);
    }
    if closed {
        Err(anyhow!(
            "{what} closed after {got} of {need} bytes",
            what = "hybrid e1",
            got = buf.len(),
            need = next_target
        ))
    } else if stalled {
        Err(anyhow!(
            "hybrid e1 idle timeout (got {} of {} bytes)",
            buf.len(),
            next_target
        ))
    } else {
        Err(anyhow!(
            "hybrid e1 read timeout (got {} of {} bytes)",
            buf.len(),
            next_target
        ))
    }
}

/// This function performs the Alice (initiator) side of the NTCP2 Noise_XK
/// handshake on an already-connected TCP stream.
///
/// `local_ri` must be the serialized RouterInfo of the local router; it is sent to
/// Bob in the SessionConfirmed message (message 3, part 2), and its exact length
/// is advertised in the SessionRequest options as `m3p2Len`.
pub async fn alice_handshake(
    stream: &mut TcpStream,
    initiator_keys: &RouterKeys,
    responder_pub: &x25519::PublicKey,
    responder_ident_hash: &[u8; 32],
    responder_iv: &[u8; 16],
    local_ri: &[u8],
    variant: PqVariant,
) -> Result<AliceHandshake> {
    let pq = variant.is_pq();

    // In step 1, the ephemeral key X is created.
    let alice_eph_secret = x25519::StaticSecret::random();
    let alice_eph_pub = x25519::PublicKey::from(&alice_eph_secret);

    // PQ hybrid (XKhfs, variant-specific ML-KEM): the encapsulation key pair is
    // generated now, and `e1` (the encapsulation key) is written after the `es` token
    // below.
    let pq_kem = if pq {
        Some(PqKem::generate(variant)?)
    } else {
        None
    };

    // Step 2 seals X under AES-CBC with the responder's IdentHash. For a hybrid
    // connection the MSB of plaintext X is set before the obfuscation, as
    // `ntcp2-hybrid` specifies; Bob detects it after de-obfuscation and clears the
    // bit to restore the original X, which is then used for the `es`
    // Diffie-Hellman exchange and the Noise hash. Canonical X25519 u-coordinates are
    // always below 2^255 (MSB zero), so a classical X can never carry the bit by
    // chance.
    let mut x_plain = alice_eph_pub.to_bytes();
    if pq {
        x_plain[31] |= 0x80;
    }
    let mut iv = *responder_iv;
    let encrypted_x = aes_cbc_encrypt_ephemeral(responder_ident_hash, &mut iv, &x_plain);

    // Temporary debug diagnostics for wire-format interoperability.
    tracing::debug!(
        target: "ntcp2::wire",
        x_plain = %hex::encode(alice_eph_pub.to_bytes()),
        x_enc = %hex::encode(encrypted_x),
        ident_hash = %hex::encode(responder_ident_hash),
        iv_pub = %hex::encode(responder_iv),
        rs = %hex::encode(responder_pub.as_bytes()),
        "NTCP2: encrypted ephemeral X"
    );

    // Step 3 initializes the Noise_XK state; PQ hybrid uses the XKhfs pattern with a
    // distinct protocol name.
    let mut noise = if pq {
        NoiseXkState::new_with_protocol(responder_pub, variant.protocol_name())
    } else {
        NoiseXkState::new_initiator(responder_pub)
    };

    // The unencrypted, unmarked ephemeral public key is mixed into the hash.
    noise.mix_hash(&alice_eph_pub.to_bytes());

    // KDF1Alice combines the ephemeral and static keys in the `es` exchange.
    let dh1 = x25519_agree(&alice_eph_secret, responder_pub);
    check_dh(&dh1)?;
    noise.mix_key(&dh1);

    // The `e1` token, PQ only, holds EncryptAndHash(encapsulation key), followed by
    // MixHash. It uses nonce 0, and the payload section that follows continues at
    // nonce 1.
    let pq_e1_ciphertext = if let Some(kem) = &pq_kem {
        let ct = noise.encrypt(kem.ek())?;
        debug_assert_eq!(ct.len(), variant.ek_size() + 16);
        noise.mix_hash(&ct);
        Some(ct)
    } else {
        None
    };

    // Step 4 builds the m3p2 plaintext now, because its exact length must be
    // advertised as `m3p2Len` in the SessionRequest options block, so the RouterInfo
    // block is assembled up front.
    let m3p2_plaintext = blocks::build_routerinfo_block(local_ri);
    let m3p2_len = m3p2_plaintext.len() + 16; // The 16 extra bytes hold the Poly1305 MAC.
    if m3p2_len > u16::MAX as usize {
        return Err(anyhow!(
            "local RouterInfo too large for NTCP2 SessionConfirmed"
        ));
    }

    // Step 5 builds the SessionRequest message, laid out as
    // [encrypted X:32][AEAD options:32][padding:variable].
    let session_request = {
        use rand::RngExt;
        let mut rng = rand::rng();

        // Padding: the `ntcp2-hybrid` draft allows padding up to the message size,
        // while the reference caps it at 64 bytes for every variant, so PQ keeps 0..64.
        let padding_len = if pq {
            rng.random_range(0..64usize)
        } else {
            // For the classic handshake the total message stays within 287 bytes, so that
            // peers publishing their address as "NTCP" and auto-detecting NTCP1 against
            // NTCP2 accept it.
            let max_padding = NTCP2_SESSION_HANDSHAKE_MAX_SIZE - 64;
            rng.random_range(0..max_padding)
        };

        // The options block is 16 bytes of plaintext, with every multi-byte field in
        // big-endian order.
        let mut options = [0u8; 16];
        options[0] = I2P_NET_ID;
        options[1] = NTCP2_VERSION;
        options[2..4].copy_from_slice(&(padding_len as u16).to_be_bytes()); // This field holds padLen.
        options[4..6].copy_from_slice(&(m3p2_len as u16).to_be_bytes()); // This field holds m3p2Len.
                                                                         // These bytes are reserved.
        let ts_a = now_secs() as u32;
        options[8..12].copy_from_slice(&ts_a.to_be_bytes()); // This field holds tsA.
                                                             // These four bytes are reserved.

        // The options are sealed with AEAD: 16 bytes of plaintext become 32 bytes of
        // ciphertext and MAC under nonce 0.
        let encrypted_options = noise.encrypt(&options)?;
        debug_assert_eq!(encrypted_options.len(), 32);

        // The encrypted options are folded into the Noise hash.
        noise.mix_hash(&encrypted_options);

        let mut session_request = Vec::with_capacity(32 + 32 + padding_len);
        session_request.extend_from_slice(&encrypted_x);
        if let Some(ct) = &pq_e1_ciphertext {
            session_request.extend_from_slice(ct);
        }
        session_request.extend_from_slice(&encrypted_options);

        if padding_len > 0 {
            let padding: Vec<u8> = (0..padding_len).map(|_| rng.random()).collect();
            noise.mix_hash(&padding);
            session_request.extend_from_slice(&padding);
        }

        session_request
    };

    // The SessionRequest leaves raw, since the handshake phase carries no length
    // prefix.
    tracing::debug!(
        target: "ntcp2::wire",
        len = session_request.len(),
        head = %hex::encode(&session_request[..session_request.len().min(64)]),
        "NTCP2: SessionRequest (m1) sent"
    );
    tracing::trace!(
        target: "ntcp2::wire",
        m1_full = %hex::encode(&session_request),
        "NTCP2: SessionRequest (m1) full hex"
    );
    write_raw(stream, &session_request).await?;

    // Step 6 receives SessionCreated. A classic message is laid out as
    // [encrypted Y:32][AEAD options:32][padding]; a PQ hybrid message adds
    // [ekem1 ciphertext: variant-dependent] after Y, then [AEAD options:32] and
    // [padding].
    let encrypted_y_bytes = read_raw_timeout(stream, 32).await?;

    // Y is decrypted with AES-CBC under the chained IV from the X encryption, namely
    // the last 16 bytes of the encrypted X buffer.
    let encrypted_y: [u8; 32] = encrypted_y_bytes[..32]
        .try_into()
        .map_err(|_| anyhow!("SessionCreated too short"))?;
    let y_bytes = aes_cbc_decrypt_ephemeral(responder_ident_hash, &mut iv, &encrypted_y);
    let bob_eph_pub = x25519::PublicKey::from(y_bytes);

    // KDF2Alice mixes Y into the hash, performs DH(AliceEphemeral, Y), and mixes the
    // result into the key. A DH or AEAD failure here is the wrong-`s` signature:
    // the reference assumes that the peer used a static key different from the one
    // in its RouterInfo and marks it unreachable; the errors therefore carry
    // [`SessionCreatedCryptoFailure`] so the dial path can do the same.
    noise.mix_hash(&y_bytes);
    let dh2 = x25519_agree(&alice_eph_secret, &bob_eph_pub);
    check_dh(&dh2).map_err(|e| {
        anyhow::Error::new(SessionCreatedCryptoFailure(format!(
            "SessionCreated DH check failed: {e}"
        )))
    })?;
    noise.mix_key(&dh2);

    // The `ekem1` token, PQ only, holds Bob's ML-KEM ciphertext under
    // EncryptAndHash. It is decrypted at nonce 0 (after the `ee` MixKey), the
    // ciphertext is mixed into the hash, and then the shared secret from
    // decapsulation is mixed into the key, resetting the nonce to 0 for the next
    // section.
    let mut m2_kem_ct_len = 0usize;
    if let Some(kem) = &pq_kem {
        let ct_enc = read_raw_timeout(stream, variant.ct_size() + 16).await?;
        let kem_ct = noise.decrypt(&ct_enc).map_err(|e| {
            anyhow::Error::new(SessionCreatedCryptoFailure(format!(
                "SessionCreated ekem1 AEAD failed: {e}"
            )))
        })?;
        noise.mix_hash(&ct_enc);
        let ss = kem.decapsulate(&kem_ct).map_err(|e| {
            anyhow::Error::new(SessionCreatedCryptoFailure(format!(
                "SessionCreated ekem1 decapsulation failed: {e}"
            )))
        })?;
        noise.mix_key(&ss);
        m2_kem_ct_len = ct_enc.len();
    }

    // The options are decrypted with AEAD at nonce 0, which is a fresh key in the PQ
    // variant after `ekem1`.
    let encrypted_options2 = read_raw_timeout(stream, 32).await?;
    let decrypted_options = noise.decrypt(&encrypted_options2).map_err(|e| {
        anyhow::Error::new(SessionCreatedCryptoFailure(format!(
            "SessionCreated options AEAD failed: {e}"
        )))
    })?;
    let padding_len2 = u16::from_be_bytes([decrypted_options[2], decrypted_options[3]]) as usize;
    // The declared padding is peer-controlled and therefore bounded: a huge value
    // would let a peer make us allocate or wait without limit.
    if padding_len2 > MAX_HANDSHAKE_PADDING {
        return Err(anyhow!("SessionCreated padding {} too large", padding_len2));
    }
    let ts_b = u32::from_be_bytes([
        decrypted_options[8],
        decrypted_options[9],
        decrypted_options[10],
        decrypted_options[11],
    ]);

    // The timestamp is checked first; Alice then decides whether to continue.
    if (ts_b as u64).abs_diff(now_secs()) > NTCP2_CLOCK_SKEW {
        // The reference rule fails the handshake on a skewed SessionCreated (no keys
        // exist yet, so there is no Termination block to send).
        warn!(ts_b, "NTCP2: SessionCreated timestamp skew exceeds limit");
        return Err(anyhow!("SessionCreated clock skew exceeds limit"));
    }

    // The encrypted SessionCreated options are folded into the Noise hash.
    noise.mix_hash(&encrypted_options2);

    // The padding is read and then folded into the Noise hash.
    if padding_len2 > 0 {
        let padding = read_raw_timeout(stream, padding_len2).await?;
        noise.mix_hash(&padding);
    }
    tracing::debug!(
        target: "ntcp2::wire",
        len = 32 + m2_kem_ct_len + 32 + padding_len2,
        head = %hex::encode(&encrypted_y_bytes),
        "NTCP2: SessionCreated (m2) received"
    );

    // Step 7 builds SessionConfirmed. Its first part, m3p1, seals Alice's static key
    // with the KDF2 (`ee`) key under AEAD and nonce 1.
    let alice_static_pub = initiator_keys.x25519_public.to_bytes();
    let m3p1 = noise.encrypt(&alice_static_pub)?;
    debug_assert_eq!(m3p1.len(), 48);

    // The ciphertext m3p1 is folded into the Noise hash.
    noise.mix_hash(&m3p1);

    // KDF3Alice performs DH(AliceStatic, BobEphemeral) and mixes the result into the
    // key (`se`), resetting the nonce to 0.
    let dh3 = x25519_agree(&initiator_keys.x25519_secret, &bob_eph_pub);
    check_dh(&dh3)?;
    noise.mix_key(&dh3);

    // The second part, m3p2, carries the RouterInfo block encrypted with the KDF3
    // (`se`) key under nonce 0.
    let m3p2_encrypted = noise.encrypt(&m3p2_plaintext)?;
    debug_assert_eq!(m3p2_encrypted.len(), m3p2_len);

    // The ciphertext m3p2 is folded into the Noise hash.
    noise.mix_hash(&m3p2_encrypted);

    // SessionConfirmed leaves raw as exactly 48 + m3p2Len bytes, with no length
    // prefix.
    let mut session_confirmed = Vec::with_capacity(48 + m3p2_encrypted.len());
    session_confirmed.extend_from_slice(&m3p1);
    session_confirmed.extend_from_slice(&m3p2_encrypted);
    tracing::debug!(
        target: "ntcp2::wire",
        len = session_confirmed.len(),
        head = %hex::encode(&session_confirmed[..session_confirmed.len().min(64)]),
        "NTCP2: SessionConfirmed (m3) sent"
    );
    tracing::trace!(
        target: "ntcp2::wire",
        m3_full = %hex::encode(&session_confirmed),
        "NTCP2: SessionConfirmed (m3) full hex"
    );
    write_raw(stream, &session_confirmed).await?;

    // Step 8 derives the keys of the data phase from the finished handshake state.
    let hh = *noise.h();
    let ck = noise.ck();
    let (k_ab, k_ba, sipkeys_ab, sipkeys_ba) = derive_data_phase_keys(&ck, &hh);

    Ok(AliceHandshake {
        k_ab,
        k_ba,
        send_mask: SipLenMask::from_sipkeys(&sipkeys_ab),
        recv_mask: SipLenMask::from_sipkeys(&sipkeys_ba),
    })
}

/// Runs a client-side NTCP2 session task, the Alice initiator role.
///
/// It connects, performs the Noise_XK handshake while sending our RouterInfo in
/// SessionConfirmed, and then enters the data-phase I/O loop.
#[allow(clippy::too_many_arguments)] // Protocol plumbing that mirrors the wrapper above.
pub async fn session_task(
    addr: &str,
    initiator_keys: &RouterKeys,
    responder_pub: &x25519::PublicKey,
    responder_ident_hash: &[u8; 32],
    responder_iv: &[u8; 16],
    local_ri: &[u8],
    variant: PqVariant,
    rx: &mut mpsc::Receiver<I2npOutbound>,
    inbound_tx: Option<mpsc::Sender<InboundI2np>>,
) -> Result<()> {
    let mut stream = TcpStream::connect(addr).await?;
    // The responder side already avoids Nagle's delay on handshake and data-phase
    // frames, and the initiator matches it here.
    let _ = stream.set_nodelay(true);

    let hs = match alice_handshake(
        &mut stream,
        initiator_keys,
        responder_pub,
        responder_ident_hash,
        responder_iv,
        local_ri,
        variant,
    )
    .await
    {
        Ok(hs) => hs,
        Err(e) => {
            // The rule counts an initiator handshake that never produced keys
            // exactly as it counts a rejected responder handshake.
            NTCP2_HANDSHAKE_ERRORS.fetch_add(1, Ordering::Relaxed);
            return Err(e);
        }
    };

    let mut send_mask = hs.send_mask;
    let recv_mask = hs.recv_mask;
    let backlog = SessionBacklog::new();

    run_session_io(
        stream,
        &hs.k_ab,
        &hs.k_ba,
        &mut send_mask,
        recv_mask,
        rx,
        inbound_tx.map(InboundSender::Raw),
        None,
        Some(local_ri.to_vec()),
        true,
        &backlog,
    )
    .await
}

/// Describes a failure to validate the RouterInfo carried in SessionConfirmed.
///
/// `reason` is the NTCP2 termination reason to send before closing (`None` means
/// a plain close), while `ban_ip` requests an IP ban, as the reference does on a
/// static-key mismatch.
#[derive(Debug)]
struct ValidationFailure {
    message: String,
    reason: Option<u8>,
    ban_ip: bool,
}

impl ValidationFailure {
    fn new(message: impl Into<String>, reason: Option<u8>, ban_ip: bool) -> Self {
        Self {
            message: message.into(),
            reason,
            ban_ip,
        }
    }
}

/// Maps a v4-mapped IPv6 address (`::ffff:a.b.c.d`, the form in which dual-stack
/// listeners report IPv4 peers) back to plain IPv4, so that family-dependent
/// comparisons match the RouterInfos held in the network database.
fn canonical_ip(ip: std::net::IpAddr) -> std::net::IpAddr {
    match ip {
        std::net::IpAddr::V6(v6) => match v6.to_ipv4_mapped() {
            Some(v4) => std::net::IpAddr::V4(v4),
            None => ip,
        },
        _ => ip,
    }
}

/// Returns the first NTCP2 address of the peer's IP family that is actually
/// *published* (that is, carries both `host` and `port`) together with its parsed
/// host, for the SessionConfirmed host-mismatch check.
fn published_ntcp2_endpoint(
    ri: &RouterInfo,
    peer_ip: std::net::IpAddr,
) -> Option<std::net::IpAddr> {
    let peer_ip = canonical_ip(peer_ip);
    ri.addresses.iter().find_map(|a| {
        if !matches!(a.transport, i2p_core::router_info::Transport::NTCP2) {
            return None;
        }
        a.get_option("port")?;
        let ip = canonical_ip(a.get_option("host")?.parse::<std::net::IpAddr>().ok()?);
        (ip.is_ipv4() == peer_ip.is_ipv4()).then_some(ip)
    })
}

/// Performs the host-mismatch check: when the peer connects from an address
/// different from the one it publishes, the session is answered with
/// Termination(17, "banned") instead of being established, while the router-side
/// profile marking for stale RouterInfos is left to the `on_peer_verified` hook.
/// `Some(published)` signals a mismatch.
///
/// IPv6 follows the reference special case: only the first 8 bytes (the **/64
/// prefix**) are compared, so a peer using a temporary (privacy) interface
/// identifier is *not* rejected. Comparing full IPv6 addresses rejected such
/// peers en masse (live49: 17 581 host-mismatch terminations in 29 hours).
fn ntcp2_host_mismatch(ri: &RouterInfo, peer_ip: std::net::IpAddr) -> Option<std::net::IpAddr> {
    let peer_ip = canonical_ip(peer_ip);
    let published = published_ntcp2_endpoint(ri, peer_ip)?;
    let mismatch = match (published, peer_ip) {
        (std::net::IpAddr::V6(a), std::net::IpAddr::V6(b)) => a.octets()[..8] != b.octets()[..8],
        (a, b) => a != b,
    };
    mismatch.then_some(published)
}

/// Sends a Termination block under the data-phase keys that already exist on the
/// SessionConfirmed side, even though the session is not yet established,
/// following the reference early-termination rule.
async fn send_early_termination(noise: &NoiseXkState, stream: &mut TcpStream, reason: u8) {
    use chacha20poly1305::KeyInit;

    let hh = *noise.h();
    let ck = noise.ck();
    let (_k_ab, k_ba, _sip_ab, sipkeys_ba) = derive_data_phase_keys(&ck, &hh);
    let mut send_mask = SipLenMask::from_sipkeys(&sipkeys_ba);
    let mut send_seq = 0u64;
    let cipher = match chacha20poly1305::ChaCha20Poly1305::new_from_slice(&k_ba) {
        Ok(c) => c,
        Err(_) => return,
    };
    let _ = send_termination(
        stream,
        &cipher,
        &mut send_seq,
        &mut send_mask,
        0,
        reason,
    )
    .await;
}

/// Validates the RouterInfo received in SessionConfirmed against the static key
/// Alice presented in m3p1, following the reference establishment checks.
///
/// It returns the sealed RouterInfo: the signature is verified once here, on
/// exactly the bytes Alice signed, and the seal is what the router side receives,
/// which must not repeat the check.
///
/// Termination reasons follow the published list: signature failure gives 15, a
/// RouterInfo too old or dated in the future gives 13, and a version below
/// `NETDB_MIN_ALLOWED_VERSION` (0.9.58) for a non-high-bandwidth peer gives 17; a
/// static key mismatch bans the IP and closes without a Termination block.
fn validate_session_confirmed_ri(
    ri_bytes: &[u8],
    alice_static: &[u8; 32],
    peer_ip: Option<std::net::IpAddr>,
) -> std::result::Result<VerifiedRouterInfo, ValidationFailure> {
    // Reason 15 comes first: the reference checks whether the RouterInfo is
    // unreachable (a parse or signature failure) before anything else.
    let ri = RouterInfo::deserialize(ri_bytes).map_err(|e| {
        ValidationFailure::new(
            format!("SessionConfirmed RouterInfo parse failed: {e}"),
            Some(15),
            false,
        )
    })?;

    // Signature verification is real for Ed25519 and permissive for other types.
    // Sealing consumes the parsed value, so every check below runs on the very
    // instance whose signed bytes were verified, and the seal is what the router
    // side receives without repeating the check.
    let sealed = match ri.verify_seal() {
        Some(sealed) => sealed,
        None => {
            return Err(ValidationFailure::new(
                "SessionConfirmed RouterInfo signature invalid",
                Some(15),
                false,
            ))
        }
    };
    let ri = sealed.get();

    // Freshness: RouterInfos older than 90 minutes or dated more than 2 minutes in
    // the future are rejected with reason 13, following the reference bounds for a
    // message-3 error.
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as i128;
    let ts = ri.timestamp as i128;
    if ts + 90 * 60 * 1000 < now_ms {
        let age_min = (now_ms - ts) / 60_000;
        return Err(ValidationFailure::new(
            format!("SessionConfirmed RouterInfo is too old (age {age_min} min, limit 90)"),
            Some(13),
            false,
        ));
    }
    if ts > now_ms + 2 * 60 * 1000 {
        let ahead_sec = (ts - now_ms) / 1000;
        return Err(ValidationFailure::new(
            format!("SessionConfirmed RouterInfo is from the future (+{ahead_sec} s, limit 120)"),
            Some(13),
            false,
        ));
    }

    // The minimum-version gate: peers older than `NETDB_MIN_ALLOWED_VERSION` (0.9.58)
    // that are not high-bandwidth are rejected with reason 17, the banned code. A
    // missing or unparsable `router.version` counts as version 0, because the
    // reference starts its version at zero and keeps it when the property never
    // appears.
    let (v_major, v_minor, v_patch) = ri.version_tuple().unwrap_or((0, 0, 0));
    if (v_major, v_minor, v_patch) < (0, 9, 58) && !ri.is_high_bandwidth() {
        return Err(ValidationFailure::new(
            format!("SessionConfirmed RouterInfo version {v_major}.{v_minor}.{v_patch} is too old"),
            Some(17),
            false,
        ));
    }

    // Network id: the m1 options byte covers only the transport handshake and not
    // the RouterInfo that follows. The reference marks a RouterInfo without `netId`
    // unreachable, after which its admission fails and the connection ends;
    // `DatabaseStore` applies the same rule.
    if ri.net_id() != Some(u16::from(I2P_NET_ID)) {
        return Err(ValidationFailure::new(
            format!(
                "SessionConfirmed RouterInfo netId {:?} does not match {}",
                ri.net_id(),
                I2P_NET_ID
            ),
            Some(13),
            false,
        ));
    }

    // The static key from m3p1 must match the `s` option of an NTCP2 address in the
    // RouterInfo. The reference treats an address without `s` as unsupported and
    // fails the handshake with S_MISMATCH (16) for a missing NTCP address, a missing
    // `s`, or a bad `s`; the previous identity-key fallback allowed non-standard
    // peers through. When a valid `s` does not match, the reference bans the source
    // IP if the address is published and closes without a Termination block.
    //
    // The check is family-aware: `s` is compared against the address of the
    // *endpoint's* family. Taking any address that happens to match lets a
    // RouterInfo carry the victim's published address plus a second NTCP2 address
    // owned by the sender; the published one is the address this peer is, or claims
    // to be, reachable, so its key must be the one presented.
    let peer_ip = peer_ip.map(canonical_ip);
    let mut s_found = false;
    let mut any_matches = false;
    let mut any_published = false;
    // The mismatch flag becomes `Some(published)` when an address of the endpoint's
    // family carries a different key, and `true` when that address has no `s` at
    // all.
    let mut family_mismatch: Option<bool> = None;
    let mut family_without_s = false;
    for addr in &ri.addresses {
        if !matches!(addr.transport, i2p_core::router_info::Transport::NTCP2) {
            continue;
        }
        let same_family = match (peer_ip, addr.get_option("host")) {
            (Some(ip), Some(host)) => host
                .parse::<std::net::IpAddr>()
                .map(|h| canonical_ip(h).is_ipv4() == ip.is_ipv4())
                .unwrap_or(false),
            _ => false,
        };
        let Some(s_b64) = addr.get_option("s") else {
            if same_family {
                family_without_s = true;
            }
            continue;
        };
        s_found = true;
        let published = addr.get_option("port").is_some();
        any_published |= published;
        let matches = i2p_core::i2p_base64::decode(s_b64)
            .map(|s| s.as_slice() == alice_static)
            .unwrap_or(false);
        any_matches |= matches;
        if same_family && !matches {
            family_mismatch = Some(published);
        }
    }
    if !s_found {
        // No NTCP2 address carries `s`, which yields S_MISMATCH (reason 16) without a
        // ban: a missing option is not the reference's published-mismatch case.
        return Err(ValidationFailure::new(
            "SessionConfirmed: RouterInfo has no NTCP2 's' option",
            Some(16),
            false,
        ));
    }
    if family_without_s {
        return Err(ValidationFailure::new(
            "SessionConfirmed: the peer's NTCP2 address carries no 's' option",
            Some(16),
            false,
        ));
    }
    if let Some(published) = family_mismatch {
        return Err(ValidationFailure::new(
            "SessionConfirmed: static key does not match the NTCP2 address of the peer's family",
            Some(16),
            published,
        ));
    }
    if !any_matches {
        return Err(ValidationFailure::new(
            "SessionConfirmed: static key does not match RouterInfo 's' option",
            None,
            any_published,
        ));
    }

    Ok(sealed)
}

/// Adds one to [`NTCP2_HANDSHAKE_ERRORS`] whenever a responder handshake returns
/// from [`handle_incoming_inner`] before entering the data phase.
struct HandshakeErrorGuard {
    established: bool,
}

impl Drop for HandshakeErrorGuard {
    fn drop(&mut self) {
        if !self.established {
            NTCP2_HANDSHAKE_ERRORS.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Handles an incoming NTCP2 connection, the Bob responder role.
///
/// It performs the Noise_XK responder handshake, classic or PQ hybrid according to
/// `variant` (this router's configured `ntcp2.version`), checks Alice's RouterInfo
/// from SessionConfirmed with the termination reasons and the IP ban for a
/// static-key mismatch, and then enters the data-phase I/O loop.
pub async fn handle_incoming(
    stream: TcpStream,
    keys: Option<RouterKeys>,
    hooks: Option<std::sync::Arc<dyn crate::TransportHooks>>,
    peer_id: String,
    variant: PqVariant,
) -> Result<()> {
    handle_incoming_inner(stream, keys, hooks, peer_id, variant, None).await
}

/// This is [`handle_incoming`] with the accept loop's admission slot: the slot
/// taken at accept is released as soon as the session is established, because the
/// reference removes incoming sessions from its pending map at that moment. The
/// slot covers only the handshake phase, so a peer may re-dial while an older
/// session from the same IP is still alive (the router layer replaces superseded
/// sessions). Dropping the slot releases it, and every error path is therefore
/// covered without cleanup code.
pub(crate) async fn handle_incoming_tracked(
    stream: TcpStream,
    keys: Option<RouterKeys>,
    hooks: Option<std::sync::Arc<dyn crate::TransportHooks>>,
    peer_id: String,
    variant: PqVariant,
    slot: crate::InboundSlot,
) -> Result<()> {
    // The abort-path semantics match `handle_incoming`, and the admission slot is
    // passed through to the shared inner wrapper.
    handle_incoming_inner(stream, keys, hooks, peer_id, variant, Some(slot)).await
}

/// Owns the accepted socket for the whole responder lifetime: the handshake borrows
/// it, so a failed handshake can drain *this* socket, and on success the same
/// stream becomes the data-phase I/O stream (no duplicated OS descriptor).
async fn handle_incoming_inner(
    mut stream: TcpStream,
    keys: Option<RouterKeys>,
    hooks: Option<std::sync::Arc<dyn crate::TransportHooks>>,
    peer_id: String,
    variant: PqVariant,
    pending_release: Option<crate::InboundSlot>,
) -> Result<()> {
    // The handshake clock starts here, just before the handshake body runs: the
    // abort path measures its close delay from this instant so that the classic and
    // hybrid branches cannot be told apart by timing.
    let hs_started = Instant::now();
    let hooks_for_close = hooks.clone();
    let handshake =
        handshake_responder(&mut stream, keys, hooks, peer_id, variant, pending_release).await;
    let session = match handshake {
        Ok(session) => session,
        Err(e) => {
            drain_before_close(stream, hs_started).await;
            return Err(e);
        }
    };
    let EstablishedSession {
        peer_key,
        send_key,
        recv_key,
        mut send_mask,
        recv_mask,
        mut rx,
        tx,
        tx_weak,
        inbound_tx,
        peer_ri_tx,
        our_ri,
        backlog,
    } = session;
    // Retained only when no hook owns `tx` (hookless/test callers); when the
    // router owns `tx`, dropping the route closes `rx` and ends the socket immediately.
    let _tx = tx;
    // Enter the main session loop. As the responder we send our RouterInfo right
    // after establishment, following the reference transport: the dialer holds no
    // fresh copy from this side, and the frame keeps directly connected peers fresh.
    let res = run_session_io(
        stream,
        &send_key,
        &recv_key,
        &mut send_mask,
        recv_mask,
        &mut rx,
        inbound_tx,
        peer_ri_tx,
        our_ri,
        false,
        &backlog,
    )
    .await;
    if let Some(h) = hooks_for_close {
        h.on_session_closed(peer_key, tx_weak);
    }
    res
}

/// Maximum buffered I2NP payload bytes queued between the NTCP2 reader loop
/// and the per-session inbound dispatcher task. Bounds worst-case memory to
/// 256 KiB per session even when a hostile peer sends max-size 64 KiB frames,
/// while keeping up to 64 small tunnel messages in flight.
const INBOUND_QUEUE_MAX_BYTES: usize = 256 * 1024;

/// Sender side of the per-session inbound I2NP queue: either a raw external
/// `mpsc::Sender` (public caller/test API) or a byte-budgeted internal channel.
pub(crate) enum InboundSender {
    Raw(mpsc::Sender<InboundI2np>),
    Bounded {
        tx: mpsc::Sender<(InboundI2np, tokio::sync::OwnedSemaphorePermit)>,
        bytes: Arc<tokio::sync::Semaphore>,
    },
}

impl InboundSender {
    async fn send(&self, msg: InboundI2np) -> bool {
        match self {
            InboundSender::Raw(tx) => tx.send(msg).await.is_ok(),
            InboundSender::Bounded { tx, bytes } => {
                let cost = msg.msg.payload.len().clamp(1, INBOUND_QUEUE_MAX_BYTES) as u32;
                let Ok(permit) = Arc::clone(bytes).acquire_many_owned(cost).await else {
                    return false;
                };
                tx.send((msg, permit)).await.is_ok()
            }
        }
    }
}

/// Holds the data-phase state handed over by the responder handshake.
struct EstablishedSession {
    peer_key: [u8; 32],
    send_key: [u8; 32],
    recv_key: [u8; 32],
    send_mask: SipLenMask,
    recv_mask: SipLenMask,
    rx: mpsc::Receiver<I2npOutbound>,
    /// Retained only when no hook owns the sender (`!owns_session_sender()`).
    tx: Option<mpsc::Sender<I2npOutbound>>,
    tx_weak: mpsc::WeakSender<I2npOutbound>,
    inbound_tx: Option<InboundSender>,
    peer_ri_tx: Option<mpsc::Sender<(VerifiedRouterInfo, bool)>>,
    our_ri: Option<Vec<u8>>,
    backlog: Arc<SessionBacklog>,
}

#[allow(clippy::too_many_arguments)] // Handshake plumbing; the wrapper functions above explain the arguments.
async fn handshake_responder(
    stream: &mut TcpStream,
    keys: Option<RouterKeys>,
    hooks: Option<std::sync::Arc<dyn crate::TransportHooks>>,
    _peer_id: String,
    variant: PqVariant,
    pending_release: Option<crate::InboundSlot>,
) -> Result<EstablishedSession> {
    // Every `?` between the first read and the SessionConfirmed checks leaves this
    // function as a failed handshake, so the guard counts on that single exit
    // rather than on each error path. Deriving the data-phase keys disarms it.
    let mut handshake = HandshakeErrorGuard { established: false };
    let keys = keys.unwrap_or_else(RouterKeys::generate);
    let bob_static_pub = keys.x25519_public;

    // Temporary debug output of our identity material for inbound handshakes.
    tracing::debug!(
        target: "ntcp2::wire",
        our_ident_hash = %hex::encode(keys.ident_hash()),
        our_static_pub = %hex::encode(bob_static_pub.as_bytes()),
        our_iv = %hex::encode(keys.ntcp2_iv),
        "NTCP2: incoming connection, our keys"
    );

    // Step 1 receives SessionRequest raw, without a length prefix. A classic message
    // is [encrypted X:32][AEAD options:32]; a PQ hybrid message is
    // [encrypted X:32][e1 ciphertext:1200][AEAD options:32].
    let encrypted_x_bytes = read_raw_timeout(stream, 32).await?;

    // Step 2 decrypts X with AES-CBC. Bob uses his own router IdentHash as the
    // AES-CBC key and his published NTCP2 IV, which is then chained to the last
    // ciphertext block of X.
    let bob_ident_hash = keys.ident_hash();
    let mut iv = keys.ntcp2_iv;
    let encrypted_x: [u8; 32] = encrypted_x_bytes[..32]
        .try_into()
        .map_err(|_| anyhow!("SessionRequest too short"))?;
    let mut x_bytes = aes_cbc_decrypt_ephemeral(&bob_ident_hash, &mut iv, &encrypted_x);

    // PQ marker (`ntcp2-hybrid`): the MSB of plaintext X signals a hybrid
    // connection, and Bob clears it before Noise processing, though X25519 itself
    // ignores the bit. A marked request against a router configured for the classic
    // version is rejected without a reply, a quiet resistance to probing.
    let pq = x_bytes[31] & 0x80 != 0;
    if pq && !variant.is_pq() {
        return Err(anyhow!("SessionRequest is hybrid (PQ) but PQ is disabled"));
    }
    if pq {
        x_bytes[31] &= 0x7f;
    }
    // A byte-identical replay of `X` can only be a replay, since the ephemeral key
    // is supposed to be fresh for every attempt. Recognizing it before the DH work
    // avoids paying for it only to see the options tag fail later.
    if x_seen_before(&encrypted_x) {
        return Err(anyhow!("replayed SessionRequest X"));
    }
    let alice_eph_pub = x25519::PublicKey::from(x_bytes);
    tracing::debug!(
        target: "ntcp2::wire",
        peer = %stream.peer_addr().map(|a| a.to_string()).unwrap_or_default(),
        pq_hybrid = pq,
        x_enc = %hex::encode(encrypted_x),
        "NTCP2: SessionRequest (m1) received"
    );

    // Step 3 initializes the Noise_XK state. PQ hybrid uses the XKhfs pattern with a
    // variant-specific protocol name, while a classic request always falls back to XK
    // regardless of this router's configured version.
    //
    // KDF1Bob performs DH(BobStatic, X); the exchange is variant independent and
    // feeds both the classic state and every hybrid candidate.
    let dh1 = x25519_agree(&keys.x25519_secret, &alice_eph_pub);
    check_dh(&dh1)?;

    // The `e1` token, PQ only: the peer picked one member of the advertised `pq`
    // family, which fixes both the protocol name and the ciphertext length. The
    // variant is detected from the AEAD tag instead of assuming our configured size
    // (`read_e1_adaptive`), and the negotiated variant then carries on to the `ekem1`
    // response.
    //
    // Before that comes a probe for a peer that sets the hybrid marker in `X` and
    // then speaks **classic** NTCP2 (live84: every stalled "hybrid" peer sent 32 to
    // 95 bytes after X, a classic 32-byte options block plus padding rather than a
    // truncated ML-KEM key). A successful classic-tag check on the peeked bytes
    // proves the marker was cosmetic, and the session is established as classic
    // instead of being dropped.
    let classic_state = |x_bytes: &[u8; 32], dh1: &[u8; 32]| {
        let mut st = NoiseXkState::new_responder(&bob_static_pub);
        st.mix_hash(x_bytes);
        st.mix_key(dh1);
        st
    };
    let mut pre_options: Option<Vec<u8>> = None;
    // Padding bytes that arrived together with the options block, which only the
    // classic-after-marker fallback can produce; they count toward `padding_len` and
    // must not be read from the socket again.
    let mut padding_pre: Vec<u8> = Vec::new();
    let (mut noise, effective_variant, alice_pq_ek): (NoiseXkState, PqVariant, Option<Vec<u8>>) =
        if pq {
            let mut classic = classic_state(&x_bytes, &dh1);
            let probe = peek32(stream, PROBE_OPTIONS_TIMEOUT).await;
            let marker_but_classic = match &probe {
                Some(p) => classic.clone().decrypt(p).is_ok(),
                None => false,
            };
            if let Some(p) = &probe {
                // This diagnostic asks what the peeked bytes are: a classic options block (XK,
                // n = 0), a token under the hybrid name at n = 0 (a peer that marks X and then
                // skips `e1`), or something else entirely (a wrong IV or a stale RouterInfo
                // yields garbage X).
                let mut hybrid_n0 =
                    NoiseXkState::new_with_protocol(&bob_static_pub, variant.protocol_name());
                hybrid_n0.mix_hash(&x_bytes);
                hybrid_n0.mix_key(&dh1);
                let hybrid_n0_ok = hybrid_n0.decrypt(p).is_ok();

                // The hypothesis matrix rests on the AEAD key being independent of the protocol
                // name (it derives from `dh1` alone), so a tag failure can also mean the peer
                // mixed a *different* `X` into `h` (the associated data), for instance because it
                // never cleared the hybrid marker bit, or used another nonce counter or no
                // associated data at all. Those derivations are tried against the same 32 bytes.
                let mut x_marked = x_bytes;
                x_marked[31] |= 0x80;
                let build = |name: &[u8], x: &[u8; 32]| {
                    let mut st = NoiseXkState::new_with_protocol(&bob_static_pub, name);
                    st.mix_hash(x);
                    st.mix_key(&dh1);
                    st
                };
                let xk_u = build(NTCP2_PROTOCOL_NAME, &x_bytes);
                let xk_m = build(NTCP2_PROTOCOL_NAME, &x_marked);
                let hfs_m = build(variant.protocol_name(), &x_marked);
                let xk_u_n1 = xk_u.try_decrypt(p, 1, xk_u.h()).is_ok();
                let xk_u_noad = xk_u.try_decrypt(p, 0, &[]).is_ok();
                let xk_mark_ok = xk_m.try_decrypt(p, 0, xk_m.h()).is_ok();
                let hfs_mark_ok = hfs_m.try_decrypt(p, 0, hfs_m.h()).is_ok();
                debug!(
                    target: "ntcp2::wire",
                    peer = %stream.peer_addr().map(|a| a.to_string()).unwrap_or_default(),
                    classic_ok = marker_but_classic,
                    hybrid_n0_ok,
                    xk_u_n1,
                    xk_u_noad,
                    xk_mark_ok,
                    hfs_mark_ok,
                    head = %hex::encode(&p[..16]),
                    "NTCP2: hybrid-marked request, probe of the next 32 bytes"
                );
            }
            if marker_but_classic {
                let options_encrypted = read_raw_idle(
                stream,
                32,
                HANDSHAKE_OPTIONS_IDLE,
                HANDSHAKE_READ_TIMEOUT,
                "handshake options",
            )
            .await?;
                let opts = classic
                    .decrypt(&options_encrypted)
                    .map_err(|e| anyhow!("SessionRequest options AEAD failed: {}", e))?;
                classic.mix_hash(&options_encrypted);
                warn!(
                    target: "ntcp2::wire",
                    "NTCP2: hybrid marker but classic SessionRequest — accepting as classic"
                );
                pre_options = Some(opts);
                (classic, PqVariant::Classic, None)
            } else {
                match read_e1_adaptive(stream, &bob_static_pub, &x_bytes, &dh1).await? {
                    E1Outcome::Hybrid {
                        variant: detected,
                        state,
                        ek,
                    } => {
                        debug!(
                            target: "ntcp2::wire",
                            configured = ?variant,
                            detected = ?detected,
                            e1_len = detected.ek_size() + 16,
                            "NTCP2: hybrid e1 variant negotiated"
                        );
                        (state, detected, Some(ek))
                    }
                    E1Outcome::Classic {
                        state,
                        encrypted,
                        options,
                        padding_pre: pre,
                    } => {
                        // The peer marked `X` hybrid and then sent a
                        // classic options block. The probe missed it
                        // because its bytes were not buffered yet; the
                        // block verified under `XK` at n = 0 once it did
                        // arrive. Both references drop such peers, so
                        // counting them keeps the size of this class
                        // visible (`NTCP2_CLASSIC_AFTER_MARKER`).
                        warn!(
                            target: "ntcp2::wire",
                            "NTCP2: hybrid marker but classic SessionRequest (fallback after the \
                             e1 read) — accepting as classic"
                        );
                        let mut st = state;
                        st.mix_hash(&encrypted);
                        pre_options = Some(options);
                        padding_pre = pre;
                        (st, PqVariant::Classic, None)
                    }
                }
            }
        } else {
            (classic_state(&x_bytes, &dh1), PqVariant::Classic, None)
        };

    // The options are decrypted with AEAD at n = 0 for the classic path and n = 1
    // for PQ after the `e1` section. The classic-probe path has already consumed and
    // decrypted them.
    let decrypted_options = match pre_options {
        Some(opts) => opts,
        None => {
            let options_encrypted = read_raw_idle(
                stream,
                32,
                HANDSHAKE_OPTIONS_IDLE,
                HANDSHAKE_READ_TIMEOUT,
                "handshake options",
            )
            .await?;
            let opts = noise
                .decrypt(&options_encrypted)
                .map_err(|e| anyhow!("SessionRequest options AEAD failed: {}", e))?;
            // The encrypted options are folded into the Noise hash after decryption.
            noise.mix_hash(&options_encrypted);
            opts
        }
    };
    let net_id = decrypted_options[0];
    let ver = decrypted_options[1];
    let padding_len = u16::from_be_bytes([decrypted_options[2], decrypted_options[3]]) as usize;
    let m3p2_len = u16::from_be_bytes([decrypted_options[4], decrypted_options[5]]) as usize;
    let ts_a = u32::from_be_bytes([
        decrypted_options[8],
        decrypted_options[9],
        decrypted_options[10],
        decrypted_options[11],
    ]);
    let mut clock_skew = false;

    if net_id != 0 && net_id != I2P_NET_ID {
        return Err(anyhow!("SessionRequest network ID {} mismatch", net_id));
    }
    if ver != NTCP2_VERSION {
        return Err(anyhow!("SessionRequest version {} unsupported", ver));
    }
    if m3p2_len < 16 {
        return Err(anyhow!("SessionRequest m3p2Len {} too short", m3p2_len));
    }
    // Peer-controlled bounds: the reference caps lengths against its maximum message
    // size, since unbounded values would let a peer stall or allocate freely.
    if padding_len > MAX_HANDSHAKE_PADDING {
        return Err(anyhow!("SessionRequest padding {} too large", padding_len));
    }
    if m3p2_len > MAX_M3P2_LEN {
        return Err(anyhow!("SessionRequest m3p2Len {} too large", m3p2_len));
    }
    if (ts_a as u64).abs_diff(now_secs()) > NTCP2_CLOCK_SKEW {
        // The reference rule still sends SessionCreated so that Alice learns our time,
        // and then closes the session.
        warn!(ts_a, "NTCP2: SessionRequest timestamp skew exceeds limit");
        clock_skew = true;
    }

    // The padding is read and folded into the Noise hash; the options ciphertext was
    // already mixed right after its successful AEAD decryption above. On the
    // classic-fallback path some padding may already have arrived with the options
    // block.
    if padding_len > 0 {
        let from_pre = padding_pre.len().min(padding_len);
        let mut padding = padding_pre[..from_pre].to_vec();
        if from_pre < padding_len {
            let mut rest = read_raw_idle(
                stream,
                padding_len - from_pre,
                HANDSHAKE_OPTIONS_IDLE,
                HANDSHAKE_READ_TIMEOUT,
                "handshake padding",
            )
            .await?;
            padding.append(&mut rest);
        }
        noise.mix_hash(&padding);
    }

    // Step 4 creates the ephemeral key Y.
    let bob_eph_secret = x25519::StaticSecret::random();
    let bob_eph_pub = x25519::PublicKey::from(&bob_eph_secret);

    // Step 5 encrypts Y with AES-CBC under Bob's IdentHash. The IV is chained to the
    // last 16 bytes of the encrypted X, already held in `iv`.
    let encrypted_y = aes_cbc_encrypt_ephemeral(&bob_ident_hash, &mut iv, &bob_eph_pub.to_bytes());

    // Step 6 runs KDF2Bob: Y is mixed into the hash, DH(Y, X) is performed, and the
    // result is mixed into the key.
    noise.mix_hash(&bob_eph_pub.to_bytes());
    let dh2 = x25519_agree(&bob_eph_secret, &alice_eph_pub);
    check_dh(&dh2)?;
    noise.mix_key(&dh2);

    // The `ekem1` token, PQ only: encapsulate to Alice's encapsulation key, then
    // EncryptAndHash the ciphertext at n = 0 and MixKey the shared secret, so the
    // following options section starts at n = 0 again.
    let mut pq_kem_ct: Option<Vec<u8>> = None;
    if let Some(ek) = &alice_pq_ek {
        let (ct, ss) = pq_encapsulate(effective_variant, ek)?;
        let ct_enc = noise.encrypt(&ct)?;
        debug_assert_eq!(ct_enc.len(), effective_variant.ct_size() + 16);
        noise.mix_hash(&ct_enc);
        noise.mix_key(&ss);
        pq_kem_ct = Some(ct_enc);
    }

    // Step 7 builds and sends SessionCreated as a raw message.
    let session_created = {
        use rand::RngExt;
        let mut rng = rand::rng();
        let padding_len = if pq {
            rng.random_range(0..64usize)
        } else {
            let max_padding = NTCP2_SESSION_HANDSHAKE_MAX_SIZE - 64;
            rng.random_range(0..max_padding)
        };

        let mut options = [0u8; 16];
        options[2..4].copy_from_slice(&(padding_len as u16).to_be_bytes()); // This field holds padLen.
        let ts_b = now_secs() as u32;
        options[8..12].copy_from_slice(&ts_b.to_be_bytes()); // This field holds tsB.

        // The options are sealed with AEAD at n = 0.
        let encrypted_options = noise.encrypt(&options)?;
        debug_assert_eq!(encrypted_options.len(), 32);

        // The encrypted SessionCreated options are folded into the Noise hash.
        noise.mix_hash(&encrypted_options);

        let mut session_created = Vec::with_capacity(32 + 32 + padding_len);
        session_created.extend_from_slice(&encrypted_y);
        if let Some(ct) = &pq_kem_ct {
            session_created.extend_from_slice(ct);
        }
        session_created.extend_from_slice(&encrypted_options);

        if padding_len > 0 {
            let padding: Vec<u8> = (0..padding_len).map(|_| rng.random()).collect();
            noise.mix_hash(&padding);
            session_created.extend_from_slice(&padding);
        }

        session_created
    };
    tracing::debug!(
        target: "ntcp2::wire",
        len = session_created.len(),
        head = %hex::encode(&session_created[..session_created.len().min(64)]),
        "NTCP2: SessionCreated (m2) sent"
    );
    tracing::trace!(
        target: "ntcp2::wire",
        m2_full = %hex::encode(&session_created),
        "NTCP2: SessionCreated (m2) full hex"
    );
    write_raw(stream, &session_created).await?;

    if clock_skew {
        // The reference rule lets m2 reach Alice so she learns our time, and then
        // terminates the session instead of establishing it.
        return Err(anyhow!(
            "SessionRequest clock skew: SessionCreated sent, session closed"
        ));
    }

    // Step 8 receives SessionConfirmed: raw, exactly 48 + m3p2Len bytes, with
    // `m3p2Len` taken from the SessionRequest options block. There is no length
    // prefix anywhere in the handshake phase.
    let session_confirmed = read_raw_idle(
        stream,
        48 + m3p2_len,
        HANDSHAKE_OPTIONS_IDLE,
        HANDSHAKE_READ_TIMEOUT,
        "SessionConfirmed",
    )
    .await?;
    tracing::debug!(
        target: "ntcp2::wire",
        len = session_confirmed.len(),
        head = %hex::encode(&session_confirmed[..session_confirmed.len().min(64)]),
        "NTCP2: SessionConfirmed (m3) received"
    );
    tracing::trace!(
        target: "ntcp2::wire",
        m3_full = %hex::encode(&session_confirmed),
        "NTCP2: SessionConfirmed (m3) full hex"
    );

    // Step 9 processes the first part of SessionConfirmed under nonce 1.
    let m3p1 = &session_confirmed[..48];
    let alice_static_bytes = noise
        .decrypt(m3p1)
        .map_err(|e| anyhow!("SessionConfirmed part1 AEAD failed: {}", e))?;
    let alice_static_pub = x25519::PublicKey::from(
        <[u8; 32]>::try_from(alice_static_bytes.as_slice())
            .map_err(|_| anyhow!("SessionConfirmed part1 bad length"))?,
    );

    // m3p1 is folded into the Noise hash.
    noise.mix_hash(m3p1);

    // Step 10 runs KDF3Bob: DH(BobEphemeral, AliceStatic) is performed and the result
    // mixed into the key as `se`.
    let dh3 = x25519_agree(&bob_eph_secret, &alice_static_pub);
    check_dh(&dh3)?;
    noise.mix_key(&dh3);

    // Step 11 processes the second part of SessionConfirmed under nonce 0.
    let m3p2 = &session_confirmed[48..];
    let m3p2_decrypted = noise
        .decrypt(m3p2)
        .map_err(|e| anyhow!("SessionConfirmed part2 AEAD failed: {}", e))?;

    // m3p2 is folded into the Noise hash.
    noise.mix_hash(m3p2);

    // The m3p2 payload must begin with Alice's RouterInfo block.
    let m3p2_blocks = blocks::parse_blocks(&m3p2_decrypted)
        .map_err(|e| anyhow!("SessionConfirmed part2 block parse failed: {}", e))?;
    let ri_bytes = match m3p2_blocks.first() {
        Some(Block::RouterInfo { router_info, .. }) => router_info.clone(),
        _ => return Err(anyhow!("SessionConfirmed: first block is not RouterInfo")),
    };
    let alice_ri = match validate_session_confirmed_ri(
        &ri_bytes,
        &alice_static_pub.to_bytes(),
        stream.peer_addr().ok().map(|a| a.ip()),
    ) {
        Ok(ri) => ri,
        Err(failure) => {
            let peer_addr = stream.peer_addr().ok();
            let peer = peer_addr
                .map(|a| a.to_string())
                .unwrap_or_else(|| "?".to_string());
            // The reference logs the version gate at INFO and everything else at ERROR: that
            // split is kept here as INFO against WARN. Every rejection is peer-driven and
            // repeats on each re-dial (live87: about 520 per 5 minutes, nearly all of them
            // obsolete 0.9.5x routers), so each class is emitted once per IP per
            // `log_throttle::LOG_WINDOW`; repeats fall to DEBUG, and the next emitted line
            // carries `suppressed=` with the count.
            let class: &'static str = match failure.reason {
                Some(17) => "sc-version",
                Some(13) => "sc-age",
                Some(16) => "sc-mismatch",
                _ => "sc-other",
            };
            let msg = format!("NTCP2: SessionConfirmed rejected: {}", failure.message);
            match (peer_addr.map(|a| a.ip()), failure.reason) {
                (Some(ip), Some(17)) => crate::log_throttle::info_throttled(class, ip, &peer, &msg),
                (Some(ip), _) => crate::log_throttle::warn_throttled(class, ip, &peer, &msg),
                (None, Some(17)) => info!(%peer, "{msg}"),
                (None, _) => warn!(%peer, "{msg}"),
            }
            if failure.ban_ip {
                // The reference adds a ban on a static key mismatch, and only for published
                // addresses.
                if let Some(h) = &hooks {
                    if let Some(peer_addr) = peer_addr {
                        h.ban_ip(peer_addr.ip());
                    }
                }
            }
            if let Some(reason) = failure.reason {
                // At this point the data-phase keys already exist, so the peer learns the reason
                // through an encrypted Termination block, as the reference early-termination path
                // sends it.
                send_early_termination(&noise, stream, reason).await;
            }
            return Err(anyhow!("SessionConfirmed rejected: {}", failure.message));
        }
    };

    // Step 11b performs the SessionConfirmed-side checks; the peer's identity is
    // its RouterHash.
    let peer_key = *alice_ri.get().identity.ident_hash();
    if let Some(h) = &hooks {
        // The RouterInfo is admitted right after the SessionConfirmed checks, and
        // admission must succeed: a refusal there terminates the connection,
        // following the reference order. The old fire-and-forget store left the
        // session alive even after the network database had refused the RouterInfo.
        if !h.admit_peer_router_info(&alice_ri).await {
            return Err(anyhow!(
                "SessionConfirmed: RouterInfo rejected by the NetDB admission gates"
            ));
        }
    }
    if let Ok(peer_addr) = stream.peer_addr() {
        if let Some(published) = ntcp2_host_mismatch(alice_ri.get(), peer_addr.ip()) {
            // No WARN is emitted here: the error below is classified as `sc-host` and
            // throttled by the caller (live94: 45 399 mismatch lines in 73 hours, mostly
            // peers publishing 127.0.0.1 or ::1, each one paired with this line plus the
            // rejection line).
            if let Some(h) = &hooks {
                // The reference marks the profile duplicated here when the received RouterInfo is
                // older than the stored database copy (`isOlder`,
                // `NETDB_EXPIRATION_TIMEOUT_THRESHOLD`, 2 minutes); the router-side hook applies
                // that comparison.
                h.on_peer_verified(peer_key, alice_ri.get(), peer_addr);
            }
            // The reference sends a Termination with reason 17 (banned) here.
            send_early_termination(&noise, stream, 17).await;
            return Err(anyhow!(
                "SessionConfirmed: published NTCP2 host mismatch (published {}, actual {})",
                published,
                peer_addr.ip()
            ));
        }
    }

    // The handshake is complete, so from here on a failure is a session error
    // rather than a handshake failure.
    handshake.established = true;

    // Step 12 derives the keys of the data phase.
    let hh = *noise.h();
    let ck = noise.ck();
    let (k_ab, k_ba, sipkeys_ab, sipkeys_ba) = derive_data_phase_keys(&ck, &hh);

    // On Bob's side, sending uses k_ba with sipkeys_ba and receiving uses k_ab with
    // sipkeys_ab.
    let send_mask = SipLenMask::from_sipkeys(&sipkeys_ba);
    let recv_mask = SipLenMask::from_sipkeys(&sipkeys_ab);

    // The outbound channel is prepared and the hooks are notified. The registry key
    // (`peer_key`, the peer's RouterHash) was computed during the SessionConfirmed
    // checks above.
    let (tx, rx) = mpsc::channel::<I2npOutbound>(128);
    let tx_weak = tx.downgrade();
    let backlog = Arc::new(SessionBacklog::new());
    let retained_tx = if let Some(h) = &hooks {
        // This is the host-check point of the reference: the mismatch itself terminated
        // above, while this hook retains the stale-RouterInfo profile marking for the
        // accepted path.
        if let Ok(peer_addr) = stream.peer_addr() {
            h.on_peer_verified(peer_key, alice_ri.get(), peer_addr);
        }
        if h.owns_session_sender() {
            h.on_new_session_with_backlog(peer_key, tx, Arc::clone(&backlog));
            None
        } else {
            h.on_new_session_with_backlog(peer_key, tx.clone(), Arc::clone(&backlog));
            Some(tx)
        }
    } else {
        Some(tx)
    };

    // Data-phase RouterInfo blocks are stored through the same hook, as the reference
    // frame processor does. The session loop seals each block before it reaches this
    // channel.
    let (ri_tx, mut ri_rx) = mpsc::channel::<(VerifiedRouterInfo, bool)>(8);
    let peer_ri_wire = if let Some(h) = &hooks {
        let h = h.clone();
        tokio::spawn(async move {
            while let Some((ri, flood)) = ri_rx.recv().await {
                // A data-phase block may describe only the peer that signed it; anything else
                // would let this session insert a third party's RouterInfo under its own key
                // path.
                if ri.get().identity.ident_hash() != &peer_key {
                    debug!(
                        actual = ?ri.get().identity.ident_hash(),
                        expected = ?peer_key,
                        "NTCP2: data-phase RouterInfo is for another router, dropped"
                    );
                    continue;
                }
                h.on_peer_router_info(peer_key, &ri, flood);
            }
        });
        Some(ri_tx)
    } else {
        None
    };

    // A byte-bounded channel forwards inbound messages to the hooks so that
    // max-size 64 KiB frames cannot accumulate 4 MiB per stalled session.
    let inbound_bytes = Arc::new(tokio::sync::Semaphore::new(INBOUND_QUEUE_MAX_BYTES));
    let (inbound_tx, mut inbound_rx) =
        mpsc::channel::<(InboundI2np, tokio::sync::OwnedSemaphorePermit)>(64);
    let hooks_for_inbound = hooks.clone();
    tokio::spawn(async move {
        while let Some((msg, _permit)) = inbound_rx.recv().await {
            if let Some(h) = &hooks_for_inbound {
                h.on_inbound(peer_key, msg.msg, msg.msg_id, msg.exp_ms);
            }
        }
    });

    // The session is established, so the admission slot for this IP is released now
    // rather than at termination, just as the reference removes the pending entry at
    // this point. Holding the slot for the whole session would reject every re-dial
    // from the peer, for example after a peer restart.
    if let Some(mut slot) = pending_release {
        slot.release();
    }

    // The handshake is done, and the socket passes straight into the data phase on
    // the same descriptor. As the responder we send our RouterInfo right after
    // establishment, following the reference transport: the dialer holds no fresh
    // copy from this side, and the frame keeps directly connected peers fresh.
    let our_ri = hooks.as_ref().and_then(|h| h.local_router_info());
    Ok(EstablishedSession {
        peer_key,
        send_key: k_ba,
        recv_key: k_ab,
        send_mask,
        recv_mask,
        rx,
        tx: retained_tx,
        tx_weak,
        inbound_tx: Some(InboundSender::Bounded {
            tx: inbound_tx,
            bytes: inbound_bytes,
        }),
        peer_ri_tx: peer_ri_wire,
        our_ri,
        backlog,
    })
}

/// The main session I/O loop shared by client and server.
///
/// The data-phase frame format (per the NTCP2 specification) puts an
/// `[obfuscated length:2][ChaChaPoly frame]` on the wire, the obfuscated length
/// covering the encrypted frame including its 16-byte MAC; inside the frame sit
/// zero or more blocks, `[blk:1][size:2 BE][data]`.
///
/// AEAD nonces are `[0u8;4] || seq.to_le_bytes()`, with per-direction sequence
/// numbers starting at 0 and empty associated data.
///
/// Inbound RouterInfo blocks are parsed and forwarded to `peer_ri_tx`, as the
/// reference frame processor stores them through its network-database admission
/// path.
///
/// The read buffer for the data-phase reader task gives one syscall per inbound
/// frame. At 8 KiB it still coalesces the 2-byte length prefix with small 1 to 4
/// KiB I2NP frames, which are the overwhelming majority; a larger read just
/// re-reads from the kernel for the occasional full-size frame, at a third of the
/// per-session RAM.
const READ_BUFFER_BYTES: usize = 8 * 1024;

/// The largest RouterInfo a data-phase block may carry.
///
/// The reference rejects a block longer than `MAX_RI_BUFFER_SIZE + 1` bytes, the
/// flag byte included, where the buffer size is 3072 bytes. The `DatabaseStore`
/// path already enforced that bound when decoding, while the data-phase block had
/// none and accepted anything up to a full roughly 64 KiB frame before parsing it
/// in place. The 8 KiB ceiling keeps a generous margin over the protocol maximum
/// while bounding the parse.
const MAX_ROUTER_INFO_BLOCK: usize = 8 * 1024;

/// The number of frames the reader task may run ahead of the session loop.
const READ_AHEAD_FRAMES: usize = 32;

/// Maximum buffered read-ahead bytes per NTCP2 session before the reader task
/// pauses reading from the TCP socket, letting the kernel TCP receive window
/// exert natural backpressure instead of buffering up to 32 × 64 KiB (~2 MiB)
/// of unread frames in user space.
const READ_AHEAD_MAX_BYTES: usize = 128 * 1024;

/// The size of the AEAD tag appended to every data-phase frame (Poly1305). Only
/// the test helpers size buffers with it now that frames grow on demand.
#[cfg(test)]
const AEAD_TAG_BYTES: usize = 16;

/// The initial capacity of the per-session frame assembly buffer. Because 99 % of
/// I2NP messages are 1 to 4 KiB, starting at a full 64 KiB would cost about 64 KiB
/// of RAM per idle session, so the buffer grows on demand for the rare large frame.
const SEND_BUF_INITIAL_CAPACITY: usize = 4_096;

/// The capacity to which the assembly buffer shrinks back after a large frame, so
/// that a session which once carried a frame above 16 KiB does not keep a 64 KiB
/// allocation for the rest of its life.
const SEND_BUF_SHRINK_LIMIT: usize = 16_384;

/// Aborts the reader task when the session loop ends, whatever return path it
/// takes.
struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// How long one frame write may stay pending before the session reports itself
/// backlogged (B).
pub const NTCP2_BACKLOG_WRITE_MS: u64 = 1_000;

/// A lock-free backlog view of one NTCP2 session's writer (B), modeled on the SSU2
/// `SendBacklog`.
///
/// The router's `is_backlogged` already saw the bounded session channel; this
/// probe covers the transport side behind it. A TCP write to a peer that stopped
/// reading (with its send buffer full) blocks inside `write_all` while the channel
/// still has room, so the peer used to look reachable for the whole stall. The
/// writer publishes the start of every frame write and clears it on completion;
/// [`Self::is_backlogged`] turns a write pending for [`NTCP2_BACKLOG_WRITE_MS`]
/// into the same first-hop skip signal that SSU2 provides.
#[derive(Debug, Default)]
pub struct SessionBacklog {
    /// Monotonic milliseconds (`>= 1`) at which the current frame write began; it
    /// holds `0` while the writer is idle.
    write_started_ms: AtomicU64,
    /// Wakes transit senders that are waiting for channel headroom the moment the
    /// session writer drains messages from `rx`.
    drained: Arc<tokio::sync::Notify>,
    /// Set by the router when a live tunnel is bound to an otherwise idle NTCP2
    /// session approaching its 120 s timeout; consumed on the 5 s `idle_check`
    /// tick to emit a legal Padding-only keepalive frame that refreshes both ends.
    keepalive_requested: std::sync::atomic::AtomicBool,
}

impl SessionBacklog {
    pub fn new() -> Self {
        Self::default()
    }

    /// Requests a single Padding-only keepalive frame on the next `idle_check`
    /// tick if this NTCP2 session is approaching its 120 s idle timeout.
    pub fn request_keepalive(&self) {
        self.keepalive_requested.store(true, Ordering::Relaxed);
    }

    /// Consumes a pending tunnel-keepalive request.
    pub fn take_keepalive_requested(&self) -> bool {
        self.keepalive_requested.swap(false, Ordering::Relaxed)
    }

    /// Signals that one or more messages have been drained from the session's
    /// outbound channel.
    pub fn notify_drained(&self) {
        self.drained.notify_one();
    }

    /// A shared handle that is signalled whenever the session writer drains its
    /// channel.
    pub fn drained_notify(&self) -> Arc<tokio::sync::Notify> {
        Arc::clone(&self.drained)
    }

    fn backlog_now_ms() -> u64 {
        static EPOCH: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
        (EPOCH.get_or_init(Instant::now).elapsed().as_millis() as u64).saturating_add(1)
    }

    fn begin_write(&self) {
        self.write_started_ms
            .store(Self::backlog_now_ms(), Ordering::Relaxed);
    }

    fn end_write(&self) {
        self.write_started_ms.store(0, Ordering::Relaxed);
    }

    /// Reports whether the current frame write has been pending for at least
    /// [`NTCP2_BACKLOG_WRITE_MS`].
    pub fn is_backlogged(&self) -> bool {
        self.is_backlogged_at(Self::backlog_now_ms())
    }

    /// Performs the same check as [`Self::is_backlogged`] against an explicit clock.
    pub fn is_backlogged_at(&self, now_ms: u64) -> bool {
        let started = self.write_started_ms.load(Ordering::Relaxed);
        started != 0 && now_ms.saturating_sub(started) >= NTCP2_BACKLOG_WRITE_MS
    }

    /// A test hook that pretends the current write started at `started_ms`.
    #[cfg(test)]
    fn mark_write_started_at(&self, started_ms: u64) {
        self.write_started_ms
            .store(started_ms.max(1), Ordering::Relaxed);
    }
}

/// Marks a frame write as in progress in [`SessionBacklog`] until this guard is
/// dropped, so that every early return and error path clears the stall timestamp.
struct BacklogWriteGuard<'a>(&'a SessionBacklog);

impl<'a> BacklogWriteGuard<'a> {
    fn new(backlog: &'a SessionBacklog) -> Self {
        backlog.begin_write();
        Self(backlog)
    }
}

impl Drop for BacklogWriteGuard<'_> {
    fn drop(&mut self) {
        self.0.end_write();
    }
}

#[allow(clippy::too_many_arguments)] // Protocol plumbing that mirrors the wrapper above.
pub(crate) async fn run_session_io(
    stream: TcpStream,
    send_key: &[u8; 32],
    recv_key: &[u8; 32],
    send_mask: &mut SipLenMask,
    recv_mask: SipLenMask,
    rx: &mut mpsc::Receiver<I2npOutbound>,
    inbound_tx: Option<InboundSender>,
    peer_ri_tx: Option<mpsc::Sender<(VerifiedRouterInfo, bool)>>,
    our_ri: Option<Vec<u8>>,
    is_outgoing: bool,
    backlog: &SessionBacklog,
) -> Result<()> {
    use chacha20poly1305::aead::{AeadInOut, KeyInit};
    use chacha20poly1305::ChaCha20Poly1305;

    // The data-phase AEAD objects are derived once per session, rather than running
    // the ChaCha20 key schedule for every frame in both directions.
    let send_cipher = ChaCha20Poly1305::new_from_slice(send_key)?;
    let recv_cipher = ChaCha20Poly1305::new_from_slice(recv_key)?;

    // The socket is split and frames are read by a dedicated task over a
    // `BufReader`, for two reasons: a single syscall per frame replaces the two
    // that `read_exact` needed for the 2-byte obfuscated length and then the body;
    // and the read no longer forms part of the send/idle `select!`, where a
    // partially consumed frame (with the length mask already advanced) was dropped
    // whenever the outbound arm won the race, a silent stream desync that killed
    // the session on the next frame.
    let (read_half, mut write_half) = stream.into_split();
    let mut reader = BufReader::with_capacity(READ_BUFFER_BYTES, read_half);
    let read_ahead_budget = Arc::new(tokio::sync::Semaphore::new(READ_AHEAD_MAX_BYTES));
    let (frame_tx, mut frame_rx) =
        mpsc::channel::<Result<(Vec<u8>, tokio::sync::OwnedSemaphorePermit)>>(READ_AHEAD_FRAMES);
    // The guard is held for the whole loop, so the reader is aborted on every return
    // path.
    let _reader_guard = AbortOnDrop(tokio::spawn(async move {
        let mut mask = recv_mask;
        loop {
            match read_frame_obfs(&mut reader, &mut mask).await {
                Ok(frame) => {
                    let cost = frame.len().clamp(1, READ_AHEAD_MAX_BYTES) as u32;
                    let Ok(permit) = Arc::clone(&read_ahead_budget).acquire_many_owned(cost).await
                    else {
                        break;
                    };
                    if frame_tx.send(Ok((frame, permit))).await.is_err() {
                        break; // The session loop has gone; this reader has nothing left to feed.
                    }
                }
                Err(e) => {
                    // The error is handed to the loop so that it can
                    // classify it (clean close against protocol error)
                    // exactly as before.
                    let _ = frame_tx.send(Err(e)).await;
                    break;
                }
            }
        }
    }));

    // NTCP2 has no periodic keepalive, as the reference transport confirms: a session
    // is kept alive by any traffic, sending or receiving, and closes with a
    // Termination carrying reason 2 after about two minutes without activity.
    let idle_timeout = Duration::from_secs(120);
    let mut last_activity = Instant::now();
    let mut recv_frames: u64 = 0;
    let mut idle_check = tokio::time::interval(Duration::from_secs(5));
    // The first interval tick completes immediately, so it is skipped.
    idle_check.tick().await;

    // Trailing data-phase padding follows the reference padding-block rule.
    let mut padding = blocks::PaddingSizes::new();
    // The resend interval is the base of 25 minutes plus a random variance of up to
    // 25 minutes, as the reference constants define it.
    let ri_resend_interval = || Duration::from_secs(1500 + (rand::random::<u64>() % 1500));
    let mut next_ri_resend = Instant::now() + ri_resend_interval();

    // There is no per-session I2NP duplicate window: the reference NTCP2 session
    // keeps none, because TCP delivers each byte once and a peer may resend an expired
    // message with a fresh copy. Duplicate suppression lives at the router level
    // (`RouterContext::check_and_insert_dedup`), while SSU2 keeps its own per-session
    // map where the reference implements one.

    // These are the per-direction sequence numbers for data-phase AEAD, each starting
    // at zero.
    let mut send_seq: u64 = 0;
    let mut recv_seq: u64 = 0;

    // One assembly and encryption buffer per session, reused for every outbound
    // frame. Its leading [`FRAME_LEN_SLOT`] bytes form the obfuscated length slot,
    // so a frame leaves in a single `write_all` and without the per-send assembly
    // allocation that every send once made. The buffer starts small and grows on
    // demand.
    let mut send_buf: Vec<u8> = Vec::with_capacity(SEND_BUF_INITIAL_CAPACITY);
    send_buf.extend_from_slice(&[0u8; FRAME_LEN_SLOT]);

    // The responder (Bob) sends its RouterInfo right after establishment, because the
    // dialer may not have it.
    if !is_outgoing {
        if let Some(ri) = &our_ri {
            let _write = BacklogWriteGuard::new(backlog);
            if let Err(e) = send_router_info_frame(
                &mut write_half,
                &send_cipher,
                &mut send_seq,
                send_mask,
                ri,
                &mut padding,
            )
            .await
            {
                debug!(?e, "NTCP2: initial RouterInfo send failed");
            }
        }
    }

    loop {
        tokio::select! {
            maybe = rx.recv() => {
                let Some(ob) = maybe else {
                    // The router evicted or replaced this session and dropped its
                    // last sender: inform the peer cleanly and tear down the socket.
                    let _ = tokio::time::timeout(
                        Duration::from_millis(500),
                        send_termination(
                            &mut write_half,
                            &send_cipher,
                            &mut send_seq,
                            send_mask,
                            recv_frames,
                            2,
                        ),
                    )
                    .await;
                    debug!(recv_frames, "NTCP2: session channel closed, sent Termination(2)");
                    return Ok(());
                };
                last_activity = Instant::now();
                // Several I2NP messages are packed into one frame, as the reference
                // send path does, so that one AEAD tag, one padding block and one
                // write serve the whole frame instead of one per message. The batch
                // is bounded so that a flooded queue cannot starve the read and
                // idle arms; anything left in the channel is picked up on the next
                // pass.
                const MAX_BATCH_MESSAGES: usize = 8;
                let max_frame = blocks::MAX_UNENCRYPTED_FRAME;
                // Every block is written straight into the reused frame buffer
                // (`blocks::append_i2np_block`), where the previous code allocated
                // a fresh roughly 1040-byte block `Vec` plus a second temporary via
                // `encode_ntcp2` for every outbound message.
                let mut next = Some(ob);
                let mut appended = 0usize;
                while appended < MAX_BATCH_MESSAGES {
                    let Some(current) = next.take().or_else(|| rx.try_recv().ok()) else {
                        break;
                    };
                    let (msg, msg_id, exp_secs) = match &current {
                        I2npOutbound::Auto(msg) => (
                            msg,
                            next_message_id(),
                            (default_expiration() / 1000) as u32,
                        ),
                        I2npOutbound::Forced { msg, msg_id, exp } => {
                            (msg, *msg_id, (*exp / 1000) as u32)
                        }
                    };
                    let block_len = 3 + I2npMessage::NTCP2_HEADER_SIZE + msg.payload.len();
                    if block_len > max_frame {
                        // The reference drops the message during its size check: an oversized I2NP
                        // message is the caller's problem, and killing the session would drop every
                        // tunnel that rides on it.
                        warn!(
                            len = block_len,
                            "NTCP2: I2NP message too large for a frame, dropped"
                        );
                        continue;
                    }
                    let used = send_buf.len() - FRAME_LEN_SLOT;
                    if used > 0 && used + block_len > max_frame {
                        let _write = BacklogWriteGuard::new(backlog);
                        send_buffered_frame(
                            &mut write_half,
                            &send_cipher,
                            &mut send_seq,
                            send_mask,
                            &mut send_buf,
                            &mut padding,
                            max_frame - used,
                        )
                        .await?;
                    }
                    blocks::append_i2np_block(&mut send_buf, msg, msg_id, exp_secs);
                    appended += 1;
                }
                backlog.notify_drained();
                let used = send_buf.len() - FRAME_LEN_SLOT;
                if used > 0 {
                    let _write = BacklogWriteGuard::new(backlog);
                    send_buffered_frame(
                        &mut write_half,
                        &send_cipher,
                        &mut send_seq,
                        send_mask,
                        &mut send_buf,
                        &mut padding,
                        max_frame - used,
                    )
                    .await?;
                }
                // Once the resend time has come, the periodic RouterInfo frame rides on the next
                // frame, following the reference practice.
                if let Some(ri) = &our_ri {
                    if Instant::now() >= next_ri_resend {
                        next_ri_resend = Instant::now() + ri_resend_interval();
                        let _write = BacklogWriteGuard::new(backlog);
                        if let Err(e) = send_router_info_frame(
                            &mut write_half,
                            &send_cipher,
                            &mut send_seq,
                            send_mask,
                            ri,
                            &mut padding,
                        )
                        .await
                        {
                            debug!(?e, "NTCP2: RouterInfo resend failed");
                        }
                    }
                }
            }
            _ = idle_check.tick() => {
                let idle_elapsed = last_activity.elapsed();
                if backlog.take_keepalive_requested() && idle_elapsed >= Duration::from_secs(75) {
                    // A live tunnel is still bound to this NTCP2 peer: send a
                    // protocol-legal Padding-only frame so neither side drops
                    // the session mid-tunnel at the 120 s idle cliff.
                    let _write = BacklogWriteGuard::new(backlog);
                    let mut ka_buf = Vec::with_capacity(FRAME_LEN_SLOT + 24);
                    ka_buf.extend_from_slice(&[0u8; FRAME_LEN_SLOT]);
                    if send_buffered_frame(
                        &mut write_half,
                        &send_cipher,
                        &mut send_seq,
                        send_mask,
                        &mut ka_buf,
                        &mut padding,
                        16,
                    )
                    .await
                    .is_ok()
                    {
                        last_activity = Instant::now();
                        debug!(recv_frames, "NTCP2: sent tunnel keepalive padding frame");
                        continue;
                    }
                }
                if idle_elapsed >= idle_timeout {
                    // The reference idle timeout informs the peer
                    // (valid frames received plus reason 2) and then
                    // closes the session.
                    let _ = send_termination(
                        &mut write_half,
                        &send_cipher,
                        &mut send_seq,
                        send_mask,
                        recv_frames,
                        2,
                    )
                    .await;
                    debug!(recv_frames, "NTCP2: idle timeout, sent Termination(2)");
                    return Ok(());
                }
            }
            frame = frame_rx.recv() => {
                let Some(inbound) = frame else { break };
                let (mut enc, _read_ahead_permit) = match inbound {
                    Ok(pair) => pair,
                    Err(e) => {
                        // A clean TCP close or reset is a normal session
                        // end under the specification.
                        if let Some(ioe) = e.downcast_ref::<std::io::Error>() {
                            if matches!(ioe.kind(), std::io::ErrorKind::UnexpectedEof | std::io::ErrorKind::ConnectionReset) {
                                debug!("NTCP2: peer closed connection");
                                return Ok(());
                            }
                        }
                        return Err(e);
                    }
                };
                last_activity = Instant::now();
                if enc.len() < 16 {
                    // The frame is shorter than the AEAD tag, the reference framing error.
                    NTCP2_FRAMING_ERRORS.fetch_add(1, Ordering::Relaxed);
                    let _ = send_termination(
                        &mut write_half,
                        &send_cipher,
                        &mut send_seq,
                        send_mask,
                        recv_frames,
                        9,
                    )
                    .await;
                    return Err(anyhow!("data phase frame too short"));
                }
                let nonce = make_data_nonce(recv_seq);
                recv_seq += 1;
                // `ntcp2::wire` is the gated debug target for frame dumps; at INFO it costs
                // nothing, because the macro short-circuits before `hex::encode` runs.
                tracing::trace!(
                    target: "ntcp2::wire",
                    len = enc.len(),
                    frame = %hex::encode(&enc),
                    "NTCP2: data frame received (full hex)"
                );
                // Decryption happens in place: the framing buffer is owned here and
                // dropped once the frame's blocks have been parsed, so the old
                // `ct.to_vec()` was a roughly 1 KiB allocation and copy on the
                // hottest receive path. The tag stays at the tail and is only read
                // by the AEAD call.
                let split = enc.len() - 16;
                let (plain, tag_slice) = enc.split_at_mut(split);
                let tag: [u8; 16] = tag_slice.try_into().expect("16-byte AEAD tag");
                if recv_cipher
                    .decrypt_inout_detached((&nonce).into(), b"", plain.into(), (&tag).into())
                    .is_err()
                {
                    // The AEAD tag did not verify, the reference data-phase authentication failure.
                    NTCP2_FRAMING_ERRORS.fetch_add(1, Ordering::Relaxed);
                    let _ = send_termination(
                        &mut write_half,
                        &send_cipher,
                        &mut send_seq,
                        send_mask,
                        recv_frames,
                        4,
                    )
                    .await;
                    return Err(anyhow!("data phase AEAD verification failed"));
                }
                recv_frames = recv_frames.wrapping_add(1);

                let (frame_blocks, frame_err) = blocks::parse_blocks_lenient_ref(plain);
                if let Some(e) = &frame_err {
                    NTCP2_FRAMING_ERRORS.fetch_add(1, Ordering::Relaxed);
                    warn!(error = %e, "NTCP2: malformed block in data frame ignored");
                }
                for block in frame_blocks {
                    match block {
                        blocks::BlockRef::DateTime(ts) => {
                            if (ts as u64).abs_diff(now_secs()) > NTCP2_CLOCK_SKEW {
                                // A clock skew beyond the limit ends the session
                                // with the reference clock-skew termination.
                                warn!(ts, "NTCP2: peer clock skew exceeds limit");
                                let _ = send_termination(
                                    &mut write_half,
                                    &send_cipher,
                                    &mut send_seq,
                                    send_mask,
                                    recv_frames,
                                    7,
                                )
                                .await;
                                return Ok(());
                            }
                        }
                        blocks::BlockRef::RouterInfo { flag, router_info } => {
                            debug!(len = router_info.len(), "NTCP2: received RouterInfo block");
                            if router_info.len() > MAX_ROUTER_INFO_BLOCK {
                                // A data-phase RouterInfo block longer than the
                                // ceiling is rejected before parsing, as the
                                // reference "RouterInfo block is too long" check
                                // does.
                                NTCP2_FRAMING_ERRORS.fetch_add(1, Ordering::Relaxed);
                                warn!(
                                    len = router_info.len(),
                                    limit = MAX_ROUTER_INFO_BLOCK,
                                    "NTCP2: RouterInfo block too long; dropped"
                                );
                                continue;
                            }
                            // The reference frame processor parses the block,
                            // verifies the signature against exactly these bytes,
                            // and hands the sealed value to the router side, which
                            // stores fresh copies in the network database without
                            // repeating the check. Bit 0 of the flag is the flood
                            // request.
                            if let Some(tx) = &peer_ri_tx {
                                match RouterInfo::deserialize(router_info)
                                    .and_then(|ri| {
                                        ri.verify_seal()
                                            .ok_or_else(|| "signature invalid".to_string())
                                    }) {
                                    Ok(ri) => {
                                        let _ = tx.send((ri, flag & 1 != 0)).await;
                                    }
                                    Err(e) => {
                                        debug!(
                                            ?e,
                                            "NTCP2: invalid RouterInfo block dropped"
                                        )
                                    }
                                }
                            }
                        }
                        blocks::BlockRef::I2np(body) => {
                            match I2npMessage::decode_ntcp2(body) {
                                Ok((msg, msg_id, exp_secs)) => {
                                    let exp_ms = (exp_secs as u64) * 1000;
                                    let now_ms = SystemTime::now()
                                        .duration_since(UNIX_EPOCH)
                                        .unwrap_or_default()
                                        .as_millis() as u64;
                                    if exp_ms < now_ms {
                                        NTCP2_INBOUND_DROPPED.fetch_add(1, Ordering::Relaxed);
                                        debug!(msg_id, "drop expired I2NP message");
                                    } else if let Some(tx_in) = &inbound_tx {
                                        if !tx_in
                                            .send(InboundI2np {
                                                msg,
                                                msg_id,
                                                exp_ms,
                                            })
                                            .await
                                        {
                                            // The router's inbound receiver has gone away
                                            // (shutdown), so the message is lost either way.
                                            NTCP2_INBOUND_DROPPED
                                                .fetch_add(1, Ordering::Relaxed);
                                        }
                                    }
                                }
                                Err(e) => {
                                    NTCP2_INBOUND_DROPPED.fetch_add(1, Ordering::Relaxed);
                                    debug!(?e, "failed to decode NTCP2 I2NP block");
                                }
                            }
                        }
                        blocks::BlockRef::Termination { reason, .. } => {
                            debug!(
                                reason,
                                name = blocks::termination_reason_name(reason),
                                "NTCP2: termination received"
                            );
                            return Ok(());
                        }
                        blocks::BlockRef::Padding(_)
                        | blocks::BlockRef::Options(_)
                        | blocks::BlockRef::Unknown(..) => {
                            // Padding, options and unknown blocks are ignored, as the specification
                            // requires.
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

/// Sends a best-effort Termination block before an established session is dropped,
/// following the reference termination path, so that the peer learns the reason
/// instead of waiting for the idle timeout.
async fn send_termination<W>(
    stream: &mut W,
    cipher: &chacha20poly1305::ChaCha20Poly1305,
    send_seq: &mut u64,
    send_mask: &mut SipLenMask,
    recv_frames: u64,
    reason: u8,
) -> Result<()>
where
    W: tokio::io::AsyncWrite + Unpin + ?Sized,
{
    // The termination frame follows the reference layout: a padding block with 19
    // bytes of room.
    let mut buf = Vec::new();
    buf.extend_from_slice(&[0u8; FRAME_LEN_SLOT]);
    buf.extend_from_slice(&blocks::build_termination_block(recv_frames, reason, &[]));
    let mut padding = blocks::PaddingSizes::new();
    send_buffered_frame(
        stream,
        cipher,
        send_seq,
        send_mask,
        &mut buf,
        &mut padding,
        19,
    )
    .await
}

/// Pads, encrypts and writes one frame assembled in `buf`.
///
/// `buf` begins with [`FRAME_LEN_SLOT`] bytes reserved for the obfuscated length,
/// and the plaintext blocks follow. `pad_room` is the room that the trailing
/// padding block may use, following the reference padding rule. The buffer is
/// truncated back to the slot, and shrunk back to [`SEND_BUF_SHRINK_LIMIT`] after
/// a large frame, so a session assembles every frame in the same `Vec` with no
/// per-frame assembly allocation and no full-frame copy into a second buffer
/// before the write.
async fn send_buffered_frame<W>(
    stream: &mut W,
    cipher: &chacha20poly1305::ChaCha20Poly1305,
    send_seq: &mut u64,
    send_mask: &mut SipLenMask,
    buf: &mut Vec<u8>,
    padding: &mut blocks::PaddingSizes,
    pad_room: usize,
) -> Result<()>
where
    W: tokio::io::AsyncWrite + Unpin + ?Sized,
{
    use chacha20poly1305::aead::AeadInOut;

    let Some(plain_len) = buf.len().checked_sub(FRAME_LEN_SLOT) else {
        return Err(anyhow::anyhow!("frame buffer is missing the length slot"));
    };
    // The trailing padding block follows the reference rule: 6 % of the frame, a
    // 256-byte floor, and a randomized amount in 0..=cap, appended straight into
    // `buf` without allocating a temporary Vec per frame.
    padding.append_block(buf, plain_len, pad_room);
    let nonce = make_data_nonce(*send_seq);
    *send_seq += 1;
    let tag = cipher
        .encrypt_inout_detached((&nonce).into(), b"", (&mut buf[FRAME_LEN_SLOT..]).into())
        .map_err(|e| anyhow::anyhow!("AEAD encrypt failed: {:?}", e))?;
    buf.extend_from_slice(&tag);
    tracing::trace!(
        target: "ntcp2::wire",
        len = buf.len() - FRAME_LEN_SLOT,
        frame = %hex::encode(&buf[FRAME_LEN_SLOT..]),
        "NTCP2: data frame sent (full hex)"
    );
    let res = write_frame_obfs_in_place(stream, buf.as_mut_slice(), send_mask).await;
    // The buffer is reset for the next frame on both paths (the loop borrows it
    // again right after this call), and the memory grown by a rare large frame is
    // given back.
    buf.truncate(FRAME_LEN_SLOT);
    if buf.capacity() > SEND_BUF_SHRINK_LIMIT {
        buf.shrink_to(SEND_BUF_SHRINK_LIMIT);
    }
    res
}

/// Sends the reference RouterInfo frame: a DateTime block, a RouterInfo block, and
/// padding with 64 bytes of room, all carried as one data-phase frame of its own.
async fn send_router_info_frame<W>(
    stream: &mut W,
    cipher: &chacha20poly1305::ChaCha20Poly1305,
    send_seq: &mut u64,
    send_mask: &mut SipLenMask,
    ri: &[u8],
    padding: &mut blocks::PaddingSizes,
) -> Result<()>
where
    W: tokio::io::AsyncWrite + Unpin + ?Sized,
{
    let mut buf = Vec::new();
    buf.extend_from_slice(&[0u8; FRAME_LEN_SLOT]);
    buf.extend_from_slice(&blocks::build_datetime_block(now_secs() as u32));
    buf.extend_from_slice(&blocks::build_routerinfo_block(ri));
    send_buffered_frame(stream, cipher, send_seq, send_mask, &mut buf, padding, 64).await
}

/// Makes the 12-byte nonce for data-phase AEAD from a 64-bit sequence number,
/// following the NTCP2 specification: `[0u8; 4] || seq_num.to_le_bytes()`, a
/// little-endian counter.
fn make_data_nonce(seq: u64) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&seq.to_le_bytes());
    nonce
}

#[cfg(test)]
mod tests;
