//! This module implements the Noise `IKelg2+hs2` handshake of the
//! ECIES-X25519-AEAD-Ratchet protocol: New Session (NS) and New Session Reply
//! (NSR) messages.
//!
//! The implementation follows the I2P ECIES specification at
//! <https://i2p.net/en/docs/specs/ecies/> and keeps the KDF wiring exact:
//!
//! - The protocol name is `Noise_IKelg2+hs2_25519_ChaChaPoly_SHA256`;
//!   `ck = h = SHA256(name)`, after which the null prologue gives
//!   `h = SHA256(h)`, and mixing Bob's static key gives `h = SHA256(h || bpk)`.
//! - A New Session message carries `[elg2(aepk):32][ChaChaPoly(flags|apk, n=0,
//!   ad=h) + MAC:16][ChaChaPoly(payload) + MAC:16]`, 96 + payload bytes in
//!   all. The ephemeral keys are Elligator2-encoded (`GENERATE_PRIVATE_ELG2`).
//!   When the session is bound, `ss` (`DH(ask, bpk)`) is mixed between the
//!   two sections; when it is not, the flags are 32 zero bytes and the
//!   payload section reuses the `es` key with `n=1`.
//! - A New Session Reply carries `[tag:8][elg2(bepk):32][ChaChaPoly(ZEROLEN) +
//!   MAC:16][ChaChaPoly(payload) + MAC:16]`, 72 + payload bytes in all. The
//!   tag is drawn from
//!   `DH_INITIALIZE(ck, HKDF(ck, ZEROLEN, "SessionReplyTags", 32))`, and the
//!   reply tag is folded into `h` before `bepk`, which is the `hs2`
//!   extension.
//! - After the NSR key section, `Split()` gives
//!   `HKDF(ck, ZEROLEN, "", 64)`: `k_ab = [0..32)` opens the Alice-to-Bob
//!   tag set and `k_ba = [32..64)` the Bob-to-Alice set, both through
//!   `DH_INITIALIZE(ck, k)`, so each side obtains the initial Existing
//!   Session ratchets. The NSR payload uses
//!   `k = HKDF(k_ba, ZEROLEN, "AttachPayloadKDF", 32)`, `n=0`, `ad=h`.
//!
//! This module stays pure: it builds and parses the two handshake messages
//! and returns the established ratchet chains, leaving session bookkeeping
//! -- timers, retransmissions, NextKey exchanges, and tag set rotation -- to
//! its callers.

use anyhow::{anyhow, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::elligator;
use crate::pqc;
use crate::ratchet::{dh_initialize, hkdf_out, DhRatchets, TagChain};

/// The `es`, `ss`, `ee`, and `se` Diffie-Hellman steps proceed under the
/// Noise all-zero guard: a low-order point offered by the peer aborts the
/// handshake rather than mixing a publicly known "secret" into the chaining
/// key.
fn dh_checked(sk: &StaticSecret, pk: &PublicKey) -> Result<[u8; 32]> {
    crate::noise::x25519_agree_checked(sk, pk)
        .ok_or_else(|| anyhow!("X25519 shared secret is all-zero (low-order point)"))
}

/// Performs `MixKey(DH(sk, pk))` and wipes the shared secret immediately after it
/// has been mixed; once the temporary could linger in the stack frame a little
/// longer than its secret deserved.
fn mix_key_dh(state: &mut HandshakeState, sk: &StaticSecret, pk: &PublicKey) -> Result<()> {
    let mut shared = dh_checked(sk, pk)?;
    state.mix_key(&shared);
    shared.zeroize();
    Ok(())
}

/// The Noise protocol name for the classical handshake, 40 bytes of US-ASCII
/// without a terminating NUL.
pub const PROTOCOL_NAME: &[u8; 40] = b"Noise_IKelg2+hs2_25519_ChaChaPoly_SHA256";
/// The Noise protocol name of the ML-KEM-512 hybrid handshake from Proposal
/// 169, crypto type 5:
/// `Noise_IKhfselg2_25519+MLKEM512_ChaChaPoly_SHA256`.
pub const PROTOCOL_NAME_HFS512: &[u8] = b"Noise_IKhfselg2_25519+MLKEM512_ChaChaPoly_SHA256";
/// The Noise protocol name of the ML-KEM-768 hybrid handshake from Proposal
/// 169, crypto type 6:
/// `Noise_IKhfselg2_25519+MLKEM768_ChaChaPoly_SHA256`.
pub const PROTOCOL_NAME_HFS768: &[u8] = b"Noise_IKhfselg2_25519+MLKEM768_ChaChaPoly_SHA256";
/// The Noise protocol name of the ML-KEM-1024 hybrid handshake from Proposal
/// 169, crypto type 7:
/// `Noise_IKhfselg2_25519+MLKEM1024_ChaChaPoly_SHA256`.
pub const PROTOCOL_NAME_HFS1024: &[u8] = b"Noise_IKhfselg2_25519+MLKEM1024_ChaChaPoly_SHA256";
/// This constant gives the minimum New Session length with an empty payload:
/// 32 bytes for the ephemeral key, then 32 + 16 for the flags section and
/// 0 + 16 for the payload, 96 bytes in all.
pub const NS_MIN_LEN: usize = 96;
/// This constant gives the minimum New Session Reply length with an empty
/// payload: 8 bytes for the tag, 32 for the ephemeral key, 16 for the key
/// section, and 0 + 16 for the payload, 72 bytes in all.
pub const NSR_MIN_LEN: usize = 72;
/// This constant gives the minimum ML-KEM-512 hybrid New Session layout:
/// `aepk(32)` plus `enc(EK 800)`, `enc(s 32)`, and `enc(payload)`, giving
/// 912 + `pl` bytes.
pub const NS_HFS512_MIN_LEN: usize = 32 + (pqc::MLKEM512_EK_SIZE + 16) + 32 + 16 + 16;
/// This constant gives the minimum ML-KEM-512 hybrid New Session Reply
/// layout: `tag(8)`, `enc(bepk 32)`, `enc(CT 768)`, the key section, and the
/// payload, giving 856 + `pl` bytes.
pub const NSR_HFS512_MIN_LEN: usize = 8 + 32 + (pqc::MLKEM512_CT_SIZE + 16) + 16 + 16;
/// This constant gives the minimum ML-KEM-768 hybrid New Session layout:
/// `aepk(32)` plus `enc(EK 1184)`, `enc(s 32)`, and `enc(payload)`, giving
/// 1296 + `pl` bytes.
pub const NS_HFS768_MIN_LEN: usize = 32 + (pqc::MLKEM768_EK_SIZE + 16) + 32 + 16 + 16;
/// This constant gives the minimum ML-KEM-768 hybrid New Session Reply
/// layout: `tag(8)`, `enc(bepk 32)`, `enc(CT 1088)`, the key section, and the
/// payload, giving 1176 + `pl` bytes.
pub const NSR_HFS768_MIN_LEN: usize = 8 + 32 + (pqc::MLKEM768_CT_SIZE + 16) + 16 + 16;
/// This constant gives the minimum ML-KEM-1024 hybrid New Session layout:
/// `aepk(32)` plus `enc(EK 1568)`, `enc(s 32)`, and `enc(payload)`, giving
/// 1680 + `pl` bytes.
pub const NS_HFS1024_MIN_LEN: usize = 32 + (pqc::MLKEM1024_EK_SIZE + 16) + 32 + 16 + 16;
/// This constant gives the minimum ML-KEM-1024 hybrid New Session Reply
/// layout: `tag(8)`, `enc(bepk 32)`, `enc(CT 1568)`, the key section, and the
/// payload, giving 1656 + `pl` bytes.
pub const NSR_HFS1024_MIN_LEN: usize = 8 + 32 + (pqc::MLKEM1024_CT_SIZE + 16) + 16 + 16;
/// This constant fixes the number of NSR tags Alice generates at the outset:
/// the 12 that the specification recommends.
pub const NSR_TAGSET_TAGS: u32 = 12;

/// The Proposal 169 ML-KEM hybrid ratchet parameter sets, covering crypto
/// types 5 through 7.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RatchetPqVariant {
    /// This variant is `MLKEM512_X25519`, LS2 crypto key type 5.
    MlKem512,
    /// This variant is `MLKEM768_X25519`, LS2 crypto key type 6.
    MlKem768,
    /// This variant is `MLKEM1024_X25519`, LS2 crypto key type 7.
    MlKem1024,
}

impl RatchetPqVariant {
    /// Maps an I2P LS2 or Identity crypto key type code, one of 5, 6, or 7, to
    /// its variant, returning `None` for any other value.
    pub fn from_crypto_type(crypto_type: u16) -> Option<Self> {
        match crypto_type {
            5 => Some(Self::MlKem512),
            6 => Some(Self::MlKem768),
            7 => Some(Self::MlKem1024),
            _ => None,
        }
    }

    /// This returns the I2P crypto key type code for this variant: 5, 6, or 7.
    pub fn crypto_type(self) -> u16 {
        match self {
            Self::MlKem512 => 5,
            Self::MlKem768 => 6,
            Self::MlKem1024 => 7,
        }
    }

    /// This returns the Noise protocol identifier assigned by Proposal 169 to
    /// this variant.
    pub fn protocol_name(self) -> &'static [u8] {
        match self {
            Self::MlKem512 => PROTOCOL_NAME_HFS512,
            Self::MlKem768 => PROTOCOL_NAME_HFS768,
            Self::MlKem1024 => PROTOCOL_NAME_HFS1024,
        }
    }

    /// This returns the ML-KEM encapsulation key size in bytes: 800, 1184, or
    /// 1568, according to the variant.
    pub fn ek_size(self) -> usize {
        match self {
            Self::MlKem512 => pqc::MLKEM512_EK_SIZE,
            Self::MlKem768 => pqc::MLKEM768_EK_SIZE,
            Self::MlKem1024 => pqc::MLKEM1024_EK_SIZE,
        }
    }

    /// This returns the ML-KEM ciphertext size in bytes: 768, 1088, or 1568,
    /// according to the variant.
    pub fn ct_size(self) -> usize {
        match self {
            Self::MlKem512 => pqc::MLKEM512_CT_SIZE,
            Self::MlKem768 => pqc::MLKEM768_CT_SIZE,
            Self::MlKem1024 => pqc::MLKEM1024_CT_SIZE,
        }
    }

    /// This returns the minimum New Session length with an empty payload: 912,
    /// 1296, or 1680 bytes, according to the variant.
    pub fn ns_min_len(self) -> usize {
        match self {
            Self::MlKem512 => NS_HFS512_MIN_LEN,
            Self::MlKem768 => NS_HFS768_MIN_LEN,
            Self::MlKem1024 => NS_HFS1024_MIN_LEN,
        }
    }

    /// This returns the minimum New Session Reply length with an empty payload:
    /// 856, 1176, or 1656 bytes, according to the variant.
    pub fn nsr_min_len(self) -> usize {
        match self {
            Self::MlKem512 => NSR_HFS512_MIN_LEN,
            Self::MlKem768 => NSR_HFS768_MIN_LEN,
            Self::MlKem1024 => NSR_HFS1024_MIN_LEN,
        }
    }
}

enum MlKemEphemeral {
    MlKem512(pqc::MlKem512Ephemeral),
    MlKem768(pqc::MlKem768Ephemeral),
    MlKem1024(pqc::MlKem1024Ephemeral),
}

impl MlKemEphemeral {
    fn generate(variant: RatchetPqVariant) -> Result<Self> {
        Ok(match variant {
            RatchetPqVariant::MlKem512 => Self::MlKem512(pqc::MlKem512Ephemeral::generate()?),
            RatchetPqVariant::MlKem768 => Self::MlKem768(pqc::MlKem768Ephemeral::generate()?),
            RatchetPqVariant::MlKem1024 => Self::MlKem1024(pqc::MlKem1024Ephemeral::generate()?),
        })
    }

    fn variant(&self) -> RatchetPqVariant {
        match self {
            Self::MlKem512(_) => RatchetPqVariant::MlKem512,
            Self::MlKem768(_) => RatchetPqVariant::MlKem768,
            Self::MlKem1024(_) => RatchetPqVariant::MlKem1024,
        }
    }

    fn ek(&self) -> &[u8] {
        match self {
            Self::MlKem512(k) => k.ek(),
            Self::MlKem768(k) => k.ek(),
            Self::MlKem1024(k) => k.ek(),
        }
    }

    fn decapsulate(&self, ct: &[u8]) -> Result<[u8; 32]> {
        match self {
            Self::MlKem512(k) => k.decapsulate(ct),
            Self::MlKem768(k) => k.decapsulate(ct),
            Self::MlKem1024(k) => k.decapsulate(ct),
        }
    }
}

fn mlkem_encapsulate(variant: RatchetPqVariant, ek: &[u8]) -> Result<(Vec<u8>, [u8; 32])> {
    match variant {
        RatchetPqVariant::MlKem512 => pqc::mlkem512_encapsulate(ek),
        RatchetPqVariant::MlKem768 => pqc::mlkem768_encapsulate(ek),
        RatchetPqVariant::MlKem1024 => pqc::mlkem1024_encapsulate(ek),
    }
}

fn sha256_two(a: &[u8], b: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(a);
    h.update(b);
    h.finalize().into()
}

fn aead_encrypt(key: &[u8; 32], nonce: [u8; 12], ad: &[u8], pt: &[u8]) -> Result<Vec<u8>> {
    let cipher =
        ChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("chachapoly init failed"))?;
    cipher
        .encrypt(&Nonce::from(nonce), Payload { msg: pt, aad: ad })
        .map_err(|_| anyhow!("chachapoly encrypt failed"))
}

fn aead_decrypt(key: &[u8; 32], nonce: [u8; 12], ad: &[u8], ct: &[u8]) -> Result<Vec<u8>> {
    let cipher =
        ChaCha20Poly1305::new_from_slice(key).map_err(|_| anyhow!("chachapoly init failed"))?;
    cipher
        .decrypt(&Nonce::from(nonce), Payload { msg: ct, aad: ad })
        .map_err(|_| anyhow!("chachapoly decrypt failed"))
}

/// This struct holds an I2P keypair: an X25519 static secret and its public
/// key in little-endian bytes.
///
/// The `Clone` implementation lets a New Session draft assembled outside the lock
/// own the key material it needs for the key agreement, a small independence
/// recorded.
#[derive(Clone)]
pub struct StaticKeypair {
    pub secret: StaticSecret,
    pub public: [u8; 32],
}

impl StaticKeypair {
    pub fn generate() -> Self {
        Self::from_secret(StaticSecret::random())
    }

    pub fn from_secret(secret: StaticSecret) -> Self {
        let public = PublicKey::from(&secret).to_bytes();
        Self { secret, public }
    }
}

/// This struct holds the Noise symmetric state of the handshake.
///
/// The `key` field becomes meaningful only after the first
/// [`Self::mix_key`]; the nonce returns to 0 whenever a new key is mixed in,
/// and it advances by one on every successful AEAD operation under the
/// current key.
///
/// The whole state is wiped on drop, because `AliceHandshakeState` carries it
/// through the entire window in which an NSR may arrive.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct HandshakeState {
    ck: [u8; 32],
    key: [u8; 32],
    n: u64,
    h: [u8; 32],
}

impl HandshakeState {
    /// Returns `h`, the running hash used as associated data for AEAD.
    pub fn h(&self) -> &[u8; 32] {
        &self.h
    }

    /// Returns the chaining key for tests and quiet inspection, for instance when
    /// two states are compared.
    pub fn chain_key(&self) -> &[u8; 32] {
        &self.ck
    }

    /// Performs `MixHash(d)`, folding `d` into the running hash as
    /// `h = SHA256(h || d)`.
    pub fn mix_hash(&mut self, data: &[u8]) {
        self.h = sha256_two(&self.h, data);
    }

    /// Performs `MixKey(d)`: `HKDF(ck, d, "", 64)` yields a new `ck` and a
    /// cipher key, and the nonce returns to 0.
    pub fn mix_key(&mut self, ikm: &[u8; 32]) {
        let mut kd = [0u8; 64];
        hkdf_out(&self.ck, ikm, b"", &mut kd);
        self.ck.copy_from_slice(&kd[..32]);
        self.key.copy_from_slice(&kd[32..]);
        kd.zeroize();
        self.n = 0;
    }

    fn nonce(&self) -> [u8; 12] {
        let mut nonce = [0u8; 12];
        nonce[4..].copy_from_slice(&self.n.to_le_bytes());
        nonce
    }

    fn check_nonce_exhausted(&self) -> Result<()> {
        if self.n == u64::MAX {
            return Err(anyhow!("handshake AEAD nonce counter exhausted"));
        }
        Ok(())
    }

    /// Encrypts with the current key and `ad = h`, returning ciphertext and MAC
    /// together.
    fn encrypt(&mut self, pt: &[u8]) -> Result<Vec<u8>> {
        self.check_nonce_exhausted()?;
        let ct = aead_encrypt(&self.key, self.nonce(), &self.h, pt)?;
        self.n += 1;
        Ok(ct)
    }

    /// Decrypts with the current key and `ad = h`, refusing any ciphertext whose
    /// MAC does not agree.
    fn decrypt(&mut self, ct: &[u8]) -> Result<Vec<u8>> {
        self.check_nonce_exhausted()?;
        let pt = aead_decrypt(&self.key, self.nonce(), &self.h, ct)?;
        self.n += 1;
        Ok(pt)
    }
}

/// Initializes the Noise IK chaining state as `ck = SHA256(protocol_name)`,
/// after which the null-prologue hash and Bob's static public key are
/// already mixed into `h`.
pub fn init_noise_ik_state(bob_static: &[u8; 32]) -> HandshakeState {
    init_noise_state(PROTOCOL_NAME, bob_static)
}

/// Performs the work of [`init_noise_ik_state`] with a Proposal 169 ML-KEM
/// hybrid protocol name.
pub fn init_noise_hfs_state(variant: RatchetPqVariant, bob_static: &[u8; 32]) -> HandshakeState {
    init_noise_state(variant.protocol_name(), bob_static)
}

/// Performs the work of [`init_noise_ik_state`] with the ML-KEM-768 hybrid
/// protocol name.
pub fn init_noise_hfs768_state(bob_static: &[u8; 32]) -> HandshakeState {
    init_noise_hfs_state(RatchetPqVariant::MlKem768, bob_static)
}

fn init_noise_state(protocol_name: &[u8], bob_static: &[u8; 32]) -> HandshakeState {
    let ck = sha256_two(protocol_name, &[]);
    let h = sha256_two(&ck, &[]); // The null prologue is folded into the hash before anything else is mixed.
    let mut state = HandshakeState {
        ck,
        key: [0u8; 32],
        n: 0,
        h,
    };
    state.mix_hash(bob_static);
    state
}

/// This stores Alice's state after she has sent the New Session message,
/// kept to process New Session Replies; each reply consumes one NSR tag.
pub struct AliceHandshakeState {
    state: HandshakeState,
    aesk: StaticSecret,
    /// This stores the raw, decoded ephemeral public key that was sent in the
    /// New Session message.
    pub aepk: [u8; 32],
    ask: Option<StaticSecret>,
    /// When the New Session was hybrid (`IKhfselg2`), this holds the ML-KEM
    /// ephemeral key; in the classical handshake it is `None`.
    pq: Option<MlKemEphemeral>,
    nsr_tags: HashMap<[u8; 8], u32>,
    nsr_tag_chain: TagChain,
    /// A reply has already installed the initiator session, so any further
    /// retransmitted reply must not build a second session from the same ratchets:
    /// that would repeat `(key, nonce)` pairs on the send side and would reopen
    /// receive tags that have already been consumed.
    session_installed: bool,
    /// This stores the time in seconds when the first reply completed this
    /// handshake; the state lingers for late retransmissions until
    /// [`NSR_STATE_TTL_SECS`] has passed, and is then dropped together with its
    /// tags.
    completed_at: Option<u64>,
}

/// How long, in seconds, a completed outbound handshake continues to accept late
/// reply retransmissions before its state and tags are dropped.
pub const NSR_STATE_TTL_SECS: u64 = 180;

/// This constant sets the maximum number of NSR reply tags kept ahead of the last
/// confirmed index for one handshake; the reference behaviour keeps a window of 12,
/// while this guard allows 16.
pub const NSR_TAG_WINDOW: usize = 16;
/// This constant sets the hard ceiling on the reply chain index of one handshake: a
/// peer that keeps burning NSR tags cannot make the index or the tag table grow
/// without bound.
pub const NSR_TAG_INDEX_CEILING: u32 = 256;

/// This struct holds a prospective NSR tag match found without mutating the
/// handshake state.
///
/// The match carries the advanced reply-tag chain and the tags skipped on the
/// way to it, so that [`AliceHandshakeState`] can install them only once the
/// reply has authenticated. The chain is zeroized on drop by [`TagChain`].
pub struct NsrTagMatch {
    pub(crate) tag: [u8; 8],
    pub(crate) skipped: Vec<([u8; 8], u32)>,
    pub(crate) advanced_chain: Option<TagChain>,
}

impl NsrTagMatch {
    fn exact(tag: [u8; 8]) -> Self {
        Self {
            tag,
            skipped: Vec::new(),
            advanced_chain: None,
        }
    }
}

impl AliceHandshakeState {
    /// Returns the number of unconsumed NSR receive tags, which begins at 12.
    pub fn nsr_tags_remaining(&self) -> usize {
        self.nsr_tags.len()
    }

    /// Reports whether a reply has already installed the initiator session.
    pub fn session_installed(&self) -> bool {
        self.session_installed
    }

    /// Returns the time in seconds when the first reply completed this handshake,
    /// or `None` while it is still waiting.
    pub fn completed_at(&self) -> Option<u64> {
        self.completed_at
    }

    /// Returns the minimum wire length of a reply to this handshake; a hybrid
    /// reply also carries the ML-KEM ciphertext section.
    pub fn min_reply_len(&self) -> usize {
        match &self.pq {
            Some(kem) => kem.variant().nsr_min_len(),
            None => NSR_MIN_LEN,
        }
    }

    /// Returns the ML-KEM variant of this handshake when it is hybrid, and
    /// `None` otherwise.
    pub fn pq_variant(&self) -> Option<RatchetPqVariant> {
        self.pq.as_ref().map(MlKemEphemeral::variant)
    }

    /// Records that a reply completed the handshake at `now`, closing the state
    /// against a second installation.
    pub(crate) fn mark_completed(&mut self, now: u64) {
        self.session_installed = true;
        self.completed_at = Some(now);
    }

    /// Reports whether a completed handshake state has outlived
    /// [`NSR_STATE_TTL_SECS`]; before completion it is never stale.
    pub fn is_stale(&self, now: u64) -> bool {
        self.completed_at
            .is_some_and(|t| now > t.saturating_add(NSR_STATE_TTL_SECS))
    }

    /// Returns all unconsumed NSR receive tags, so NSR messages can be routed to
    /// this handshake.
    pub fn nsr_tag_list(&self) -> Vec<[u8; 8]> {
        self.nsr_tags.keys().copied().collect()
    }

    /// Finds a registered NSR tag, or advances a **clone** of the deterministic
    /// reply tag chain to locate a tag beyond the registered window.
    ///
    /// Each retransmission from Bob burns a fresh tag through
    /// `NsrResender::next_message`, so a fixed snapshot of [`NSR_TAGSET_TAGS`]
    /// tags grows stale as soon as the responder retransmits more often than the
    /// initiator replenishes. The reference behaviour therefore keeps the *chain*
    /// on the receiving side as well, and this method mirrors that arrangement
    /// without changing state: the caller authenticates the reply first and only
    /// then calls [`Self::commit_nsr_tag`]. The `budget` bounds how many future
    /// tags may be generated across all handshakes considered for one message.
    pub(crate) fn find_nsr_tag(
        &self,
        tag: &[u8; 8],
        max_lookahead: usize,
        budget: &mut usize,
    ) -> Option<NsrTagMatch> {
        if self.nsr_tags.contains_key(tag) {
            return Some(NsrTagMatch::exact(*tag));
        }
        self.ask.as_ref()?;
        let mut chain = self.nsr_tag_chain.clone();
        let mut skipped: Vec<([u8; 8], u32)> = Vec::new();
        for _ in 0..max_lookahead {
            if *budget == 0 {
                return None;
            }
            // The reply chain of one handshake is bounded: past the ceiling the
            // peer has burned more NSR tags than the protocol would ever
            // contemplate, and the handshake is treated as dead.
            if chain.next_index() > NSR_TAG_INDEX_CEILING {
                return None;
            }
            *budget -= 1;
            match chain.next_tag() {
                Ok((next, n)) => {
                    if &next == tag {
                        return Some(NsrTagMatch {
                            tag: *tag,
                            skipped,
                            advanced_chain: Some(chain),
                        });
                    }
                    skipped.push((next, n));
                }
                Err(_) => return None,
            }
        }
        None
    }

    /// Applies a match produced by [`Self::find_nsr_tag`] after its reply has
    /// authenticated: the matched tag is consumed exactly once, the skipped tags
    /// are installed, and the reply chain advances.
    ///
    /// Only the newest [`NSR_TAG_WINDOW`] tags are kept. Because the chain moves
    /// forward only, a tag older than the confirmed one can never be used again,
    /// and holding every tag a hostile peer skipped past once let the table swell
    /// to tens of thousands of entries.
    pub(crate) fn commit_nsr_tag(&mut self, matched: NsrTagMatch) {
        if let Some(chain) = matched.advanced_chain {
            self.nsr_tag_chain = chain;
        }
        for (tag, n) in matched.skipped {
            self.nsr_tags.insert(tag, n);
        }
        self.nsr_tags.remove(&matched.tag);
        if self.nsr_tags.len() > NSR_TAG_WINDOW {
            let mut by_index: Vec<([u8; 8], u32)> =
                self.nsr_tags.iter().map(|(t, n)| (*t, *n)).collect();
            by_index.sort_by_key(|(_, n)| std::cmp::Reverse(*n));
            self.nsr_tags.clear();
            for (tag, n) in by_index.into_iter().take(NSR_TAG_WINDOW) {
                self.nsr_tags.insert(tag, n);
            }
        }
    }

    /// Refills the receiver's look-ahead, generating more NSR tags until at least
    /// `min_tags` are available; for an unbound session it does nothing, and it
    /// never exceeds [`NSR_TAG_WINDOW`] or the chain ceiling.
    pub fn ensure_nsr_tags(&mut self, min_tags: usize) {
        if self.ask.is_none() {
            return;
        }
        let want = min_tags.min(NSR_TAG_WINDOW);
        while self.nsr_tags.len() < want {
            if self.nsr_tag_chain.next_index() > NSR_TAG_INDEX_CEILING {
                break;
            }
            match self.nsr_tag_chain.next_tag() {
                Ok((tag, n)) => {
                    self.nsr_tags.insert(tag, n);
                }
                Err(_) => break,
            }
        }
    }
}

/// Alice creates a New Session message here. The `alice_static` key must be
/// supplied for a bound session, the kind that can receive repliable
/// traffic; `None` creates an unbound session whose flags section is all
/// zero and which can receive no reply.
///
/// The return value is the wire message of `96 + payload.len()` bytes
/// together with the state needed to verify the New Session Reply.
pub fn create_new_session(
    bob_static: &[u8; 32],
    alice_static: Option<&StaticKeypair>,
    payload: &[u8],
) -> Result<(Vec<u8>, AliceHandshakeState)> {
    // An ephemeral keypair is generated and its public half encoded with
    // Elligator2, as `GENERATE_PRIVATE_ELG2()` specifies.
    let (aesk, aepk_encoded) = elligator::generate_keypair_elg2()?;
    let aepk = PublicKey::from(&aesk).to_bytes();

    let mut state = init_noise_ik_state(bob_static);
    state.mix_hash(&aepk); // The raw ephemeral public key enters the running hash: h = SHA256(h || aepk).

    // The `es` Diffie-Hellman step mixes the secret shared by Alice's ephemeral
    // key and Bob's static key into the chaining key.
    mix_key_dh(&mut state, &aesk, &PublicKey::from(*bob_static))?;

    // The flags and static key section is sealed under nonce 0, carrying either
    // Alice's static public key or 32 zero bytes.
    let fs_pt: [u8; 32] = match alice_static {
        Some(kp) => kp.public,
        None => [0u8; 32],
    };
    let fs_ct = state.encrypt(&fs_pt)?;
    state.mix_hash(&fs_ct); // The sealed flags section is mixed into the hash: h = SHA256(h || ciphertext).

    // Only a bound session adds the `ss` step, mixing the secret shared by
    // Alice's static key and Bob's static key.
    if let Some(kp) = alice_static {
        mix_key_dh(&mut state, &kp.secret, &PublicKey::from(*bob_static))?;
    }

    // The payload section is sealed next; its nonce is 0 when `ss` has reset the
    // key, and 1 when the `es` key carries on.
    let payload_ct = state.encrypt(payload)?;
    if alice_static.is_some() {
        state.mix_hash(&payload_ct); // Only a bound session folds the payload ciphertext into the hash: h = SHA256(h || ciphertext).
    }

    // The NSR receive tag set is derived as
    // tagsetKey = HKDF(ck, ZEROLEN, "SessionReplyTags", 32) and then
    // tagset_nsr = DH_INITIALIZE(ck, tagsetKey).
    let mut tagset_key = [0u8; 32];
    hkdf_out(&state.ck, &[], b"SessionReplyTags", &mut tagset_key);
    let nsr = dh_initialize(&state.ck, &tagset_key);
    tagset_key.zeroize();
    // Because `DhRatchets` zeroizes its key material on drop, the tag chain is
    // cloned out rather than moved, leaving the ratchet set whole.
    let mut nsr_tag_chain = nsr.tag_chain.clone();
    let mut nsr_tags = HashMap::new();
    for _ in 0..NSR_TAGSET_TAGS {
        match nsr_tag_chain.next_tag() {
            Ok((tag, n)) => {
                nsr_tags.insert(tag, n);
            }
            Err(_) => break,
        }
    }

    let mut msg = Vec::with_capacity(NS_MIN_LEN + payload.len());
    msg.extend_from_slice(&aepk_encoded);
    msg.extend_from_slice(&fs_ct);
    msg.extend_from_slice(&payload_ct);

    Ok((
        msg,
        AliceHandshakeState {
            state,
            aesk,
            aepk,
            ask: alice_static.map(|kp| kp.secret.clone()),
            pq: None,
            nsr_tags,
            nsr_tag_chain,
            session_installed: false,
            completed_at: None,
        },
    ))
}

/// Alice creates a **hybrid** New Session for Proposal 169's `IKhfselg2`
/// form, with any of the ML-KEM parameter sets 512, 768, or 1024, adding a
/// fresh ML-KEM encapsulation key between the `es` and `s` sections.
///
/// The wire layout is `aepk(32) || enc(EK) || enc(s 32) || enc(payload)`, and
/// the mixing folds `MixHash(EK ciphertext)` in immediately after the EK
/// section before the classical sections follow. A hybrid session is always
/// bound and has no `hs2` short form.
pub fn create_new_session_hfs(
    variant: RatchetPqVariant,
    bob_static: &[u8; 32],
    alice_static: &StaticKeypair,
    payload: &[u8],
) -> Result<(Vec<u8>, AliceHandshakeState)> {
    // Alice's ephemeral keypair is drawn and its public key encoded with
    // Elligator2, the `GENERATE_PRIVATE_ELG2()` step again.
    let (aesk, aepk_encoded) = elligator::generate_keypair_elg2()?;
    let aepk = PublicKey::from(&aesk).to_bytes();

    let mut state = init_noise_hfs_state(variant, bob_static);
    state.mix_hash(&aepk);

    // The `es` step follows, mixing the secret between Alice's ephemeral key and
    // Bob's static key.
    mix_key_dh(&mut state, &aesk, &PublicKey::from(*bob_static))?;

    // A fresh ML-KEM keypair is drawn for `e1`; its encapsulation key travels
    // encrypted under `EncryptAndHash`.
    let kem = MlKemEphemeral::generate(variant)?;
    let ek_ct = state.encrypt(kem.ek())?;
    state.mix_hash(&ek_ct);

    // The static key section `s` is always present, because every hybrid session
    // is bound.
    let fs_ct = state.encrypt(&alice_static.public)?;
    state.mix_hash(&fs_ct);

    // The `ss` step mixes the secret shared by Alice's and Bob's static keys.
    mix_key_dh(&mut state, &alice_static.secret, &PublicKey::from(*bob_static))?;

    // The payload is sealed last, with its ciphertext folded into the running
    // hash.
    let payload_ct = state.encrypt(payload)?;
    state.mix_hash(&payload_ct);

    // The NSR receive tag set is derived exactly as in the classical handshake.
    let mut tagset_key = [0u8; 32];
    hkdf_out(&state.ck, &[], b"SessionReplyTags", &mut tagset_key);
    let nsr = dh_initialize(&state.ck, &tagset_key);
    tagset_key.zeroize();
    // `DhRatchets` wipes its key material on drop, so the chain is taken as a
    // clone and the original set stays intact.
    let mut nsr_tag_chain = nsr.tag_chain.clone();
    let mut nsr_tags = HashMap::new();
    for _ in 0..NSR_TAGSET_TAGS {
        match nsr_tag_chain.next_tag() {
            Ok((tag, n)) => {
                nsr_tags.insert(tag, n);
            }
            Err(_) => break,
        }
    }

    let mut msg = Vec::with_capacity(variant.ns_min_len() + payload.len());
    msg.extend_from_slice(&aepk_encoded);
    msg.extend_from_slice(&ek_ct);
    msg.extend_from_slice(&fs_ct);
    msg.extend_from_slice(&payload_ct);

    Ok((
        msg,
        AliceHandshakeState {
            state,
            aesk,
            aepk,
            ask: Some(alice_static.secret.clone()),
            pq: Some(kem),
            nsr_tags,
            nsr_tag_chain,
            session_installed: false,
            completed_at: None,
        },
    ))
}

/// Alice creates the ML-KEM-768 variant of the hybrid New Session
/// (`IKhfselg2`).
pub fn create_new_session_hfs768(
    bob_static: &[u8; 32],
    alice_static: &StaticKeypair,
    payload: &[u8],
) -> Result<(Vec<u8>, AliceHandshakeState)> {
    create_new_session_hfs(RatchetPqVariant::MlKem768, bob_static, alice_static, payload)
}

/// This struct holds Bob's view after parsing a New Session message, together
/// with the decoded fields and the state that the reply will need.
#[derive(Clone)]
pub struct ParsedNewSession {
    /// This stores Alice's ephemeral public key, decoded from its Elligator2
    /// encoding.
    pub aepk: [u8; 32],
    /// This stores Alice's static key when the session is bound and the flags
    /// section is non-zero; otherwise it is `None`.
    pub apk: Option<[u8; 32]>,
    /// This holds the decrypted payload, carrying the DateTime block, garlic
    /// cloves, and whatever else the sender placed there.
    pub payload: Vec<u8>,
    state: HandshakeState,
    /// When the New Session was hybrid, this stores Alice's ML-KEM variant and
    /// her encapsulation key.
    pq_ek: Option<(RatchetPqVariant, Vec<u8>)>,
}

impl ParsedNewSession {
    /// Returns the hybrid ML-KEM variant negotiated by this New Session, if it had
    /// one.
    pub fn pq_variant(&self) -> Option<RatchetPqVariant> {
        self.pq_ek.as_ref().map(|(v, _)| *v)
    }
}

/// Bob parses and authenticates a New Session message with his static key.
pub fn parse_new_session(bob_static: &StaticSecret, msg: &[u8]) -> Result<ParsedNewSession> {
    if msg.len() < NS_MIN_LEN {
        return Err(anyhow!("new session message too short: {}", msg.len()));
    }
    let mut aepk_enc = [0u8; 32];
    aepk_enc.copy_from_slice(&msg[..32]);
    let aepk = elligator::decode(&aepk_enc).ok_or_else(|| anyhow!("cannot decode elligator"))?;
    let bob_pub = PublicKey::from(bob_static).to_bytes();
    let mut es = dh_checked(bob_static, &PublicKey::from(aepk))?;
    let res = parse_new_session_with_es(bob_static, &bob_pub, aepk, &es, msg);
    es.zeroize();
    res
}

fn parse_new_session_with_es(
    bob_static: &StaticSecret,
    bob_pub: &[u8; 32],
    aepk: [u8; 32],
    es: &[u8; 32],
    msg: &[u8],
) -> Result<ParsedNewSession> {
    let mut state = init_noise_ik_state(bob_pub);
    state.mix_hash(&aepk);
    state.mix_key(es);

    // The flags and static key section is opened with the `es` key.
    let fs_ct = &msg[32..80];
    let fs = state.decrypt(fs_ct)?;
    state.mix_hash(fs_ct);

    // Only a bound session, whose static key is non-zero, performs the `ss`
    // Diffie-Hellman step here.
    let mut apk = [0u8; 32];
    apk.copy_from_slice(&fs);
    let has_static = apk != [0u8; 32];
    if has_static {
        mix_key_dh(&mut state, bob_static, &PublicKey::from(apk))?;
    }

    // The payload section is authenticated with the current key, after which a
    // bound session folds its ciphertext into the hash.
    let payload_ct = &msg[80..];
    if payload_ct.len() < 16 {
        return Err(anyhow!("new session payload section too short"));
    }
    let payload = state.decrypt(payload_ct)?;
    if has_static {
        state.mix_hash(payload_ct);
    }

    Ok(ParsedNewSession {
        aepk,
        apk: if has_static { Some(apk) } else { None },
        payload,
        state,
        pq_ek: None,
    })
}

/// Bob parses a New Session, accepting the classical `IKelg2+hs2` form and
/// all Proposal 169 ML-KEM hybrid forms (`IKhfselg2` with 512, 768, or
/// 1024).
///
/// Elligator2 is decoded and the `es` X25519 Diffie-Hellman secret computed
/// once, after which each hybrid variant whose minimum length fits the
/// message is tried in the order 768, 512, 1024; only then does the parser
/// fall back to the classical form.
pub fn parse_new_session_auto(bob_static: &StaticSecret, msg: &[u8]) -> Result<ParsedNewSession> {
    if msg.len() < NS_MIN_LEN {
        return Err(anyhow!("new session message too short: {}", msg.len()));
    }
    let mut aepk_enc = [0u8; 32];
    aepk_enc.copy_from_slice(&msg[..32]);
    let aepk = elligator::decode(&aepk_enc).ok_or_else(|| anyhow!("cannot decode elligator"))?;
    let bob_pub = PublicKey::from(bob_static).to_bytes();
    let mut es = dh_checked(bob_static, &PublicKey::from(aepk))?;

    for variant in [
        RatchetPqVariant::MlKem768,
        RatchetPqVariant::MlKem512,
        RatchetPqVariant::MlKem1024,
    ] {
        if msg.len() >= variant.ns_min_len() {
            if let Ok(parsed) =
                parse_new_session_hfs_with_es(variant, bob_static, &bob_pub, aepk, &es, msg)
            {
                es.zeroize();
                return Ok(parsed);
            }
        }
    }

    let res = parse_new_session_with_es(bob_static, &bob_pub, aepk, &es, msg);
    es.zeroize();
    res
}

/// Bob parses and authenticates a **hybrid** New Session (`IKhfselg2`) for the
/// specified Proposal 169 ML-KEM variant among 512, 768, and 1024.
pub fn parse_new_session_hfs(
    variant: RatchetPqVariant,
    bob_static: &StaticSecret,
    msg: &[u8],
) -> Result<ParsedNewSession> {
    if msg.len() < variant.ns_min_len() {
        return Err(anyhow!(
            "hybrid new session message too short: {}",
            msg.len()
        ));
    }
    let mut aepk_enc = [0u8; 32];
    aepk_enc.copy_from_slice(&msg[..32]);
    let aepk = elligator::decode(&aepk_enc).ok_or_else(|| anyhow!("cannot decode elligator"))?;
    let bob_pub = PublicKey::from(bob_static).to_bytes();
    let mut es = dh_checked(bob_static, &PublicKey::from(aepk))?;
    let res = parse_new_session_hfs_with_es(variant, bob_static, &bob_pub, aepk, &es, msg);
    es.zeroize();
    res
}

fn parse_new_session_hfs_with_es(
    variant: RatchetPqVariant,
    bob_static: &StaticSecret,
    bob_pub: &[u8; 32],
    aepk: [u8; 32],
    es: &[u8; 32],
    msg: &[u8],
) -> Result<ParsedNewSession> {
    if msg.len() < variant.ns_min_len() {
        return Err(anyhow!(
            "hybrid new session message too short: {}",
            msg.len()
        ));
    }

    let mut state = init_noise_hfs_state(variant, bob_pub);
    state.mix_hash(&aepk);
    state.mix_key(es);

    // The `e1` section carries Alice's ML-KEM encapsulation key, encrypted and
    // decrypted with `DecryptAndHash`.
    let ek_size = variant.ek_size();
    let ek_start = 32;
    let ek_end = ek_start + ek_size + 16;
    let ek_ct = &msg[ek_start..ek_end];
    let ek = state.decrypt(ek_ct)?;
    if ek.len() != ek_size {
        return Err(anyhow!("bad ML-KEM EK section length: {}", ek.len()));
    }
    state.mix_hash(ek_ct);

    // The static key section `s` is opened next.
    let fs_ct = &msg[ek_end..ek_end + 48];
    let fs = state.decrypt(fs_ct)?;
    state.mix_hash(fs_ct);

    // Because a hybrid session is always bound, the `ss` step follows, and a zero
    // static key is refused outright.
    let mut apk = [0u8; 32];
    apk.copy_from_slice(&fs);
    if apk == [0u8; 32] {
        return Err(anyhow!("hybrid new session without a static key"));
    }
    mix_key_dh(&mut state, bob_static, &PublicKey::from(apk))?;

    // The payload section is decrypted last, with its ciphertext mixed into the
    // hash once it has been authenticated.
    let payload_ct = &msg[ek_end + 48..];
    if payload_ct.len() < 16 {
        return Err(anyhow!("new session payload section too short"));
    }
    let payload = state.decrypt(payload_ct)?;
    state.mix_hash(payload_ct);

    Ok(ParsedNewSession {
        aepk,
        apk: Some(apk),
        payload,
        state,
        pq_ek: Some((variant, ek)),
    })
}

/// Bob parses and authenticates the ML-KEM-768 variant of a **hybrid** New
/// Session (`IKhfselg2`).
pub fn parse_new_session_hfs768(bob_static: &StaticSecret, msg: &[u8]) -> Result<ParsedNewSession> {
    parse_new_session_hfs(RatchetPqVariant::MlKem768, bob_static, msg)
}

/// This struct holds Bob's New Session Reply together with the initial
/// Existing Session ratchets that the reply establishes.
pub struct NewSessionReply {
    /// This is the wire message, `72 + payload.len()` bytes in the classical
    /// form and longer when a hybrid ciphertext section is present.
    pub message: Vec<u8>,
    /// This holds Bob's outbound ratchets toward Alice, derived from `k_ba`.
    pub send: DhRatchets,
    /// This holds Bob's inbound ratchets from Alice, derived from `k_ab`.
    pub recv: DhRatchets,
}

/// Bob builds a New Session Reply for a parsed New Session. A bound session
/// is required, meaning Alice's static key is present, because otherwise
/// there is nowhere to send the reply tags; when the New Session was hybrid,
/// this dispatches to the `IKhfselg2` form.
///
/// It is a one-shot convenience wrapper around [`NsrResender`]; a caller that
/// must be able to *retransmit* the reply, as the session managers do, keeps
/// the resender instead.
pub fn create_new_session_reply(ns: &ParsedNewSession, payload: &[u8]) -> Result<NewSessionReply> {
    NsrResender::new(ns)?.next_message(payload)
}

/// This struct is Bob's builder for a New Session Reply and its
/// retransmissions.
///
/// The `new` constructor fixes Bob's ephemeral keys; the first call to
/// [`Self::next_message`] yields the regular NSR, and every later call
/// re-emits it under the **next** tag of the reply tag set, with the hybrid
/// encapsulation held fixed as the `ct` field describes. Alice accepts these
/// later replies as out-of-order NSRs, so a lost reply no longer leaves the
/// peer in darkness until the 120-second restart timeout. The caller drops
/// the resender once Alice's first message arrives.
pub struct NsrResender {
    ns: ParsedNewSession,
    besk: StaticSecret,
    bepk_encoded: [u8; 32],
    tagset: DhRatchets,
    /// For a hybrid handshake only, this stores the first ML-KEM encapsulation,
    /// its ciphertext and shared secret, reused for every retransmission.
    ///
    /// A fresh encapsulation per retransmission, as the reference behaviour once
    /// did, mixes a different secret into the handshake and therefore derives
    /// **different session keys**. Bob's session is built from the first reply,
    /// so if Alice accepts a later one, which the reply-tag chain look-ahead
    /// makes possible and which happens whenever the first reply is lost, the
    /// two sides hold different keys and every Existing Session message fails
    /// with `chachapoly decrypt failed`; a live run once showed the handshake
    /// classified, no Existing Session messages arriving, and the echo stalled.
    /// Reusing the ciphertext keeps one handshake tied to one session.
    ct: Option<(Vec<u8>, [u8; 32])>,
}

impl Drop for NsrResender {
    /// Wipes the ML-KEM shared secret kept for retransmissions, fulfilling the part
    /// of that belongs to this value; the chain keys of `tagset` are wiped by their
    /// own `Drop`, and the reply tag set's pre-master was already wiped when it was
    /// derived.
    fn drop(&mut self) {
        if let Some((_, secret)) = self.ct.as_mut() {
            secret.zeroize();
        }
    }
}

impl NsrResender {
    pub fn new(ns: &ParsedNewSession) -> Result<Self> {
        if ns.apk.is_none() {
            return Err(anyhow!("cannot reply to an unbound new session"));
        }
        // Bob's ephemeral keypair is generated and its public key encoded with
        // Elligator2 for the reply.
        let (besk, bepk_encoded) = elligator::generate_keypair_elg2()?;
        // The reply tag set is opened as
        // tagsetKey = HKDF(ck, ZEROLEN, "SessionReplyTags") and then
        // tagset_nsr = DH_INITIALIZE(ck, tagsetKey).
        let mut tagset_key = [0u8; 32];
        hkdf_out(&ns.state.ck, &[], b"SessionReplyTags", &mut tagset_key);
        let tagset = dh_initialize(&ns.state.ck, &tagset_key);
        tagset_key.zeroize();
        Ok(Self {
            ns: ns.clone(),
            besk,
            bepk_encoded,
            tagset,
            ct: None,
        })
    }

    /// Builds the next NSR, carrying the next reply tag of the chain.
    pub fn next_message(&mut self, payload: &[u8]) -> Result<NewSessionReply> {
        let ns = &self.ns;
        let apk = ns
            .apk
            .ok_or_else(|| anyhow!("cannot reply to an unbound new session"))?;
        let (tag, _n) = self.tagset.tag_chain.next_tag()?;
        let bepk = PublicKey::from(&self.besk).to_bytes();

        let mut state = ns.state.clone();
        state.mix_hash(&tag); // The reply tag enters the hash first: h = SHA256(h || tag), which is the hs2 extension.
        state.mix_hash(&bepk); // Bob's ephemeral public key is then folded in: h = SHA256(h || bepk).

        // The `ee` step mixes the secret shared by the two ephemeral keys.
        mix_key_dh(&mut state, &self.besk, &PublicKey::from(ns.aepk))?;

        // In the hybrid (`IKhfselg2`) handshake, encapsulation happens once against
        // Alice's encapsulation key and the same ciphertext is reused, re-encrypted
        // under this message's hash, for every retransmission; all replies then
        // derive the same session keys, as the `ct` field explains.
        let ct_section = if let Some((variant, ek)) = &ns.pq_ek {
            let (ct, mut ss) = match &self.ct {
                Some((ct, ss)) => (ct.clone(), *ss),
                None => {
                    let (ct, ss) = mlkem_encapsulate(*variant, ek)?;
                    self.ct = Some((ct.clone(), ss));
                    (ct, ss)
                }
            };
            let ct_ct = state.encrypt(&ct)?;
            state.mix_hash(&ct_ct);
            state.mix_key(&ss);
            ss.zeroize();
            Some(ct_ct)
        } else {
            None
        };

        // The `se` step mixes the secret shared by Bob's ephemeral key and Alice's
        // static key.
        mix_key_dh(&mut state, &self.besk, &PublicKey::from(apk))?;

        // The key section seals an empty plaintext under nonce 0, serving as the
        // handshake's confirmation that the keys agree.
        let key_section = state.encrypt(&[])?;
        state.mix_hash(&key_section);

        // `Split()` expands HKDF(ck, ZEROLEN, "", 64) into the two halves that seed
        // the first Existing Session ratchets.
        let mut kd = [0u8; 64];
        hkdf_out(&state.ck, &[], b"", &mut kd);
        let k_ab: &[u8; 32] = kd[..32].try_into().expect("split left");
        let k_ba: &[u8; 32] = kd[32..].try_into().expect("split right");
        let recv = dh_initialize(&state.ck, k_ab); // This half seeds the Alice-to-Bob direction.
        let send = dh_initialize(&state.ck, k_ba); // This half seeds the Bob-to-Alice direction.

        // The NSR payload is sealed with
        // k = HKDF(k_ba, ZEROLEN, "AttachPayloadKDF", 32), nonce 0, and associated
        // data h.
        let mut payload_key = [0u8; 32];
        hkdf_out(k_ba, &[], b"AttachPayloadKDF", &mut payload_key);
        let payload_ct = aead_encrypt(&payload_key, [0u8; 12], &state.h, payload)?;
        payload_key.zeroize();
        kd.zeroize();

        let cap = ns
            .pq_variant()
            .map_or(NSR_MIN_LEN, RatchetPqVariant::nsr_min_len)
            + payload.len();
        let mut message = Vec::with_capacity(cap);
        message.extend_from_slice(&tag);
        message.extend_from_slice(&self.bepk_encoded);
        if let Some(ct) = &ct_section {
            message.extend_from_slice(ct);
        }
        message.extend_from_slice(&key_section);
        message.extend_from_slice(&payload_ct);

        Ok(NewSessionReply {
            message,
            send,
            recv,
        })
    }
}

/// This struct holds the ratchets established by a New Session Reply, seen
/// from Alice's side.
pub struct EstablishedRatchets {
    /// This holds Alice's outbound ratchets toward Bob, derived from `k_ab`.
    pub send: DhRatchets,
    /// This holds Alice's inbound ratchets from Bob, derived from `k_ba`.
    pub recv: DhRatchets,
}

/// Alice processes a New Session Reply. The reply tag, which is single use, is
/// consumed, and the decrypted payload is returned together with the
/// established ratchets.
///
/// The cryptographic check runs first against the immutable handshake state,
/// and the tag is removed only after that check succeeds, so a tampered reply
/// that happens to carry a valid tag cannot burn that tag or any other tag of
/// the generation.
pub fn handle_new_session_reply(
    alice: &mut AliceHandshakeState,
    msg: &[u8],
) -> Result<(Vec<u8>, EstablishedRatchets)> {
    if msg.len() < NSR_MIN_LEN {
        return Err(anyhow!("new session reply too short: {}", msg.len()));
    }
    let mut tag = [0u8; 8];
    tag.copy_from_slice(&msg[..8]);
    if !alice.nsr_tags.contains_key(&tag) {
        return Err(anyhow!("unknown NSR tag"));
    }
    let (payload, est) = verify_new_session_reply(alice, msg)?;
    alice.nsr_tags.remove(&tag);
    Ok((payload, est))
}

/// Verifies an NSR against an immutable handshake state without consuming its
/// tag. The caller must already have established ownership of the tag, either
/// through exact registration or through a committed chain advance.
pub(crate) fn verify_new_session_reply(
    alice: &AliceHandshakeState,
    msg: &[u8],
) -> Result<(Vec<u8>, EstablishedRatchets)> {
    if alice.pq.is_some() {
        verify_new_session_reply_hfs(alice, msg)
    } else {
        verify_new_session_reply_classical(alice, msg)
    }
}

fn verify_new_session_reply_classical(
    alice: &AliceHandshakeState,
    msg: &[u8],
) -> Result<(Vec<u8>, EstablishedRatchets)> {
    if msg.len() < NSR_MIN_LEN {
        return Err(anyhow!("new session reply too short: {}", msg.len()));
    }
    let ask = alice
        .ask
        .clone()
        .ok_or_else(|| anyhow!("no NSR tags for an unbound session"))?;

    let mut tag = [0u8; 8];
    tag.copy_from_slice(&msg[..8]);

    let mut bepk_enc = [0u8; 32];
    bepk_enc.copy_from_slice(&msg[8..40]);
    let bepk = elligator::decode(&bepk_enc).ok_or_else(|| anyhow!("cannot decode elligator"))?;

    let mut state = alice.state.clone();
    state.mix_hash(&tag);
    state.mix_hash(&bepk);

    // The `ee` Diffie-Hellman step comes first, followed by `se`.
    mix_key_dh(&mut state, &alice.aesk, &PublicKey::from(bepk))?;
    mix_key_dh(&mut state, &ask, &PublicKey::from(bepk))?;

    // The key section is decrypted to verify its empty plaintext, confirming that
    // both sides hold the same keys.
    let key_section = &msg[40..56];
    state.decrypt(key_section)?;
    state.mix_hash(key_section);

    // `Split()` derives the two halves of the split key with
    // HKDF(ck, ZEROLEN, "", 64).
    let mut kd = [0u8; 64];
    hkdf_out(&state.ck, &[], b"", &mut kd);
    let k_ab: &[u8; 32] = kd[..32].try_into().expect("split left");
    let k_ba: &[u8; 32] = kd[32..].try_into().expect("split right");
    let send = dh_initialize(&state.ck, k_ab); // This half seeds Alice's outbound direction toward Bob.
    let recv = dh_initialize(&state.ck, k_ba); // This half seeds Alice's inbound direction from Bob.

    // The payload is decrypted under the `AttachPayloadKDF` key with nonce 0 and
    // associated data h.
    let mut payload_key = [0u8; 32];
    hkdf_out(k_ba, &[], b"AttachPayloadKDF", &mut payload_key);
    let payload_ct = &msg[56..];
    let payload = aead_decrypt(&payload_key, [0u8; 12], &state.h, payload_ct)?;
    payload_key.zeroize();
    kd.zeroize();

    Ok((payload, EstablishedRatchets { send, recv }))
}

/// Alice processes a **hybrid** New Session Reply for any Proposal 169 variant
/// among 512, 768, and 1024, decapsulating the ML-KEM ciphertext carried
/// between the `ee` and `se` sections.
fn verify_new_session_reply_hfs(
    alice: &AliceHandshakeState,
    msg: &[u8],
) -> Result<(Vec<u8>, EstablishedRatchets)> {
    let ask = alice
        .ask
        .clone()
        .ok_or_else(|| anyhow!("no NSR tags for an unbound session"))?;
    let kem = alice
        .pq
        .as_ref()
        .ok_or_else(|| anyhow!("no ML-KEM state for a classical session"))?;
    let variant = kem.variant();
    if msg.len() < variant.nsr_min_len() {
        return Err(anyhow!("new session reply too short: {}", msg.len()));
    }

    let mut tag = [0u8; 8];
    tag.copy_from_slice(&msg[..8]);

    let mut bepk_enc = [0u8; 32];
    bepk_enc.copy_from_slice(&msg[8..40]);
    let bepk = elligator::decode(&bepk_enc).ok_or_else(|| anyhow!("cannot decode elligator"))?;

    let mut state = alice.state.clone();
    state.mix_hash(&tag);
    state.mix_hash(&bepk);

    // The `ee` step mixes the secret shared by Alice's ephemeral key and Bob's
    // ephemeral key.
    mix_key_dh(&mut state, &alice.aesk, &PublicKey::from(bepk))?;

    // The `ekem1` section carries Bob's ML-KEM ciphertext; it is decrypted and
    // checked for length, and the secret recovered from it is mixed into the
    // chaining key.
    let ct_size = variant.ct_size();
    let key_start = 40 + ct_size + 16;
    let ct_ct = &msg[40..key_start];
    let ct = state.decrypt(ct_ct)?;
    if ct.len() != ct_size {
        return Err(anyhow!("bad ML-KEM CT section length: {}", ct.len()));
    }
    state.mix_hash(ct_ct);
    let mut ss = kem.decapsulate(&ct)?;
    state.mix_key(&ss);
    ss.zeroize();

    // The `se` step follows, mixing the secret between Alice's static key and
    // Bob's ephemeral key.
    mix_key_dh(&mut state, &ask, &PublicKey::from(bepk))?;

    // Decrypting the key section verifies its zero-length plaintext and confirms
    // that the handshake keys agree.
    let key_section = &msg[key_start..key_start + 16];
    state.decrypt(key_section)?;
    state.mix_hash(key_section);

    // `Split()` produces the initial Existing Session key material through
    // HKDF(ck, ZEROLEN, "", 64).
    let mut kd = [0u8; 64];
    hkdf_out(&state.ck, &[], b"", &mut kd);
    let k_ab: &[u8; 32] = kd[..32].try_into().expect("split left");
    let k_ba: &[u8; 32] = kd[32..].try_into().expect("split right");
    let send = dh_initialize(&state.ck, k_ab); // Alice's outbound ratchets toward Bob are seeded from this half.
    let recv = dh_initialize(&state.ck, k_ba); // Alice's inbound ratchets from Bob are seeded from this half.

    // The payload is opened with the `AttachPayloadKDF` key, nonce 0, and
    // associated data h.
    let mut payload_key = [0u8; 32];
    hkdf_out(k_ba, &[], b"AttachPayloadKDF", &mut payload_key);
    let payload_ct = &msg[key_start + 16..];
    let payload = aead_decrypt(&payload_key, [0u8; 12], &state.h, payload_ct)?;
    payload_key.zeroize();
    kd.zeroize();

    Ok((payload, EstablishedRatchets { send, recv }))
}

#[cfg(test)]
mod tests;
