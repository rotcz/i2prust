//! This module holds the ECIES-X25519-AEAD-Ratchet core: session tags, key
//! ratchets, and Existing Session messages, as described by the I2P
//! end-to-end specification.
//!
//! It opens the client cryptography stack, holding the
//! deterministic machinery that all three message kinds share, and it follows
//! <https://i2p.net/en/docs/specs/ecies/> in every detail:
//!
//! - `DH_INITIALIZE(rootKey, k)` draws from a DH ratchet step the next root
//!   key, a tag chain, and a symmetric-key chain, passing through
//!   `KDFDHRatchetStep` and then `TagAndKeyGenKeys`;
//! - the session-tag ratchet (`STInitialization` followed by
//!   `SessionTagKeyGen`) and the symmetric-key ratchet (`SymmetricRatchet`)
//!   supply the one-time tags and per-message keys;
//! - an Existing Session message travels as `[tag:8][ChaChaPoly(payload,
//!   ad=tag)]`, with the nonce written as `[0u8;4] || LE64(n)`.
//!
//! Still waiting in later slices are the New Session and New Session Reply
//! Noise `IKelg2` handshake with its KDFs, the NextKey DH-ratchet block
//! exchange, and the integration of garlic and payload blocks; Elligator2
//! key encoding already lives in [`crate::elligator`].
//!
//! Only the ratchet layer is defined here, and it keeps no silent
//! fallbacks: an unknown tag, an exhausted tag set, or a failed AEAD check
//! is always returned as an error.

use anyhow::{anyhow, Result};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use hkdf::Hkdf;
use sha2::Sha256;
use std::collections::{BTreeMap, HashMap};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// The largest index a tag set may reach: the set holds `MAX_TAG_INDEX + 1`
/// tags in all, and the protocol asks for a DH ratchet before that last
/// index is passed, so the chain never has to invent a tag beyond its end.
pub const MAX_TAG_INDEX: u32 = 65535;
/// On the wire, a session tag occupies eight bytes.
pub const SESSION_TAG_LEN: usize = 8;
/// Each symmetric session key is a full 32 bytes in length.
pub const SESSION_KEY_LEN: usize = 32;
/// The highest `key_id` a NextKey block may carry: the specification permits
/// `0..=32767`, a ceiling that leaves `2 * key_id + 1` within the 16-bit tag set
/// identifier.
pub const MAX_NEXT_KEY_ID: u16 = 32767;

/// The farthest an inbound tag set will look ahead of its highest
/// authenticated index: at most this many unconsumed tags wait in front of
/// that point, which bounds both the work of refilling the window and the
/// memory held by the tags and keys that stand there.
///
/// A window may grow to 320 tags, and a tag set born from a DH ratchet
/// begins at that full size, since a rekey is precisely the moment when a
/// burst of messages is most likely to be lost and the receiver most needs
/// the room to gather them.
const MAX_LOOKAHEAD: usize = 320;
/// The look-ahead of the first tag set, at index 0, before any message has
/// been authenticated. This implementation opens with 32 tags and lets the
/// window grow from there.
pub const RECV_LOOKAHEAD_BASE: usize = 32;
/// A tag set created by a DH ratchet opens with this look-ahead, the full
/// `MAX_LOOKAHEAD` width, so a fresh rekey can absorb a burst of messages.
pub const RECV_LOOKAHEAD_AFTER_RATCHET: usize = MAX_LOOKAHEAD;
/// This constant fixes how many tags and derived keys remain behind the
/// highest authenticated index; a message that arrives late or out of order
/// within this span can still find its key and decrypt, while the past
/// beyond it is allowed to fade from memory.
const MAX_TAGS_BEHIND: usize = 160;
/// This ceiling bounds one inbound set's tag window and cached-key map:
/// `MAX_TAGS_BEHIND` entries may wait behind the head, `MAX_LOOKAHEAD` ahead
/// of it, and the head index itself.
const MAX_WINDOW_TAGS: usize = MAX_TAGS_BEHIND + MAX_LOOKAHEAD + 1;

/// Computes HKDF-SHA256 with its salt, input keying material, and info kept
/// separate, matching the specification's `HKDF(salt, ikm, info, n)`
/// construction.
pub(crate) fn hkdf_out(salt: &[u8], ikm: &[u8], info: &[u8], out: &mut [u8]) {
    let hk = Hkdf::<Sha256>::new(Some(salt), ikm);
    hk.expand(info, out).expect("hkdf expand");
}

fn ratchet_step(chain_key: &[u8; 32], constant: &[u8], info: &[u8]) -> ([u8; 32], [u8; 32]) {
    // The expansion fills 64 bytes: the first 32 become the next chain key,
    // and the remaining 32 are the fresh tag or key material for this step.
    let mut kd = [0u8; 64];
    hkdf_out(chain_key, constant, info, &mut kd);
    let mut next = [0u8; 32];
    next.copy_from_slice(&kd[..32]);
    let mut material = [0u8; 32];
    material.copy_from_slice(&kd[32..]);
    kd.zeroize();
    (next, material)
}

/// The session-tag ratchet (`RATCHET_TAG`), whose only task is to produce
/// the one-time eight-byte tags as the chain advances.
///
/// Because the chain key is the whole secret of those tags, it is wiped when the
/// value is dropped.
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct TagChain {
    chain_key: [u8; 32],
    constant: [u8; 32],
    next_index: u32,
}

impl TagChain {
    /// Opens the tag chain from the tag chain key, the `ck` output of
    /// `DH_INITIALIZE`, with `STInitialization` yielding its first chain key and
    /// constant.
    pub fn new(chain_key: [u8; 32]) -> Self {
        let mut kd = [0u8; 64];
        hkdf_out(&chain_key, &[], b"STInitialization", &mut kd);
        let mut ck = [0u8; 32];
        ck.copy_from_slice(&kd[..32]);
        let mut constant = [0u8; 32];
        constant.copy_from_slice(&kd[32..]);
        kd.zeroize();
        Self {
            chain_key: ck,
            constant,
            next_index: 0,
        }
    }

    /// Performs one `RATCHET_TAG()` step, returning the new tag together with
    /// its index `n` and leaving the chain advanced for the next call.
    pub fn next_tag(&mut self) -> Result<([u8; 8], u32)> {
        if self.next_index > MAX_TAG_INDEX {
            return Err(anyhow!("session tag set exhausted (DH ratchet required)"));
        }
        let (next, material) = ratchet_step(&self.chain_key, &self.constant, b"SessionTagKeyGen");
        self.chain_key = next;
        let mut tag = [0u8; SESSION_TAG_LEN];
        tag.copy_from_slice(&material[..SESSION_TAG_LEN]);
        let n = self.next_index;
        self.next_index += 1;
        Ok((tag, n))
    }

    /// Reports the index that the next tag produced by this chain will bear.
    pub fn next_index(&self) -> u32 {
        self.next_index
    }
}

/// The symmetric-key ratchet (`RATCHET_KEY`), which draws one 32-byte key
/// for each message from a chain that never looks back.
///
/// The chain key is wiped on drop, so the sequence of future keys does not outlive
/// the value that owns it.
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct KeyChain {
    chain_key: [u8; 32],
    next_index: u32,
}

impl KeyChain {
    /// Opens the symmetric-key chain from the chain key `ck` produced by
    /// `DH_INITIALIZE`, holding it ready for the first `RATCHET_KEY` step.
    pub fn new(chain_key: [u8; 32]) -> Self {
        Self {
            chain_key,
            next_index: 0,
        }
    }

    /// Performs one `RATCHET_KEY()` step, returning the 32-byte key and its
    /// index `n` while advancing the chain to the next position.
    pub fn next_key(&mut self) -> Result<([u8; 32], u32)> {
        if self.next_index > MAX_TAG_INDEX {
            return Err(anyhow!("symmetric key chain exhausted"));
        }
        let (next, material) = ratchet_step(&self.chain_key, &[], b"SymmetricRatchet");
        self.chain_key = next;
        let n = self.next_index;
        self.next_index += 1;
        Ok((material, n))
    }
}

/// This structure holds the outputs of `DH_INITIALIZE(rootKey, k)`: the next
/// root key and the two chain keys, for tags and for symmetric keys, that
/// serve one direction of a DH ratchet step.
///
/// Every field is key material, so the whole set is wiped on drop.
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct DhRatchets {
    /// This `nextRootKey` becomes the root key of the next `DH_INITIALIZE` step
    /// in the same direction.
    pub next_root_key: [u8; 32],
    /// This is the tag chain key that `TagChain::new` expects as its seed.
    pub tag_ck: [u8; 32],
    /// This is the symmetric chain key that `KeyChain::new` takes as its opening
    /// state.
    pub key_ck: [u8; 32],
    /// This is a fresh `TagChain`, already initialized from `tag_ck` and ready to
    /// issue the first tag of the set.
    pub tag_chain: TagChain,
    /// This is a fresh `KeyChain`, already initialized from `key_ck` and ready to
    /// issue the first message key of the set.
    pub key_chain: KeyChain,
}

impl DhRatchets {
    /// Creates the outbound session for this direction, the sender's side of the
    /// ratchet, from the two chain keys.
    pub fn outbound(&self) -> OutboundSession {
        OutboundSession::new(self.tag_ck, self.key_ck)
    }

    /// Creates the inbound session for this direction, the receiver's side of the
    /// ratchet, starting with the requested look-ahead.
    pub fn inbound(&self, lookahead: usize) -> InboundSession {
        InboundSession::new(self.tag_ck, self.key_ck, lookahead)
    }
}

/// Performs `DH_INITIALIZE(rootKey, k)`, running `KDFDHRatchetStep` first and
/// then `TagAndKeyGenKeys` to split the result into the next root key and the
/// two chain keys.
pub fn dh_initialize(root_key: &[u8; 32], k: &[u8; 32]) -> DhRatchets {
    let mut kd = [0u8; 64];
    hkdf_out(root_key, k, b"KDFDHRatchetStep", &mut kd);
    let mut next_root_key = [0u8; 32];
    next_root_key.copy_from_slice(&kd[..32]);

    let mut kd2 = [0u8; 64];
    hkdf_out(&kd[32..], &[], b"TagAndKeyGenKeys", &mut kd2);
    kd.zeroize();
    let mut tag_ck = [0u8; 32];
    tag_ck.copy_from_slice(&kd2[..32]);
    let mut key_ck = [0u8; 32];
    key_ck.copy_from_slice(&kd2[32..]);
    kd2.zeroize();

    DhRatchets {
        next_root_key,
        tag_ck,
        key_ck,
        tag_chain: TagChain::new(tag_ck),
        key_chain: KeyChain::new(key_ck),
    }
}

/// This computes the `DH_RATCHET` key derivation of spec section 4a: first
/// `tagsetKey = HKDF(sharedSecret, ZEROLEN, "XDHRatchetTagSet", 32)`, then
/// `newTagSet = DH_INITIALIZE(rootKey, tagsetKey)`, where `rootKey` is the
/// `nextRootKey` left by the previous tag set in that direction.
pub fn dh_ratchet(root_key: &[u8; 32], shared_secret: &[u8; 32]) -> DhRatchets {
    let mut tagset_key = [0u8; 32];
    hkdf_out(shared_secret, &[], b"XDHRatchetTagSet", &mut tagset_key);
    let ratchets = dh_initialize(root_key, &tagset_key);
    tagset_key.zeroize();
    ratchets
}

/// Computes the receive-side tag set identifier for an incoming forward key:
/// `2 * keyID + 1` when the receiver must generate a fresh key pair, and
/// `2 * keyID` when the existing key is reused. Here `keyID` is the sender key
/// identifier carried by the NextKey block, and `keyID = 0` with reuse never
/// occurs in a valid flow.
///
/// A value beyond the specified range yields `None` rather than being silently
/// truncated: the specification bounds `keyID` to `0..=32767`, so anything larger
/// is a protocol violation.
pub fn receive_tag_set_id(key_id: u16, new_key: bool) -> Option<u16> {
    let doubled = key_id.checked_mul(2)?;
    if new_key {
        doubled.checked_add(1)
    } else {
        Some(doubled)
    }
}

/// Computes the send-side tag set identifier after a reverse key arrives:
/// `1 + ourKeyID + theirKeyID`. Together with the receive-side table this realizes
/// the specification's `tagset = 1 + sender + receiver` rule, and it returns `None`
/// when the sum no longer fits in `u16`, the overflow guard noted.
pub fn send_tag_set_id(our_key_id: u16, their_key_id: u16) -> Option<u16> {
    our_key_id
        .checked_add(their_key_id)?
        .checked_add(1)
}

/// This structure keeps the sender-side bookkeeping for a DH ratchet: the
/// key identifier currently in force, whether that key was freshly
/// generated, and whether the state has been used at all.
#[derive(Clone, Debug)]
pub struct SendRatchet {
    /// This holds the current send key identifier, always within `0..=32767`.
    pub key_id: u16,
    /// This records whether the current key was freshly generated for the
    /// present tag set rather than carried over from the one before it.
    pub new_key: bool,
    used: bool,
}

impl Default for SendRatchet {
    fn default() -> Self {
        Self::new()
    }
}

impl SendRatchet {
    pub fn new() -> Self {
        Self {
            key_id: 0,
            new_key: true,
            used: false,
        }
    }

    /// Advances the state for the next NextKey transmission, returning `true`
    /// when a fresh X25519 key pair must be generated and `false` when the current
    /// key is reused; the first call after creation keeps key identifier 0.
    pub fn prepare_next(&mut self) -> bool {
        if self.used {
            if !self.new_key || self.key_id == 0 {
                // The specification allows key identifiers in `0..=32767`, and with only a
                // pair spent per ratchet step the chain outlives any real session many
                // times over.
                self.key_id = self.key_id.saturating_add(1).min(MAX_NEXT_KEY_ID);
                self.new_key = true;
            } else {
                self.new_key = false;
            }
        }
        self.used = true;
        self.new_key
    }

    /// Decides whether an incoming reverse key identifier matches the current
    /// send key: when the key is being reused, or still lies at identifier 0, the
    /// incoming value must equal `key_id`; when a fresh key is in force at an
    /// identifier above 0, it must equal `key_id - 1`. The two cases guard the
    /// subtraction from underflow.
    pub fn matches_reverse(&self, key_id: u16) -> bool {
        ((!self.new_key || self.key_id == 0) && key_id == self.key_id)
            || (self.new_key && self.key_id > 0 && key_id == self.key_id - 1)
    }
}

/// This structure keeps the receiver-side bookkeeping for a DH ratchet: the
/// sender key identifier last accepted, whether a fresh key pair answered it,
/// and whether the state has yet been used.
#[derive(Clone, Debug)]
pub struct ReceiveRatchet {
    /// This holds the sender key identifier carried by the last accepted forward
    /// key.
    pub key_id: u16,
    /// This records whether the response to that forward key called for a fresh
    /// key pair.
    pub new_key: bool,
    used: bool,
}

impl Default for ReceiveRatchet {
    fn default() -> Self {
        Self::new()
    }
}

/// This enum names what happens when an incoming forward NextKey block is
/// applied to the receiver state, one of three quiet verdicts.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ForwardKeyOutcome {
    /// The DH ratchet advances with this receive tag set identifier.
    Applied(u16),
    /// The request is an exact duplicate of the last one, a retransmission that
    /// changes nothing.
    Duplicate,
    /// The key identifier lies outside the chain, whether replayed, skipped, or
    /// beyond range; the block is ignored and the session state remains
    /// untouched.
    Rejected,
}

impl ReceiveRatchet {
    pub fn new() -> Self {
        Self {
            key_id: 0,
            new_key: true,
            used: false,
        }
    }

    /// Applies an incoming forward NextKey, where `new_key` is the request-reverse
    /// flag and asks for a fresh key pair when true.
    ///
    /// A key identifier that is neither the current one on the chain nor the next
    /// is a protocol violation, accepting it would silently re-key the receive side
    /// to a tag set the peer never used. Such a block is therefore rejected without
    /// touching the session, because a retransmitted old NextKey block may still
    /// arrive legitimately after a newer one, and discarding the whole message that
    /// carried it would discard its payload as well.
    pub fn apply_forward(&mut self, key_id: u16, new_key: bool) -> ForwardKeyOutcome {
        if key_id > MAX_NEXT_KEY_ID {
            return ForwardKeyOutcome::Rejected;
        }
        if self.used && self.key_id == key_id && self.new_key == new_key {
            return ForwardKeyOutcome::Duplicate;
        }
        if self.used && (key_id < self.key_id || key_id > self.key_id.saturating_add(1)) {
            return ForwardKeyOutcome::Rejected;
        }
        match receive_tag_set_id(key_id, new_key) {
            Some(id) => {
                self.key_id = key_id;
                self.new_key = new_key;
                self.used = true;
                ForwardKeyOutcome::Applied(id)
            }
            None => ForwardKeyOutcome::Rejected,
        }
    }
}

/// Builds the AEAD nonce for an Existing Session message: four zero bytes
/// followed by `LE64(n)`, with `n <= 65535`, the same layout that the NTCP2
/// and SSU2 data phases use.
pub fn es_nonce(n: u32) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&(n as u64).to_le_bytes());
    nonce
}

/// The outbound ratchet state for one direction, which draws tags and keys in
/// lock-step from their two chains and seals Existing Session messages with
/// them.
#[derive(Clone, Debug)]
pub struct OutboundSession {
    tag_chain: TagChain,
    key_chain: KeyChain,
}

impl OutboundSession {
    pub fn new(tag_ck: [u8; 32], key_ck: [u8; 32]) -> Self {
        Self {
            tag_chain: TagChain::new(tag_ck),
            key_chain: KeyChain::new(key_ck),
        }
    }

    /// Takes the next `(tag, key, n)` triple, one `RATCHET_TAG` step and one
    /// `RATCHET_KEY` step moving in step so their indices agree.
    #[allow(clippy::should_implement_trait)] // This is a ratchet-schedule spelling rather than an iterator, so the usual naming lint is set aside here.
    pub fn next(&mut self) -> Result<([u8; 8], [u8; 32], u32)> {
        let (tag, n_tag) = self.tag_chain.next_tag()?;
        let (key, n_key) = self.key_chain.next_key()?;
        debug_assert_eq!(n_tag, n_key, "tag and key chains must stay in step");
        Ok((tag, key, n_tag))
    }

    /// Seals an Existing Session message as `[tag:8][ChaChaPoly(payload, ad = tag)]`,
    /// with the nonce drawn from the message's own index.
    pub fn encrypt_es(&mut self, payload: &[u8]) -> Result<Vec<u8>> {
        let (tag, mut key, n) = self.next()?;
        let cipher = ChaCha20Poly1305::new_from_slice(&key);
        key.zeroize();
        let cipher = cipher.map_err(|_| anyhow!("chachapoly init failed"))?;
        let ct = cipher
            .encrypt(
                &Nonce::from(es_nonce(n)),
                Payload {
                    msg: payload,
                    aad: &tag,
                },
            )
            .map_err(|_| anyhow!("chachapoly encrypt failed"))?;
        let mut out = Vec::with_capacity(SESSION_TAG_LEN + ct.len());
        out.extend_from_slice(&tag);
        out.extend_from_slice(&ct);
        Ok(out)
    }

    /// The index, or message number `n`, that the next encrypted message will
    /// carry.
    pub fn next_index(&self) -> u32 {
        self.tag_chain.next_index()
    }
}

/// This structure holds the inbound ratchet state for one direction: a
/// look-ahead window of unconsumed tags paired with monotonic derivation of
/// symmetric keys.
///
/// The window keeps four quiet invariants. It is anchored to the highest
/// successfully authenticated index (`highest_auth`) rather than to the number of
/// tags ever generated, so at most `lookahead` tags wait ahead of that point and
/// skipped tags behind it cannot starve future tags. At most `MAX_TAGS_BEHIND` tags
/// and keys are kept behind it, so a late message within that span still decrypts
/// while memory stays bounded. Forward tags beyond `MAX_LOOKAHEAD`, old tags and
/// keys beyond `MAX_TAGS_BEHIND`, and therefore the whole window, are bounded by
/// `MAX_WINDOW_TAGS`. Finally, generating a candidate tag or key has no side effect
/// until the AEAD check succeeds: a forged ciphertext never consumes a tag or
/// evicts a genuine key.
#[derive(Clone, Debug)]
pub struct InboundSession {
    tag_chain: TagChain,
    key_chain: KeyChain,
    /// The index of the next key that `key_chain` will produce. Because the key
    /// ratchet moves only forward, the cursor advances monotonically and is never
    /// restarted, so deriving the key for message `n` costs the gap to `n` rather
    /// than `n` steps; `key_at` once replayed the whole chain for every message.
    key_cursor: u32,
    /// This map holds keys for tag indices that have been derived but whose
    /// messages have not yet been authenticated, kept by index and bounded by the
    /// tag window, since a message can be decrypted only under a tag that is
    /// still unconsumed. A key is dropped only after a **successful** AEAD check
    /// or when it ages past `MAX_TAGS_BEHIND`; a forged ciphertext that happens
    /// to carry a valid tag must not be allowed to burn it.
    key_cache: BTreeMap<u32, [u8; SESSION_KEY_LEN]>,
    /// Maps each generated but unconsumed tag's index to the tag itself, ordered
    /// by index so that `pop_first` trims the oldest entry first.
    window: BTreeMap<u32, [u8; 8]>,
    /// This index is the inverse view of `window`, mapping each tag to its index,
    /// so that receiving is a single hash lookup rather than a scan through as many
    /// as [`MAX_WINDOW_TAGS`] entries; observes that `has_tag` is consulted for
    /// every known peer on every inbound Garlic message, an expense that a single
    /// lookup avoids.
    tag_index: HashMap<[u8; 8], u32>,
    /// This records the lowest index still held by `key_cache`; expiring keys below
    /// this floor is done with a `retain` only when the floor actually moves, not
    /// once per message, the saving recorded.
    trim_floor: u32,
    /// This stores the highest tag index whose AEAD check has succeeded; the
    /// window is measured from this value, which only ever advances and never
    /// looks back.
    highest_auth: Option<u32>,
    /// This counts the messages authenticated on this tag set, steering how
    /// quickly the window grows.
    recv_count: u32,
    /// This sets the target number of unconsumed tags that should wait ahead of
    /// `highest_auth`: the specification asks the receiver to generate at most
    /// `N` tags past the last good tag.
    lookahead: usize,
    /// This keeps the tag-window additions and removals not yet mirrored into the
    /// session manager's global tag index.
    tag_events: Vec<TagWindowEvent>,
}

/// This value describes a single change in a tag window, meant to be mirrored into
/// the session manager's global tag-to-owner index a tag remains routable exactly
/// for as long as its window keeps it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TagWindowEvent {
    /// The tag has been generated and may now be received.
    Added([u8; 8]),
    /// The tag has been consumed or trimmed away and must no longer be routed.
    Removed([u8; 8]),
}

impl Drop for InboundSession {
    /// Wipes the derived message keys still cached for unconsumed tags in the
    /// look-ahead window.
    fn drop(&mut self) {
        for key in self.key_cache.values_mut() {
            key.zeroize();
        }
    }
}

impl InboundSession {
    /// Builds an inbound session with `lookahead` clamped to `1..=MAX_LOOKAHEAD`.
    /// The first tag set opens modestly at [`RECV_LOOKAHEAD_BASE`] and grows with
    /// the number of authenticated messages, while a set created by a DH ratchet
    /// begins at the full [`RECV_LOOKAHEAD_AFTER_RATCHET`] width, the growth rule
    /// recorded.
    pub fn new(tag_ck: [u8; 32], key_ck: [u8; 32], lookahead: usize) -> Self {
        let mut s = Self {
            tag_chain: TagChain::new(tag_ck),
            key_chain: KeyChain::new(key_ck),
            key_cursor: 0,
            key_cache: BTreeMap::new(),
            window: BTreeMap::new(),
            tag_index: HashMap::new(),
            trim_floor: 0,
            highest_auth: None,
            recv_count: 0,
            lookahead: lookahead.clamp(1, MAX_LOOKAHEAD),
            tag_events: Vec::new(),
        };
        s.extend_window();
        s
    }

    /// Reports the current target size of the window, for tests and
    /// diagnostics.
    pub fn lookahead(&self) -> usize {
        self.lookahead
    }

    /// This returns the exclusive upper bound on the tags the window should
    /// contain: before the first authenticated message it starts from index 0,
    /// and afterward the frontier follows `highest_auth + 1 + lookahead`,
    /// independent of how many tags were ever generated.
    fn window_target(&self) -> u32 {
        match self.highest_auth {
            Some(n) => n
                .saturating_add(self.lookahead as u32)
                .saturating_add(1),
            None => self.lookahead as u32,
        }
    }

    fn extend_window(&mut self) {
        let target = self.window_target();
        while self.tag_chain.next_index() < target {
            match self.tag_chain.next_tag() {
                Ok((tag, n)) => {
                    self.tag_index.insert(tag, n);
                    self.window.insert(n, tag);
                    self.tag_events.push(TagWindowEvent::Added(tag));
                }
                Err(_) => break, // The tag set has reached its end, so a DH ratchet is now due.
            }
        }
        debug_assert!(self.window.len() <= MAX_WINDOW_TAGS);
    }

    /// Drops tags and derived keys that have fallen more than `MAX_TAGS_BEHIND`
    /// behind the highest authenticated index, wiping each key before removal; an
    /// exhausted set never reuses these indices.
    ///
    /// The `key_cache` sweep runs only when the floor moves: on a reordered or late
    /// message the floor stays where it was, and a sweep then would be pure
    /// overhead.
    fn trim_window(&mut self) {
        let Some(highest) = self.highest_auth else {
            return;
        };
        let floor = highest.saturating_sub(MAX_TAGS_BEHIND as u32);
        while let Some((n, tag)) = self.window.first_key_value() {
            if *n >= floor {
                break;
            }
            let (n, tag) = (*n, *tag);
            self.window.pop_first();
            self.tag_index.remove(&tag);
            self.tag_events.push(TagWindowEvent::Removed(tag));
            if let Some(key) = self.key_cache.get_mut(&n) {
                key.zeroize();
            }
            self.key_cache.remove(&n);
        }
        if floor > self.trim_floor {
            self.trim_floor = floor;
            self.key_cache.retain(|n, key| {
                if *n < floor {
                    key.zeroize();
                    false
                } else {
                    true
                }
            });
        }
    }

    /// Derives the symmetric key for message `n` from the current chain
    /// position, caching every intermediate key so that gaps and out-of-order
    /// arrivals cost one ratchet step each. The index `n` must still lie in the
    /// tag window: a key already consumed together with its tag cannot be
    /// reproduced, and replaying a tag is rejected in any case.
    fn key_at(&mut self, n: u32) -> Result<[u8; 32]> {
        if let Some(key) = self.key_cache.get(&n) {
            return Ok(*key);
        }
        if n < self.key_cursor {
            return Err(anyhow!("session key already consumed"));
        }
        while self.key_cursor <= n {
            let (key, idx) = self.key_chain.next_key()?;
            debug_assert_eq!(idx, self.key_cursor, "tag/key chain skew");
            self.key_cursor = idx + 1;
            self.key_cache.insert(idx, key);
        }
        self.key_cache
            .get(&n)
            .copied()
            .ok_or_else(|| anyhow!("session key unavailable"))
    }

    /// Decrypts an Existing Session message laid out as
    /// `[tag:8][ciphertext+MAC]`; because the tag may be used once, a replayed
    /// message is rejected.
    pub fn decrypt_es(&mut self, data: &[u8]) -> Result<Vec<u8>> {
        self.decrypt_es_indexed(data).map(|(pt, _)| pt)
    }

    /// Does the work of [`Self::decrypt_es`] but also returns the tag index `n`
    /// under which the message was encrypted, which Ack blocks need in order to
    /// form `msgID = (tagsetID << 16) + n`.
    pub fn decrypt_es_indexed(&mut self, data: &[u8]) -> Result<(Vec<u8>, u16)> {
        if data.len() < SESSION_TAG_LEN + 16 {
            return Err(anyhow!("existing session message too short"));
        }
        let mut tag = [0u8; SESSION_TAG_LEN];
        tag.copy_from_slice(&data[..SESSION_TAG_LEN]);
        let n = match self.tag_index.get(&tag).copied() {
            Some(n) => n,
            None => {
                // For interoperability forensics, up to sixteen entries of the window are
                // logged as (index:tag), so a received tag that sits one position off the
                // expected chain, a sign of consumption skew, can be distinguished from a
                // tag that is not on this chain at all, a sign of derivation mismatch.
                if tracing::enabled!(tracing::Level::DEBUG) {
                    let sample: Vec<String> = self
                        .window
                        .iter()
                        .take(16)
                        .map(|(n, t)| format!("{n}:{}", hex::encode(t)))
                        .collect();
                    tracing::debug!(
                        tag = %hex::encode(tag),
                        window = ?sample,
                        "ratchet: ES tag not in window"
                    );
                }
                return Err(anyhow!("unknown session tag"));
            }
        };
        let mut key = self.key_at(n)?;
        let cipher = ChaCha20Poly1305::new_from_slice(&key);
        key.zeroize();
        let cipher = cipher.map_err(|_| anyhow!("chachapoly init failed"))?;
        let plaintext = cipher
            .decrypt(
                &Nonce::from(es_nonce(n)),
                Payload {
                    msg: &data[SESSION_TAG_LEN..],
                    aad: &tag,
                },
            )
            .map_err(|_| anyhow!("existing session AEAD failure"))?;
        // The tag is single-use, and both it and its key are consumed only after
        // authentication succeeds, so a forged ciphertext cannot burn either one.
        // The key is wiped in place, because zeroizing a moved copy would leave the
        // bytes in the map node intact.
        self.window.remove(&n);
        self.tag_index.remove(&tag);
        self.tag_events.push(TagWindowEvent::Removed(tag));
        if let Some(slot) = self.key_cache.get_mut(&n) {
            slot.zeroize();
        }
        self.key_cache.remove(&n);
        // The window advances relative to the highest authenticated index, not to
        // the total number of tags ever generated, so that skipped tags behind it
        // cannot starve future tags.
        self.highest_auth = Some(match self.highest_auth {
            Some(h) => h.max(n),
            None => n,
        });
        // The window grows from the number of authenticated messages rather than
        // from the position of the consumed tag: on an in-order stream that
        // position is always 0, which once pinned the window at its initial size
        // and stopped the receive direction at the first burst loss. The update
        // happens only after the AEAD check succeeds, so a forged packet cannot
        // move the target.
        self.recv_count = self.recv_count.saturating_add(1);
        self.lookahead = RECV_LOOKAHEAD_BASE
            .saturating_add(2 * self.recv_count as usize)
            .min(MAX_LOOKAHEAD);
        // Trimming comes before extending, so the window never exceeds
        // `MAX_WINDOW_TAGS`, not even for a moment while the look-ahead grows.
        self.trim_window();
        self.extend_window();
        Ok((plaintext, n as u16))
    }

    /// Returns the number of unconsumed tags currently waiting in the window.
    pub fn window_len(&self) -> usize {
        self.window.len()
    }

    /// Reports whether the current tag window contains the given tag.
    pub fn has_tag(&self, tag: &[u8; SESSION_TAG_LEN]) -> bool {
        self.tag_index.contains_key(tag)
    }

    /// Returns the first `limit` tags of the current window, a small courtesy for
    /// interoperability diagnostics when an inbound message carries an unknown
    /// tag.
    pub fn window_tags(&self, limit: usize) -> Vec<[u8; SESSION_TAG_LEN]> {
        self.window.values().take(limit).copied().collect()
    }

    /// Moves the pending tag-window changes into `out`, so the session manager can
    /// mirror them into its global tag index.
    pub(crate) fn drain_tag_events(&mut self, out: &mut Vec<TagWindowEvent>) {
        out.append(&mut self.tag_events);
    }

    /// Emits `Removed` for every tag still in the window and then discards the
    /// window, the tag index, and the pending events, because the whole set is
    /// going away and the global index must forget those tags; it returns the
    /// number of tags dropped.
    pub(crate) fn take_remaining_tags(&mut self, out: &mut Vec<TagWindowEvent>) -> usize {
        let dropped = self.window.len();
        for tag in self.window.values() {
            out.push(TagWindowEvent::Removed(*tag));
        }
        self.window.clear();
        self.tag_index.clear();
        self.tag_events.clear();
        dropped
    }
}

#[cfg(test)]
mod tests;
