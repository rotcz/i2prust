//! The specification-faithful SSU2 Noise_XK handshake, the core.
//!
//! The choreography follows the protocol step for step:
//!
//! - `InitiatorHandshake` (Alice): SessionRequest, then SessionCreated, then
//!   SessionConfirmed, with Retry processing along the way.
//! - `ResponderHandshake` (Bob): the mirror image, together with the
//!   out-of-session Retry and TokenRequest construction.
//! - The exact MixHash order (hs1, hs2, hs3), `headerX` ChaCha20 obfuscation,
//!   `kh2` derivation, self-referential header masks, SessionConfirmed
//!   fragmentation, and the section 2.7 data-phase KDF.
//!
//! The module is **pure**, free of tokio and randomness: every random quantity
//! (ephemeral keys, connIDs, packet numbers, timestamps, padding sizes) arrives as
//! a caller-supplied parameter, which is what makes the golden-vector tests in
//! `tests/ssu2_wire_format.rs` deterministic. The transport layer supplies random
//! values at runtime.
//!
//! This module replaces the legacy AES-CBC `handshake.rs` in /; until then the two
//! modules coexist.

use crate::wire::{
    address_data, chacha20_xor, create_nonce, datetime_block, header_mask,
    parse_address_data, relay_tag_block, relay_tag_request_block, router_info_block,
    termination_block, xor_header_masks, BlockParser, BlockType, Header, MessageType,
    SSU2_HEADER_LEN, SSU2_HEADER_X_LEN,
};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use i2p_crypto::pqc::{
    mlkem512_encapsulate, mlkem768_encapsulate, MlKem512Ephemeral, MlKem768Ephemeral,
    MLKEM512_CT_SIZE, MLKEM512_EK_SIZE, MLKEM768_CT_SIZE, MLKEM768_EK_SIZE,
};
use i2p_crypto::{
    derive_ssu2_data_phase_keys, hkdf_sha256, NoiseXkState, SSU2_HFS512_PROTOCOL_NAME,
    SSU2_HFS768_PROTOCOL_NAME, SSU2_PROTOCOL_NAME,
};
use std::fmt;
use std::net::SocketAddr;
use x25519_dalek::{PublicKey, StaticSecret};

/// The I2P network ID as published in the handshake flags.
pub const SSU2_NET_ID: u8 = 2;

/// The minimum size of a SessionRequest datagram: 16 bytes of header, 48 bytes of headerX, and the smallest possible payload.
const MIN_SESSION_REQUEST_LEN: usize = 90;
/// The minimum size of an unfragmented SessionCreated or SessionConfirmed datagram.
const MIN_HANDSHAKE_LEN: usize = 80;
/// The minimum size of a fragment or out-of-session datagram.
const MIN_FRAGMENT_LEN: usize = 32;
const MIN_OUT_OF_SESSION_LEN: usize = 48;

/// The SSU2 protocol versions carried in the long-header `ver` byte: 2 for
/// classic XK, 3 for ML-KEM-512, and 4 for ML-KEM-768. All three are
/// implemented here; the hybrid KDF mixes `bhash` after the responder static
/// key and adds the `e1` and `ekem1` sections.
pub const SSU2_VERSION_CLASSIC: u8 = 2;
pub const SSU2_VERSION_MLKEM512: u8 = 3;
pub const SSU2_VERSION_MLKEM768: u8 = 4;
/// The minimum path MTU for ML-KEM-768 sessions: the hybrid SessionRequest
/// and SessionCreated must each fit a single datagram, which leaves a payload
/// capacity of 1258 bytes.
pub const MIN_MLKEM768_MTU_IPV4: usize = 1318;
pub const MIN_MLKEM768_MTU_IPV6: usize = 1338;
/// Returns the largest random padding that a `SessionRequest` may carry for
/// `version` while still fitting the hybrid handshake's MTU floor.
///
/// An ML-KEM-768 request is exactly [`MIN_MLKEM768_MTU_IPV4`] bytes on IPv4 or
/// [`MIN_MLKEM768_MTU_IPV6`] bytes on IPv6 with a zero-length Padding block: 16
/// bytes of header, 48 of headerX, 1200 of `e1`, 10 of payload, 16 of MAC, and 28
/// or 48 bytes of IP and UDP overhead. Any random padding pushes it over the floor
/// the responder checks, so the hybrid request receives none.
/// [`InitiatorHandshake::build_session_request`] enforces this clamp for every call
/// site, including the rebuild after a `Retry`.
pub fn session_request_max_padding(version: u8) -> usize {
    if version == SSU2_VERSION_MLKEM768 {
        0
    } else {
        29
    }
}
/// The termination reason carried by a Retry when the requested version
/// cannot be served on this path, known on the wire as the incompatible
/// version reason.
pub const TERMINATION_REASON_VERSION: u8 = 20;
/// The termination reason carried by a Retry when the SessionRequest's
/// DateTime block deviates from our clock by more than `SSU2_CLOCK_SKEW`; the
/// request is refused at the DateTime check and answered with a Retry.
pub const TERMINATION_REASON_CLOCK_SKEW: u8 = 7;

// The handshake error type is defined beneath this line.

/// The wire-level errors that a handshake may encounter.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HandshakeError {
    TooShort,
    WrongType {
        expected: u8,
        got: u8,
    },
    BadVersion {
        got: u8,
    },
    /// The requested PQ version exceeds our path MTU, so the answer is a Retry
    /// carrying [`TERMINATION_REASON_VERSION`].
    VersionMtuTooSmall {
        version: u8,
    },
    /// An ML-KEM key generation or encapsulation failure has occurred.
    Kem,
    /// A peer public key produced an all-zero X25519 shared secret, which marks a
    /// low-order point, and the handshake must not continue.
    LowOrderPoint,
    NonZeroPacketNum,
    BadAead,
    TokenRejected,
    TooManyFragments {
        got: u8,
    },
    BadFragmentIndex {
        got: u8,
    },
    FragmentCountMismatch,
    RouterInfoNotFirst {
        got: u8,
    },
    RouterInfoTooLong,
    GzipRouterInfoUnsupported,
    RiTooLarge,
}

/// The `es` and `ss` Diffie-Hellman steps with the Noise all-zero guard against a low-order-point peer key.
fn dh_checked(
    sk: &x25519_dalek::StaticSecret,
    pk: &x25519_dalek::PublicKey,
) -> Result<[u8; 32], HandshakeError> {
    i2p_crypto::x25519_agree_checked(sk, pk).ok_or(HandshakeError::LowOrderPoint)
}

impl fmt::Display for HandshakeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooShort => write!(f, "SSU2 handshake message too short"),
            Self::WrongType { expected, got } => write!(
                f,
                "SSU2 unexpected message type {} (expected {})",
                got, expected
            ),
            Self::BadVersion { got } => write!(f, "SSU2 unsupported protocol version {}", got),
            Self::VersionMtuTooSmall { version } => write!(
                f,
                "SSU2 version {} too large for our path MTU (retry with reason {})",
                version, TERMINATION_REASON_VERSION
            ),
            Self::Kem => write!(f, "SSU2 ML-KEM operation failed"),
            Self::LowOrderPoint => {
                write!(f, "SSU2 X25519 shared secret is all-zero (low-order point)")
            }
            Self::NonZeroPacketNum => write!(f, "SSU2 non-zero packet number in SessionConfirmed"),
            Self::BadAead => write!(f, "SSU2 AEAD verification failed"),
            Self::TokenRejected => write!(f, "SSU2 SessionRequest token rejected"),
            Self::TooManyFragments { got } => write!(f, "SSU2 too many fragments: {}", got),
            Self::BadFragmentIndex { got } => write!(f, "SSU2 unexpected fragment index {}", got),
            Self::FragmentCountMismatch => write!(f, "SSU2 fragment count mismatch"),
            Self::RouterInfoNotFirst { got } => write!(
                f,
                "SSU2 SessionConfirmed first block is {} (expected RouterInfo)",
                got
            ),
            Self::RouterInfoTooLong => write!(f, "SSU2 SessionConfirmed RouterInfo block too long"),
            Self::GzipRouterInfoUnsupported => write!(f, "SSU2 gzip RouterInfo not supported"),
            Self::RiTooLarge => write!(f, "SSU2 RouterInfo does not fit SessionConfirmed"),
        }
    }
}

impl std::error::Error for HandshakeError {}

// Shared unmasking and AEAD helpers are gathered below.

/// Unmasks a 16-byte wire header with the per-window keys `(k0, k1)`: ll[0]
/// reads the window at `len-24` and ll[1] the window at `len-12`.
fn unmask_header(raw: &[u8], k0: &[u8; 32], k1: &[u8; 32]) -> Header {
    let len = raw.len();
    let m0 = header_mask(k0, &raw[len - 24..len - 12].try_into().unwrap());
    let m1 = header_mask(k1, &raw[len - 12..].try_into().unwrap());
    let mut bytes: [u8; 16] = raw[..SSU2_HEADER_LEN].try_into().unwrap();
    xor_header_masks(&mut bytes, &m0, &m1);
    Header::decode(&bytes).expect("16-byte buffer always decodes")
}

fn aead_seal(key: &[u8; 32], nonce: &[u8; 12], aad: &[u8], plaintext: &[u8]) -> Vec<u8> {
    let cipher = ChaCha20Poly1305::new((key).into());
    cipher
        .encrypt(
            nonce.into(),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .expect("valid ChaCha20Poly1305 input")
}

fn aead_open(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
) -> Result<Vec<u8>, HandshakeError> {
    let cipher = ChaCha20Poly1305::new((key).into());
    cipher
        .decrypt(nonce.into(), Payload { msg: ct, aad })
        .map_err(|_| HandshakeError::BadAead)
}

fn kh2_for(noise: &NoiseXkState, info: &[u8]) -> [u8; 32] {
    let mut kh2 = [0u8; 32];
    hkdf_sha256(&noise.ck(), b"", info, &mut kh2).expect("32-byte salt always valid");
    kh2
}

/// Appends a Padding block of `zeros` bytes.
///
/// Handshake payloads receive only a *small* random block, since spec section 4.5
/// recommends 0 through 31 bytes and never a fill to the datagram ceiling; padding
/// a `SessionConfirmed` out to the local MTU once turned every confirmation into a
/// full-size DF packet that PPPoE and VPN paths silently drop.
fn padding_block_of(mut payload: Vec<u8>, zeros: usize) -> Vec<u8> {
    if zeros == 0 {
        return payload;
    }
    payload.push(BlockType::Padding as u8);
    payload.extend_from_slice(&(zeros as u16).to_be_bytes());
    payload.extend(std::iter::repeat_n(0u8, zeros));
    payload
}

/// Returns the timestamp of the first DateTime block in a decrypted payload, when one is present.
fn parse_datetime(payload: &[u8]) -> Option<u32> {
    for block in BlockParser::new(payload) {
        let block = block.ok()?;
        if block.block_type() == Some(BlockType::DateTime) && block.data.len() == 4 {
            return Some(u32::from_be_bytes(block.data.try_into().unwrap()));
        }
    }
    None
}

// The initiator side of the handshake begins below.

/// Best-effort erasure of the handshake secrets on drop, so that neither the static
/// key nor the single-use ephemeral survives the handshake object.
impl Drop for InitiatorHandshake {
    fn drop(&mut self) {
        crate::secret::wipe_secret(&mut self.own_static);
        if let Some(x) = self.x.as_mut() {
            crate::secret::wipe_secret(x);
        }
    }
}

/// Alice's side of the SSU2 Noise_XK handshake, carrying her transcript and keys.
pub struct InitiatorHandshake {
    bob_static: PublicKey,
    bob_intro: [u8; 32],
    own_static: StaticSecret,
    own_static_pub: PublicKey,
    source_conn_id: u64,
    x: Option<StaticSecret>,
    /// Bob's source connID taken from SessionCreated, which becomes the destination of SessionConfirmed.
    peer_conn_id: Option<u64>,
    y: Option<PublicKey>,
    noise: Option<NoiseXkState>,
    data_keys: Option<([u8; 64], [u8; 64])>, // The pair is ordered as send key first and receive key second.
    /// Whether a RelayTagRequest block is sent in the SessionRequest, as a
    /// firewalled router acting as introducer requires.
    relay_tag_request: bool,
    /// The relay tag issued by Bob in SessionCreated, when he includes one.
    relay_tag: Option<u32>,
    /// Bob's router hash (`bhash`) together with the PQ variant in use: `Some`
    /// selects a hybrid handshake, version 3 for ML-KEM-512 and version 4 for
    /// ML-KEM-768. The hash is mixed into the KDF immediately after the responder
    /// static key and before the header.
    pq_bob_hash: Option<([u8; 32], PqVariant)>,
    /// Alice's ML-KEM ephemeral keypair for PQ sessions: the encapsulation key
    /// travels in SessionRequest as `e1`, and the shared secret arises from
    /// decapsulating `ekem1` in SessionCreated.
    pq_kem: Option<PqKem>,
}

/// The PQ hybrid variant, corresponding to SSU2 versions 3 and 4.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PqVariant {
    /// ML-KEM-512, known as `XKHFS_512_SSU2` and carried by version 3.
    K512,
    /// ML-KEM-768, known as `XKHFS_768_SSU2` and carried by version 4.
    K768,
}

impl PqVariant {
    /// The long-header version byte that selects this variant.
    pub fn version(self) -> u8 {
        match self {
            Self::K512 => SSU2_VERSION_MLKEM512,
            Self::K768 => SSU2_VERSION_MLKEM768,
        }
    }

    /// The Noise protocol name used for this variant.
    fn protocol_name(self) -> &'static [u8] {
        match self {
            Self::K512 => SSU2_HFS512_PROTOCOL_NAME,
            Self::K768 => SSU2_HFS768_PROTOCOL_NAME,
        }
    }

    /// The encapsulation key size, which is the plaintext length of the `e1` token.
    pub fn ek_size(self) -> usize {
        match self {
            Self::K512 => MLKEM512_EK_SIZE,
            Self::K768 => MLKEM768_EK_SIZE,
        }
    }

    /// The ciphertext size, which is the plaintext length of the `ekem1` token.
    pub fn ct_size(self) -> usize {
        match self {
            Self::K512 => MLKEM512_CT_SIZE,
            Self::K768 => MLKEM768_CT_SIZE,
        }
    }
}

/// Alice's ephemeral ML-KEM keypair, shaped for the negotiated variant.
enum PqKem {
    K512(MlKem512Ephemeral),
    K768(MlKem768Ephemeral),
}

impl PqKem {
    fn generate(variant: PqVariant) -> Result<Self, HandshakeError> {
        match variant {
            PqVariant::K512 => Ok(Self::K512(
                MlKem512Ephemeral::generate().map_err(|_| HandshakeError::Kem)?,
            )),
            PqVariant::K768 => Ok(Self::K768(
                MlKem768Ephemeral::generate().map_err(|_| HandshakeError::Kem)?,
            )),
        }
    }

    fn ek(&self) -> &[u8] {
        match self {
            Self::K512(k) => k.ek(),
            Self::K768(k) => k.ek(),
        }
    }

    /// Decapsulates Bob's ciphertext into the 32-byte shared secret.
    fn decapsulate(&self, ct: &[u8]) -> Result<[u8; 32], HandshakeError> {
        match self {
            Self::K512(k) => k.decapsulate(ct).map_err(|_| HandshakeError::Kem),
            Self::K768(k) => k.decapsulate(ct).map_err(|_| HandshakeError::Kem),
        }
    }
}

/// A decoded SessionCreated as Alice sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionCreated {
    pub y: PublicKey,
    pub source_conn_id: u64,
    pub now_secs: u32,
    pub address: Option<SocketAddr>,
    /// The token and its expiry, taken from an optional NewToken block.
    pub new_token: Option<(u64, u32)>,
    /// The introducer relay tag issued by Bob, when one was sent.
    pub relay_tag: Option<u32>,
}

impl InitiatorHandshake {
    pub fn new(
        own_static: StaticSecret,
        own_static_pub: PublicKey,
        bob_static: PublicKey,
        bob_intro: [u8; 32],
        source_conn_id: u64,
    ) -> Self {
        Self {
            bob_static,
            bob_intro,
            own_static,
            own_static_pub,
            source_conn_id,
            x: None,
            peer_conn_id: None,
            y: None,
            noise: None,
            data_keys: None,
            relay_tag_request: false,
            relay_tag: None,
            pq_bob_hash: None,
            pq_kem: None,
        }
    }

    /// Asks Bob for an introducer relay tag in the next SessionRequest.
    pub fn set_relay_tag_request(&mut self) {
        self.relay_tag_request = true;
    }

    /// The relay tag issued by Bob in SessionCreated, when one arrived.
    pub fn relay_tag(&self) -> Option<u32> {
        self.relay_tag
    }

    /// Selects the ML-KEM-768 hybrid handshake of version 4, where
    /// `bob_router_hash`, Bob's router identity hash, is the `bhash` that the
    /// handshake KDF mixes in for PQ sessions.
    pub fn set_pq768(&mut self, bob_router_hash: [u8; 32]) {
        self.pq_bob_hash = Some((bob_router_hash, PqVariant::K768));
    }

    /// Selects the ML-KEM-512 hybrid handshake of version 3, known as
    /// `XKHFS_512_SSU2`, which is preferred over the classic handshake when the
    /// peer advertises `pq=3` yet the path MTU cannot accommodate version 4.
    pub fn set_pq512(&mut self, bob_router_hash: [u8; 32]) {
        self.pq_bob_hash = Some((bob_router_hash, PqVariant::K512));
    }

    /// The PQ variant in use, where `None` means the classic handshake.
    pub fn pq_variant(&self) -> Option<PqVariant> {
        self.pq_bob_hash.map(|(_, v)| v)
    }

    /// The session version currently selected: 2 for classic, 3 for ML-KEM-512,
    /// and 4 for ML-KEM-768.
    pub fn version(&self) -> u8 {
        match self.pq_bob_hash {
            Some((_, v)) => v.version(),
            None => SSU2_VERSION_CLASSIC,
        }
    }

    /// Builds the SessionRequest datagram.
    ///
    /// The value of `padding_zeros` is clamped to [`session_request_max_padding`]
    /// for the negotiated version, so that no caller, including the rebuild after a
    /// `Retry`, can push the request over the hybrid MTU floor. A zero-length
    /// Padding block still keeps the payload above the 8-byte minimum and the
    /// header-mask window in bounds; on ML-KEM-768 with a RelayTagRequest the block
    /// is omitted entirely, because the remaining plaintext already covers that
    /// window.
    pub fn build_session_request(
        &mut self,
        x: StaticSecret,
        dest_conn_id: u64,
        packet_num: u32,
        token: u64,
        now_ms: u64,
        padding_zeros: usize,
    ) -> Result<Vec<u8>, HandshakeError> {
        let x_pub = PublicKey::from(&x);
        let pq = self.pq_bob_hash.map(|(_, v)| v);
        let version = pq.map_or(SSU2_VERSION_CLASSIC, |v| v.version());
        let padding_zeros = padding_zeros.min(session_request_max_padding(version));
        let mut noise = match pq {
            Some(v) => NoiseXkState::new_with_protocol(&self.bob_static, v.protocol_name()),
            None => NoiseXkState::new_with_protocol(&self.bob_static, SSU2_PROTOCOL_NAME),
        };
        // PQ domain separation: MixHash(bhash) is folded in right after the
        // responder static key and before the header mix, keeping the hybrid
        // transcript distinct from the classic one.
        if let Some((bhash, _)) = &self.pq_bob_hash {
            noise.mix_hash(bhash);
        }

        let header = Header::new(
            dest_conn_id,
            packet_num,
            MessageType::SessionRequest,
            [version, SSU2_NET_ID, 0],
        );
        let mut headerx = [0u8; SSU2_HEADER_X_LEN];
        headerx[..8].copy_from_slice(&self.source_conn_id.to_le_bytes());
        headerx[8..16].copy_from_slice(&token.to_le_bytes());
        headerx[16..].copy_from_slice(x_pub.as_bytes());

        // The handshake transcript for the session request is built here.
        noise.mix_hash2(&header.encode(), &headerx[..16]); // This mix marks the first handshake hash, hs1.
        noise.mix_hash(&headerx[16..]); // Alice's ephemeral public key is mixed next.
        noise.mix_key(&dh_checked(&x, &self.bob_static)?); // The es Diffie-Hellman result is mixed as the next key step.

        // The e1 token, present only for PQ handshakes: Alice's ML-KEM
        // encapsulation key is passed through EncryptAndHash at n = 0, while the
        // payload follows at n = 1.
        let pq_e1 = if let Some(variant) = pq {
            let kem = PqKem::generate(variant)?;
            let e1 = noise
                .encrypt(kem.ek())
                .map_err(|_| HandshakeError::BadAead)?;
            debug_assert_eq!(e1.len(), variant.ek_size() + 16);
            noise.mix_hash(&e1);
            Some((kem, e1))
        } else {
            None
        };

        let mut payload = Vec::with_capacity(7 + 3 + padding_zeros);
        payload.extend_from_slice(&datetime_block(now_ms));
        if self.relay_tag_request {
            payload.extend_from_slice(&relay_tag_request_block());
        }
        // The optional Padding block is omitted on ML-KEM-768 when a
        // RelayTagRequest is present: DateTime of 7 bytes and RelayTagRequest of 3
        // bytes, together with the 16-byte MAC, already cover the 24-byte
        // header-mask window, and the extra 3-byte block header would push the
        // request over the 1318-byte IPv4 or 1338-byte IPv6 MTU floor.
        if !(pq == Some(PqVariant::K768) && self.relay_tag_request) {
            payload.push(BlockType::Padding as u8);
            payload.extend_from_slice(&(padding_zeros as u16).to_be_bytes());
            payload.extend(std::iter::repeat_n(0u8, padding_zeros));
        }
        debug_assert!(
            payload.len() + 16 >= 24,
            "SessionRequest ciphertext must cover the header-mask window"
        );
        let enc = noise
            .encrypt(&payload)
            .map_err(|_| HandshakeError::BadAead)?;

        let m0 = header_mask(
            &self.bob_intro,
            &enc[enc.len() - 24..enc.len() - 12].try_into().unwrap(),
        );
        let m1 = header_mask(&self.bob_intro, &enc[enc.len() - 12..].try_into().unwrap());
        let masked = header.masked(&m0, &m1);
        chacha20_xor(&self.bob_intro, &[0u8; 12], &mut headerx); // The headerX is obfuscated only after the masks have been applied.
        noise.mix_hash(&enc); // The transcript hash now anticipates SessionCreated.

        // The wire layout is header, headerX, e1 when PQ is in use, and finally the encrypted payload with its MAC.
        let mut datagram =
            Vec::with_capacity(16 + 48 + pq_e1.as_ref().map_or(0, |(_, e1)| e1.len()) + enc.len());
        datagram.extend_from_slice(&masked.encode());
        datagram.extend_from_slice(&headerx);
        if let Some((_, e1)) = &pq_e1 {
            datagram.extend_from_slice(e1);
        }
        datagram.extend_from_slice(&enc);

        self.x = Some(x);
        self.noise = Some(noise);
        self.pq_kem = pq_e1.map(|(kem, _)| kem);
        Ok(datagram)
    }

    /// Processes a SessionCreated datagram.
    ///
    /// The transcript is advanced on a **clone** and committed only once every AEAD
    /// tag has verified: a forged SessionCreated used to run `mix_hash` and
    /// `mix_key` and consume the PQ ephemeral, corrupting the handshake so that the
    /// genuine answer could never complete it.
    pub fn process_session_created(
        &mut self,
        datagram: &[u8],
    ) -> Result<SessionCreated, HandshakeError> {
        if datagram.len() < MIN_HANDSHAKE_LEN {
            return Err(HandshakeError::TooShort);
        }
        let mut noise = self
            .noise
            .as_ref()
            .ok_or(HandshakeError::TooShort)?
            .clone();
        let kh2 = kh2_for(&noise, b"SessCreateHeader");

        let header = unmask_header(datagram, &self.bob_intro, &kh2);
        if header.ty != MessageType::SessionCreated as u8 {
            return Err(HandshakeError::WrongType {
                expected: MessageType::SessionCreated as u8,
                got: header.ty,
            });
        }

        let mut headerx: Vec<u8> = datagram[16..64].to_vec();
        chacha20_xor(&kh2, &[0u8; 12], &mut headerx);
        let y_bytes: [u8; 32] = headerx[16..48].try_into().unwrap();
        let y = PublicKey::from(y_bytes);

        // The handshake transcript for SessionCreated is built here.
        noise.mix_hash2(&header.encode(), &headerx[..16]); // This mix marks the second handshake hash, hs2.
        noise.mix_hash(&headerx[16..]); // Bob's ephemeral public key is mixed next.
        noise.mix_key(&dh_checked(self.x.as_ref().unwrap(), &y)?);

        // In PQ versions 3 and 4, Bob's `ekem1` section, an ML-KEM ciphertext with
        // its MAC, sits between headerX and the encrypted payload: it is decrypted
        // at n = 0, the ciphertext is hashed, decapsulation yields the shared secret
        // that MixKey(ss) absorbs, and the payload then decrypts at n = 0 once more.
        let payload_off = if let Some(kem) = self.pq_kem.as_ref() {
            let ct_size = match kem {
                PqKem::K512(_) => MLKEM512_CT_SIZE,
                PqKem::K768(_) => MLKEM768_CT_SIZE,
            };
            let ct_end = 64 + ct_size + 16;
            if datagram.len() < ct_end + 16 {
                return Err(HandshakeError::TooShort);
            }
            let ct_enc = &datagram[64..ct_end];
            let ct = noise.decrypt(ct_enc).map_err(|_| HandshakeError::BadAead)?;
            noise.mix_hash(ct_enc);
            let ss = kem.decapsulate(&ct)?;
            noise.mix_key(&ss);
            ct_end
        } else {
            64
        };
        let enc_payload = &datagram[payload_off..];
        let plain = noise
            .decrypt(enc_payload)
            .map_err(|_| HandshakeError::BadAead)?;
        noise.mix_hash(enc_payload); // The transcript hash now anticipates SessionConfirmed.

        // The parsed blocks are DateTime, Address, RelayTag, NewToken, and Padding.
        let mut now_secs = None;
        let mut address = None;
        let mut new_token = None;
        let mut relay_tag = None;
        for block in BlockParser::new(&plain) {
            let block = block.map_err(|_| HandshakeError::TooShort)?;
            match block.block_type() {
                Some(BlockType::DateTime) if block.data.len() == 4 => {
                    now_secs = Some(u32::from_be_bytes(block.data.try_into().unwrap()));
                }
                Some(BlockType::Address) => address = parse_address_data(block.data),
                Some(BlockType::RelayTag) if block.data.len() == 4 => {
                    relay_tag = Some(u32::from_be_bytes(block.data.try_into().unwrap()));
                }
                Some(BlockType::NewToken) if block.data.len() == 12 => {
                    new_token = Some((
                        u64::from_le_bytes(block.data[4..12].try_into().unwrap()),
                        u32::from_be_bytes(block.data[..4].try_into().unwrap()),
                    ));
                }
                _ => {}
            }
        }

        let source_conn_id = u64::from_le_bytes(headerx[..8].try_into().unwrap());
        // With every AEAD tag verified, the transcript is committed and the
        // single-use PQ ephemeral is discarded.
        self.noise = Some(noise);
        self.pq_kem = None;
        self.peer_conn_id = Some(source_conn_id);
        self.y = Some(y);
        self.relay_tag = relay_tag;
        Ok(SessionCreated {
            y,
            source_conn_id,
            now_secs: now_secs.unwrap_or(0),
            address,
            new_token,
            relay_tag,
        })
    }

    /// Builds the SessionConfirmed datagram or datagrams.
    ///
    /// The result is a single datagram, or as many as 15 when the RouterInfo does
    /// not fit in `max_payload_size - 48` bytes; the header's `frag` field
    /// carries the fragment number 0 through 14 in its high nibble and the total
    /// of 1 through 15 in its low nibble. Only a small random Padding block is
    /// appended, whose size `frag_jitter` chooses from 0 through 15, so callers
    /// supply a random value on the wire while golden vectors pin it to zero.
    pub fn build_session_confirmed(
        &mut self,
        ri: &[u8],
        now_ms: u64,
        max_payload_size: usize,
        frag_jitter: usize,
    ) -> Result<Vec<Vec<u8>>, HandshakeError> {
        let _ = now_ms; // The timestamp travels inside the RouterInfo itself.
        let noise = self.noise.as_mut().ok_or(HandshakeError::TooShort)?;
        let y = self.y.ok_or(HandshakeError::TooShort)?;
        let dest_conn_id = self.peer_conn_id.ok_or(HandshakeError::TooShort)?;
        let max_part2 = max_payload_size
            .checked_sub(48)
            .ok_or(HandshakeError::TooShort)?;

        let kh2 = kh2_for(noise, b"SessionConfirmed");

        let mut ri_blk = router_info_block(ri);
        if ri_blk.len() > max_part2 {
            // Compression is attempted before fragmenting, since gzip now only reduces
            // the fragment count and is no longer needed to fit the confirmation into a
            // single full-size datagram.
            let gz = crate::wire::router_info_block_gzip(ri);
            if gz.len() <= max_part2 {
                ri_blk = gz;
            }
        }
        // A small random Padding block is added in place of filling the whole
        // fragment (spec).
        let part2_plain = padding_block_of(ri_blk, frag_jitter.min(31));
        let plain_len = part2_plain.len();
        let part2_len = plain_len + 16; // This length is the ciphertext plus its MAC.

        // The `max_part2` value is the plaintext budget of fragment 0, whose
        // datagram holds 16 bytes of short header, a 48-byte static-key frame, the
        // ciphertext, and a 16-byte MAC; the ciphertext may thus reach
        // `max_part2 + 16` bytes. Later fragments carry no static-key frame and may
        // reach `max_part2 + 48`. Because the last 24 bytes of every fragment are
        // the header-protection IV, each fragment's ciphertext must stay at least 24
        // bytes long.
        let cap0 = max_part2 + 16;
        let capn = max_part2 + 48;
        if cap0 < 24 {
            return Err(HandshakeError::RiTooLarge);
        }
        let num_frags = if part2_len <= cap0 {
            1
        } else {
            1 + (part2_len - cap0).div_ceil(capn)
        };
        if num_frags > 15 {
            return Err(HandshakeError::RiTooLarge);
        }

        // The handshake transcript for SessionConfirmed is built here.
        let header = Header::new(
            dest_conn_id,
            0, // The packet number is always zero for SessionConfirmed.
            MessageType::SessionConfirmed,
            [num_frags as u8, 0, 0],
        );
        noise.mix_hash(&header.encode());
        let part1 = noise
            .encrypt(self.own_static_pub.as_bytes())
            .map_err(|_| HandshakeError::BadAead)?;
        noise.mix_hash(&part1);
        noise.mix_key(&dh_checked(&self.own_static, &y)?);
        let part2_enc = noise
            .encrypt(&part2_plain)
            .map_err(|_| HandshakeError::BadAead)?;
        noise.mix_hash(&part2_enc);

        let (ab, ba) = derive_ssu2_data_phase_keys(&noise.ck());
        self.data_keys = Some((ab, ba)); // From Alice's side, the send key is ab.

        // The ciphertext is split evenly so that the last fragment never dwindles
        // into a stub shorter than the header-mask window.
        let mut sizes = Vec::with_capacity(num_frags);
        let mut remaining = part2_enc.len();
        for i in 0..num_frags {
            let left = num_frags - i;
            let cap = if i == 0 { cap0 } else { capn };
            let chunk = remaining.div_ceil(left).min(cap);
            if chunk < 24 {
                return Err(HandshakeError::RiTooLarge);
            }
            sizes.push(chunk);
            remaining -= chunk;
        }
        debug_assert_eq!(remaining, 0);

        let mut out = Vec::with_capacity(num_frags);
        let mut offset = 0usize;
        for (i, &size) in sizes.iter().enumerate() {
            let chunk = &part2_enc[offset..offset + size];
            offset += size;
            // Fragment 0 carries index 0 and each later fragment its own index, while
            // every header repeats the same total (spec section 4.5).
            let frag_byte = ((i as u8) << 4) | num_frags as u8;
            let hdr = Header::new(
                dest_conn_id,
                0,
                MessageType::SessionConfirmed,
                [frag_byte, 0, 0],
            );
            let masked = hdr.masked(
                &header_mask(
                    &self.bob_intro,
                    &chunk[chunk.len() - 24..chunk.len() - 12]
                        .try_into()
                        .unwrap(),
                ),
                &header_mask(&kh2, &chunk[chunk.len() - 12..].try_into().unwrap()),
            );
            let mut d = Vec::with_capacity(16 + chunk.len() + if i == 0 { 48 } else { 0 });
            d.extend_from_slice(&masked.encode());
            if i == 0 {
                d.extend_from_slice(&part1);
            }
            d.extend_from_slice(chunk);
            out.push(d);
        }
        Ok(out)
    }

    /// The data-phase keys as `(send, recv)`, each a block of 32 AEAD key bytes followed by 32 mask key bytes.
    pub fn data_phase_keys(&self) -> Option<([u8; 64], [u8; 64])> {
        self.data_keys
    }
}

// The responder side of the handshake begins below.

/// Bob's side of the SSU2 Noise_XK handshake, mirroring the initiator's state.
pub struct ResponderHandshake {
    own_static: StaticSecret,
    own_static_pub: PublicKey,
    intro: [u8; 32],
    source_conn_id: u64,
    x: Option<PublicKey>,
    y: Option<StaticSecret>,
    peer_conn_id: Option<u64>,
    noise: Option<NoiseXkState>,
    data_keys: Option<([u8; 64], [u8; 64])>, // The pair is ordered as send key first and receive key second.
    /// The relay tag to publish in SessionCreated, set when we accept a
    /// RelayTagRequest and issue a tag of our own.
    relay_tag: Option<u32>,
    /// Whether the peer requested a relay tag in its SessionRequest.
    peer_relay_tag_request: bool,
    /// Our router hash (`bhash`), where `Some` accepts ML-KEM-768 hybrid requests
    /// of version 4; it is mixed into the KDF right after the responder static
    /// key and before the header.
    pq_own_hash: Option<[u8; 32]>,
    /// Our configured path MTU for the peer's address family, where the hybrid
    /// version needs at least 1318 bytes on IPv4 or 1338 on IPv6; an MTU too
    /// small is answered with a Retry carrying the version reason.
    pq_path_mtu: usize,
    pq_ipv6: bool,
    /// Alice's ML-KEM encapsulation key, taken from the `e1` section of her SessionRequest.
    pq_peer_ek: Option<Vec<u8>>,
    /// The negotiated session version, 2 for classic or 4 for ML-KEM-768.
    version: u8,
}

/// Mirrors the `Drop` of [`InitiatorHandshake`]: the responder's static key and the
/// `SessionCreated` ephemeral are erased together with the handshake.
impl Drop for ResponderHandshake {
    fn drop(&mut self) {
        crate::secret::wipe_secret(&mut self.own_static);
        if let Some(y) = self.y.as_mut() {
            crate::secret::wipe_secret(y);
        }
    }
}

/// A decoded SessionRequest as Bob sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SessionRequest {
    pub x: PublicKey,
    pub source_conn_id: u64,
    pub token: u64,
    pub now_secs: u32,
    /// Set when the request carries a RelayTagRequest block.
    pub relay_tag_request: bool,
}

/// A decoded SessionConfirmed as Bob sees it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionConfirmed {
    pub s: PublicKey,
    pub router_info: Vec<u8>,
    pub now_secs: u32,
}

impl ResponderHandshake {
    pub fn new(
        own_static: StaticSecret,
        own_static_pub: PublicKey,
        intro: [u8; 32],
        source_conn_id: u64,
    ) -> Self {
        Self {
            own_static,
            own_static_pub,
            intro,
            source_conn_id,
            x: None,
            y: None,
            peer_conn_id: None,
            noise: None,
            data_keys: None,
            relay_tag: None,
            peer_relay_tag_request: false,
            pq_own_hash: None,
            pq_path_mtu: 0,
            pq_ipv6: false,
            pq_peer_ek: None,
            version: SSU2_VERSION_CLASSIC,
        }
    }

    /// Publishes the given introducer relay tag in the next SessionCreated.
    pub fn set_relay_tag(&mut self, tag: u32) {
        self.relay_tag = Some(tag);
    }

    /// Accepts ML-KEM-768 hybrid SessionRequests of version 4: `own_router_hash`
    /// is our `bhash`, and `path_mtu` is our configured MTU for the peer's
    /// address family, with `ipv6` choosing the threshold.
    pub fn set_pq768(&mut self, own_router_hash: [u8; 32], path_mtu: usize, ipv6: bool) {
        self.pq_own_hash = Some(own_router_hash);
        self.pq_path_mtu = path_mtu;
        self.pq_ipv6 = ipv6;
    }

    /// Enables acceptance of ML-KEM-512, version 3, which is equivalent to
    /// [`Self::set_pq768`] on the responder side: the request's version byte
    /// chooses the variant, and the recorded path MTU gates only version 4.
    pub fn set_pq512(&mut self, own_router_hash: [u8; 32], path_mtu: usize, ipv6: bool) {
        self.set_pq768(own_router_hash, path_mtu, ipv6);
    }

    /// The negotiated session version, 2 for classic or 4 for ML-KEM-768.
    pub fn version(&self) -> u8 {
        self.version
    }

    /// Whether the peer requested a relay tag in its SessionRequest.
    pub fn peer_relay_tag_request(&self) -> bool {
        self.peer_relay_tag_request
    }

    /// Processes a SessionRequest datagram.
    ///
    /// The token validator performs the incoming-token lookup; a rejected token
    /// yields `Err(TokenRejected)` so that the caller can answer with a Retry.
    /// The token is consulted only after the payload's AEAD tag has verified and
    /// its DateTime block has parsed, so a forged packet fails as `BadAead` and
    /// can never trigger a Retry.
    pub fn process_session_request(
        &mut self,
        datagram: &[u8],
        token_ok: impl FnOnce(u64) -> bool,
    ) -> Result<SessionRequest, HandshakeError> {
        if datagram.len() < MIN_SESSION_REQUEST_LEN {
            return Err(HandshakeError::TooShort);
        }
        let header = unmask_header(datagram, &self.intro, &self.intro);
        if header.ty != MessageType::SessionRequest as u8 {
            return Err(HandshakeError::WrongType {
                expected: MessageType::SessionRequest as u8,
                got: header.ty,
            });
        }
        let ver = header.flags[0];
        let pq = match ver {
            SSU2_VERSION_CLASSIC => None,
            SSU2_VERSION_MLKEM512 => {
                if self.pq_own_hash.is_none() {
                    return Err(HandshakeError::BadVersion { got: ver });
                }
                // The 512 variant has no MTU minimum, since only version 4 is gated by the path MTU.
                Some(PqVariant::K512)
            }
            SSU2_VERSION_MLKEM768 => {
                if self.pq_own_hash.is_none() {
                    return Err(HandshakeError::BadVersion { got: ver });
                }
                // The hybrid message must fit a single datagram, so it is refused with a
                // Retry carrying the version reason on small-MTU paths.
                let min = if self.pq_ipv6 {
                    MIN_MLKEM768_MTU_IPV6
                } else {
                    MIN_MLKEM768_MTU_IPV4
                };
                if self.pq_path_mtu < min {
                    return Err(HandshakeError::VersionMtuTooSmall { version: ver });
                }
                Some(PqVariant::K768)
            }
            _ => return Err(HandshakeError::BadVersion { got: ver }),
        };

        let mut headerx: Vec<u8> = datagram[16..64].to_vec();
        chacha20_xor(&self.intro, &[0u8; 12], &mut headerx);
        let source_conn_id = u64::from_le_bytes(headerx[..8].try_into().unwrap());
        let token = u64::from_le_bytes(headerx[8..16].try_into().unwrap());
        let x_bytes: [u8; 32] = headerx[16..48].try_into().unwrap();
        let x = PublicKey::from(x_bytes);

        let mut noise = match pq {
            Some(v) => NoiseXkState::new_with_protocol(&self.own_static_pub, v.protocol_name()),
            None => NoiseXkState::new_with_protocol(&self.own_static_pub, SSU2_PROTOCOL_NAME),
        };
        // For PQ domain separation the KDF absorbs MixHash(bhash) directly after the
        // responder static key and before the header mix, so the hybrid transcript
        // cannot be mistaken for the classic one.
        if pq.is_some() {
            if let Some(bhash) = &self.pq_own_hash {
                noise.mix_hash(bhash);
            }
        }
        noise.mix_hash2(&header.encode(), &headerx[..16]); // The first handshake hash, hs1, is folded in here.
        noise.mix_hash(&headerx[16..]); // Alice's ephemeral public key enters the transcript at this point.
        noise.mix_key(&dh_checked(&self.own_static, &x)?); // The es shared secret is mixed here.

        // The e1 token, present only for PQ handshakes: Alice's ML-KEM
        // encapsulation key is decrypted at n = 0, and the payload follows at n = 1.
        let mut payload_off = 64;
        let mut pq_peer_ek = None;
        if let Some(variant) = pq {
            let e1_end = 64 + variant.ek_size() + 16;
            if datagram.len() < e1_end + 16 {
                return Err(HandshakeError::TooShort);
            }
            let e1 = &datagram[64..e1_end];
            let ek = noise.decrypt(e1).map_err(|_| HandshakeError::BadAead)?;
            noise.mix_hash(e1);
            pq_peer_ek = Some(ek);
            payload_off = e1_end;
        }

        let enc_payload = &datagram[payload_off..];
        let plain = noise
            .decrypt(enc_payload)
            .map_err(|_| HandshakeError::BadAead)?;
        noise.mix_hash(enc_payload); // The transcript hash is advanced in readiness for SessionCreated.
        let now_secs = parse_datetime(&plain).unwrap_or(0);
        // Only a request whose AEAD tag has verified, and whose DateTime block has
        // parsed, may reach the token path; an unauthenticated packet must fail as
        // `BadAead` and be dropped in silence rather than provoke a Retry or displace
        // stored tokens.
        if !token_ok(token) {
            return Err(HandshakeError::TokenRejected);
        }
        let relay_tag_request = BlockParser::new(&plain)
            .flatten()
            .any(|b| b.block_type() == Some(BlockType::RelayTagRequest));

        self.pq_peer_ek = pq_peer_ek;
        self.x = Some(x);
        self.peer_conn_id = Some(source_conn_id);
        self.peer_relay_tag_request = relay_tag_request;
        self.noise = Some(noise);
        self.version = ver;
        Ok(SessionRequest {
            x,
            source_conn_id,
            token,
            now_secs,
            relay_tag_request,
        })
    }

    /// Builds the SessionCreated datagram.
    pub fn build_session_created(
        &mut self,
        y: StaticSecret,
        packet_num: u32,
        now_ms: u64,
        remote_addr: SocketAddr,
        padding_zeros: usize,
    ) -> Result<Vec<u8>, HandshakeError> {
        assert!(padding_zeros >= 1, "SessionCreated needs a padding block");
        let noise = self.noise.as_mut().ok_or(HandshakeError::TooShort)?;
        let x = self.x.ok_or(HandshakeError::TooShort)?;
        let dest_conn_id = self.peer_conn_id.ok_or(HandshakeError::TooShort)?;
        let y_pub = PublicKey::from(&y);

        let kh2 = kh2_for(noise, b"SessCreateHeader");
        let header = Header::new(
            dest_conn_id,
            packet_num,
            MessageType::SessionCreated,
            [self.version, SSU2_NET_ID, 0],
        );
        let mut headerx = [0u8; SSU2_HEADER_X_LEN];
        headerx[..8].copy_from_slice(&self.source_conn_id.to_le_bytes());
        headerx[8..16].fill(0); // The token field is filled with zeros.
        headerx[16..].copy_from_slice(y_pub.as_bytes());

        // The responder builds the SessionCreated transcript along the same path.
        noise.mix_hash2(&header.encode(), &headerx[..16]); // The second handshake hash, hs2, is marked here.
        noise.mix_hash(&headerx[16..]); // Bob's ephemeral public key, bepk, joins the transcript.
        noise.mix_key(&dh_checked(&y, &x)?);

        // The ekem1 token, present only for PQ handshakes: encapsulation toward
        // Alice's encapsulation key produces a ciphertext that is passed through
        // EncryptAndHash at n = 0 and then hashed, and MixKey absorbs the shared
        // secret, after which the payload sections follow at n = 0 once more.
        let pq_ct_enc = if let Some(ek) = &self.pq_peer_ek {
            let variant = match self.version {
                SSU2_VERSION_MLKEM512 => PqVariant::K512,
                _ => PqVariant::K768,
            };
            let (ct, ss) = match variant {
                PqVariant::K512 => mlkem512_encapsulate(ek).map_err(|_| HandshakeError::Kem)?,
                PqVariant::K768 => mlkem768_encapsulate(ek).map_err(|_| HandshakeError::Kem)?,
            };
            let ct_enc = noise.encrypt(&ct).map_err(|_| HandshakeError::BadAead)?;
            debug_assert_eq!(ct_enc.len(), variant.ct_size() + 16);
            noise.mix_hash(&ct_enc);
            noise.mix_key(&ss);
            Some(ct_enc)
        } else {
            None
        };

        let mut payload = Vec::new();
        payload.extend_from_slice(&datetime_block(now_ms));
        payload.push(BlockType::Address as u8);
        let ad = address_data(remote_addr);
        payload.extend_from_slice(&(ad.len() as u16).to_be_bytes());
        payload.extend_from_slice(&ad);
        if let Some(tag) = self.relay_tag {
            payload.extend_from_slice(&relay_tag_block(tag));
        }
        let mut pad = Vec::with_capacity(3 + padding_zeros);
        pad.push(BlockType::Padding as u8);
        pad.extend_from_slice(&(padding_zeros as u16).to_be_bytes());
        pad.extend(std::iter::repeat_n(0u8, padding_zeros));
        payload.extend_from_slice(&pad);

        let enc = noise
            .encrypt(&payload)
            .map_err(|_| HandshakeError::BadAead)?;
        let m0 = header_mask(
            &self.intro,
            &enc[enc.len() - 24..enc.len() - 12].try_into().unwrap(),
        );
        let m1 = header_mask(&kh2, &enc[enc.len() - 12..].try_into().unwrap());
        let masked = header.masked(&m0, &m1);
        chacha20_xor(&kh2, &[0u8; 12], &mut headerx);
        noise.mix_hash(&enc);

        // On the wire the datagram is header, headerX, ekem1 when PQ is in use, then the encrypted payload and its MAC.
        let mut datagram = Vec::with_capacity(16 + 48 + enc.len());
        datagram.extend_from_slice(&masked.encode());
        datagram.extend_from_slice(&headerx);
        if let Some(ct) = &pq_ct_enc {
            datagram.extend_from_slice(ct);
        }
        datagram.extend_from_slice(&enc);

        self.y = Some(y);
        Ok(datagram)
    }

    /// Processes a SessionConfirmed exchange.
    ///
    /// The `fragments` slice holds one datagram, or both fragments in order for a
    /// fragmented confirmation whose flags are `0x02` and `0x12`. The transcript
    /// and the data-phase keys are committed only after every AEAD tag has
    /// verified, so a single forged fragment cannot break the exchange.
    pub fn process_session_confirmed(
        &mut self,
        fragments: &[&[u8]],
    ) -> Result<SessionConfirmed, HandshakeError> {
        let mut noise = self
            .noise
            .as_ref()
            .ok_or(HandshakeError::TooShort)?
            .clone();
        let y = self.y.clone().ok_or(HandshakeError::TooShort)?;
        let kh2 = kh2_for(&noise, b"SessionConfirmed");

        let f1 = *fragments.first().ok_or(HandshakeError::TooShort)?;
        let h1 = unmask_header(f1, &self.intro, &kh2);
        if h1.ty != MessageType::SessionConfirmed as u8 {
            return Err(HandshakeError::WrongType {
                expected: MessageType::SessionConfirmed as u8,
                got: h1.ty,
            });
        }
        if h1.packet_num != 0 {
            return Err(HandshakeError::NonZeroPacketNum);
        }
        let num_frags = h1.flags[0] & 0x0F;
        let frag_idx = h1.flags[0] >> 4;

        // The parts are reassembled in order: the unmasked header of the first fragment, the static-key part from that fragment, and then each successive chunk.
        let mut combined: Vec<u8> = Vec::new();
        combined.extend_from_slice(&h1.encode());
        combined.extend_from_slice(&f1[SSU2_HEADER_LEN..]);

        // Spec section 4.5 calls for 1 through 15 fragments, each carrying the same
        // total in its low nibble and its own number in the high nibble. Although
        // the transport buffers and orders the fragments, this function still
        // validates their indices before touching any Noise state.
        let total = num_frags as usize;
        if total == 0 {
            return Err(HandshakeError::TooManyFragments { got: num_frags });
        }
        if fragments.len() != total {
            return Err(HandshakeError::FragmentCountMismatch);
        }
        if frag_idx != 0 {
            return Err(HandshakeError::BadFragmentIndex { got: frag_idx });
        }
        if total == 1 {
            if f1.len() < MIN_HANDSHAKE_LEN {
                return Err(HandshakeError::TooShort);
            }
        } else {
            if f1.len() < MIN_FRAGMENT_LEN {
                return Err(HandshakeError::TooShort);
            }
            for (i, f) in fragments.iter().enumerate().skip(1) {
                if f.len() < MIN_FRAGMENT_LEN {
                    return Err(HandshakeError::TooShort);
                }
                let hi = unmask_header(f, &self.intro, &kh2);
                if hi.ty != MessageType::SessionConfirmed as u8 {
                    return Err(HandshakeError::WrongType {
                        expected: MessageType::SessionConfirmed as u8,
                        got: hi.ty,
                    });
                }
                if hi.packet_num != 0 {
                    return Err(HandshakeError::NonZeroPacketNum);
                }
                if hi.flags[0] != ((i as u8) << 4 | num_frags) {
                    return Err(HandshakeError::BadFragmentIndex {
                        got: hi.flags[0] >> 4,
                    });
                }
                combined.extend_from_slice(&f[SSU2_HEADER_LEN..]);
            }
        }

        if combined.len() < MIN_HANDSHAKE_LEN {
            return Err(HandshakeError::TooShort);
        }

        // The transcript for the first part of SessionConfirmed is mixed here.
        noise.mix_hash(&h1.encode());
        let s_bytes = noise
            .decrypt(&combined[16..64])
            .map_err(|_| HandshakeError::BadAead)?;
        noise.mix_hash(&combined[16..64]); // This mix absorbs the ciphertext of part 1.
        let s_arr: [u8; 32] = s_bytes.as_slice().try_into().unwrap();
        let s = PublicKey::from(s_arr);
        noise.mix_key(&dh_checked(&y, &s)?);

        // The second part of the confirmation is decrypted next.
        let enc_part2 = &combined[64..];
        let plain = noise
            .decrypt(enc_part2)
            .map_err(|_| HandshakeError::BadAead)?;
        noise.mix_hash(enc_part2);

        // The first block of the plaintext must be the RouterInfo.
        let first = BlockParser::new(&plain)
            .next()
            .ok_or(HandshakeError::TooShort)?
            .map_err(|_| HandshakeError::TooShort)?;
        if first.ty != BlockType::RouterInfo as u8 {
            return Err(HandshakeError::RouterInfoNotFirst { got: first.ty });
        }
        if first.data.len() < 2 {
            return Err(HandshakeError::RouterInfoTooLong);
        }
        let (flag, frag) = (first.data[0], first.data[1]);
        if frag != 1 {
            return Err(HandshakeError::RouterInfoTooLong);
        }
        // The RouterInfo block is laid out as `[flag][frag][payload]`, and bit 0x02
        // of the flag means the payload is gzip-compressed. A sender switches to
        // gzip whenever the raw RouterInfo does not fit the confirmed packet, so
        // rejecting the flag would break sessions with every peer that holds a large
        // RouterInfo.
        let router_info = if flag & 0x02 != 0 {
            // Decompressed RouterInfos are capped at MAX_RI_BUFFER_SIZE, and the cap is
            // applied while inflating rather than after the whole stream has been read.
            const MAX_RI_BUFFER_SIZE: usize = 65_535;
            match crate::wire::gunzip_capped(&first.data[2..], MAX_RI_BUFFER_SIZE) {
                Ok(decompressed) => decompressed,
                Err(crate::wire::GunzipError::TooLong) => {
                    return Err(HandshakeError::RouterInfoTooLong)
                }
                Err(crate::wire::GunzipError::Invalid) => {
                    return Err(HandshakeError::GzipRouterInfoUnsupported)
                }
            }
        } else {
            first.data[2..].to_vec()
        };
        // With everything verified, the transcript and the data-phase keys are committed.
        let (ab, ba) = derive_ssu2_data_phase_keys(&noise.ck());
        self.noise = Some(noise);
        self.data_keys = Some((ba, ab)); // From Bob's side, the send key is ba.
        Ok(SessionConfirmed {
            s,
            router_info,
            now_secs: parse_datetime(&plain).unwrap_or(0),
        })
    }

    /// The data-phase keys as `(send, recv)`, each consisting of a 32-byte AEAD key and a 32-byte mask key.
    pub fn data_phase_keys(&self) -> Option<([u8; 64], [u8; 64])> {
        self.data_keys
    }

    /// The peer's source connID taken from a SessionRequest headerX without
    /// committing any state, which is useful when answering a Retry after a token
    /// rejection.
    pub fn peer_conn_id_from_request(&self, datagram: &[u8]) -> Option<u64> {
        request_conn_and_token(datagram, &self.intro).map(|(conn, _)| conn)
    }

    /// The fragment layout of a SessionConfirmed datagram, as `(frag_index,
    /// total)` read from the unmasked header flags, or `None` when the datagram
    /// cannot be decoded because it is too short or is not a SessionConfirmed.
    pub fn confirmed_fragment_info(&self, datagram: &[u8]) -> Option<(u8, u8)> {
        let noise = self.noise.as_ref()?;
        let kh2 = kh2_for(noise, b"SessionConfirmed");
        if datagram.len() < 24 {
            return None;
        }
        let header = unmask_header(datagram, &self.intro, &kh2);
        if header.ty != MessageType::SessionConfirmed as u8 {
            return None;
        }
        Some((header.flags[0] >> 4, header.flags[0] & 0x0F))
    }
}

// The out-of-session messages of the handshake follow below.

/// A decoded Retry as Alice sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct RetryInfo {
    pub token: u64,
    /// The destination connection ID echoed by the Retry, which is the
    /// initiator's own source connID from the request it sent and is checked
    /// against the local connID when the Retry is processed.
    pub dest_conn_id: u64,
    pub source_conn_id: u64,
    pub now_secs: u32,
    pub address: Option<SocketAddr>,
    pub termination_reason: Option<u8>,
}

/// The long-header `ver` byte of an inbound SessionRequest or TokenRequest,
/// unmasked with our intro key; the result is `None` when the datagram is too
/// short to carry a long header.
pub fn request_header_version(datagram: &[u8], own_intro: &[u8; 32]) -> Option<u8> {
    if datagram.len() < SSU2_HEADER_LEN + 16 {
        return None;
    }
    Some(unmask_header(datagram, own_intro, own_intro).flags[0])
}

/// Returns `(source connID, token)` from a SessionRequest's headerX.
///
/// The headerX fields are obfuscated with the responder's public intro key under
/// ChaCha20 with a zero nonce, so reading them is not authentication; yet it lets
/// the responder check the token **before** any X25519 or AEAD work is done (spec).
pub fn request_conn_and_token(datagram: &[u8], own_intro: &[u8; 32]) -> Option<(u64, u64)> {
    if datagram.len() < SSU2_HEADER_LEN + SSU2_HEADER_X_LEN {
        return None;
    }
    let mut headerx: Vec<u8> = datagram[16..64].to_vec();
    chacha20_xor(own_intro, &[0u8; 12], &mut headerx);
    Some((
        u64::from_le_bytes(headerx[..8].try_into().unwrap()),
        u64::from_le_bytes(headerx[8..16].try_into().unwrap()),
    ))
}

/// Returns Alice's ephemeral public key `X` from a SessionRequest's headerX.
///
/// Like [`request_conn_and_token`], this is de-obfuscation alone and no
/// authentication; tests use it to prove that a SessionRequest sent after a Retry
/// never reuses the previous ephemeral (spec).
pub fn request_ephemeral(datagram: &[u8], own_intro: &[u8; 32]) -> Option<[u8; 32]> {
    if datagram.len() < SSU2_HEADER_LEN + SSU2_HEADER_X_LEN {
        return None;
    }
    let mut headerx: Vec<u8> = datagram[16..64].to_vec();
    chacha20_xor(own_intro, &[0u8; 12], &mut headerx);
    headerx[16..48].try_into().ok()
}

/// Builds the Retry datagram that Bob sends to Alice.
#[allow(clippy::too_many_arguments)]
pub fn build_retry(
    own_intro: &[u8; 32],
    source_conn_id: u64,
    dest_conn_id: u64,
    packet_num: u32,
    version: u8,
    now_ms: u64,
    remote_addr: SocketAddr,
    termination_reason: Option<u8>,
    token: Option<u64>,
    padding_zeros: usize,
) -> Vec<u8> {
    let header = Header::new(
        dest_conn_id,
        packet_num,
        MessageType::Retry,
        [version, SSU2_NET_ID, 0],
    );
    let mut headerx = [0u8; 16];
    headerx[..8].copy_from_slice(&source_conn_id.to_le_bytes());
    headerx[8..16].copy_from_slice(&token.unwrap_or(0).to_le_bytes());

    let mut payload = Vec::new();
    payload.extend_from_slice(&datetime_block(now_ms));
    payload.push(BlockType::Address as u8);
    let ad = address_data(remote_addr);
    payload.extend_from_slice(&(ad.len() as u16).to_be_bytes());
    payload.extend_from_slice(&ad);
    if let Some(reason) = termination_reason {
        payload.extend_from_slice(&termination_block(reason, 0));
    }
    let mut pad = Vec::with_capacity(3 + padding_zeros);
    pad.push(BlockType::Padding as u8);
    pad.extend_from_slice(&(padding_zeros as u16).to_be_bytes());
    pad.extend(std::iter::repeat_n(0u8, padding_zeros));
    payload.extend_from_slice(&pad);

    let mut aad = Vec::with_capacity(32);
    aad.extend_from_slice(&header.encode());
    aad.extend_from_slice(&headerx);
    let enc = aead_seal(own_intro, &create_nonce(packet_num as u64), &aad, &payload);
    let m0 = header_mask(
        own_intro,
        &enc[enc.len() - 24..enc.len() - 12].try_into().unwrap(),
    );
    let m1 = header_mask(own_intro, &enc[enc.len() - 12..].try_into().unwrap());
    let masked = header.masked(&m0, &m1);
    chacha20_xor(own_intro, &[0u8; 12], &mut headerx);

    let mut datagram = Vec::with_capacity(16 + 16 + enc.len());
    datagram.extend_from_slice(&masked.encode());
    datagram.extend_from_slice(&headerx);
    datagram.extend_from_slice(&enc);
    datagram
}

/// Parses a Retry datagram as Alice receives it.
pub fn parse_retry(peer_intro: &[u8; 32], datagram: &[u8]) -> Result<RetryInfo, HandshakeError> {
    if datagram.len() < MIN_OUT_OF_SESSION_LEN {
        return Err(HandshakeError::TooShort);
    }
    let header = unmask_header(datagram, peer_intro, peer_intro);
    if header.ty != MessageType::Retry as u8 {
        return Err(HandshakeError::WrongType {
            expected: MessageType::Retry as u8,
            got: header.ty,
        });
    }
    let mut headerx: Vec<u8> = datagram[16..32].to_vec();
    chacha20_xor(peer_intro, &[0u8; 12], &mut headerx);
    let source_conn_id = u64::from_le_bytes(headerx[..8].try_into().unwrap());
    let token = u64::from_le_bytes(headerx[8..16].try_into().unwrap());

    let mut aad = Vec::with_capacity(32);
    aad.extend_from_slice(&header.encode());
    aad.extend_from_slice(&headerx);
    let plain = aead_open(
        peer_intro,
        &create_nonce(header.packet_num as u64),
        &aad,
        &datagram[32..],
    )?;

    let mut now_secs = None;
    let mut address = None;
    let mut termination_reason = None;
    for block in BlockParser::new(&plain) {
        let block = block.map_err(|_| HandshakeError::TooShort)?;
        match block.block_type() {
            Some(BlockType::DateTime) if block.data.len() == 4 => {
                now_secs = Some(u32::from_be_bytes(block.data.try_into().unwrap()));
            }
            Some(BlockType::Address) => address = parse_address_data(block.data),
            // A Termination block is recognized only when it carries the full 9 bytes,
            // an 8-byte packet number followed by the reason byte; a shorter block must
            // be ignored rather than indexed, since reading `block.data[8]` used to
            // panic (batch J).
            Some(BlockType::Termination) if block.data.len() >= 9 => {
                termination_reason = Some(block.data[8]);
            }
            _ => {}
        }
    }
    Ok(RetryInfo {
        token,
        dest_conn_id: header.conn_id,
        source_conn_id,
        now_secs: now_secs.unwrap_or(0),
        address,
        termination_reason,
    })
}

/// A decoded TokenRequest as Bob sees it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TokenRequestInfo {
    pub source_conn_id: u64,
    /// The protocol version carried in the long header, from 2 through 4.
    pub version: u8,
    pub now_secs: u32,
}

/// Builds the TokenRequest datagram that Alice sends to Bob.
pub fn build_token_request(
    peer_intro: &[u8; 32],
    source_conn_id: u64,
    dest_conn_id: u64,
    packet_num: u32,
    version: u8,
    now_ms: u64,
) -> Vec<u8> {
    let header = Header::new(
        dest_conn_id,
        packet_num,
        MessageType::TokenRequest,
        [version, SSU2_NET_ID, 0],
    );
    let mut headerx = [0u8; 16];
    headerx[..8].copy_from_slice(&source_conn_id.to_le_bytes());
    headerx[8..16].fill(0); // The headerX token field is left as eight zero bytes.

    let mut payload = Vec::new();
    payload.extend_from_slice(&datetime_block(now_ms));
    payload.push(BlockType::Padding as u8);
    payload.extend_from_slice(&15u16.to_be_bytes());
    payload.extend(std::iter::repeat_n(0u8, 15));

    let mut aad = Vec::with_capacity(32);
    aad.extend_from_slice(&header.encode());
    aad.extend_from_slice(&headerx);
    let enc = aead_seal(peer_intro, &create_nonce(packet_num as u64), &aad, &payload);
    let m0 = header_mask(
        peer_intro,
        &enc[enc.len() - 24..enc.len() - 12].try_into().unwrap(),
    );
    let m1 = header_mask(peer_intro, &enc[enc.len() - 12..].try_into().unwrap());
    let masked = header.masked(&m0, &m1);
    chacha20_xor(peer_intro, &[0u8; 12], &mut headerx);

    let mut datagram = Vec::with_capacity(16 + 16 + enc.len());
    datagram.extend_from_slice(&masked.encode());
    datagram.extend_from_slice(&headerx);
    datagram.extend_from_slice(&enc);
    datagram
}

/// Parses a TokenRequest datagram as Bob receives it.
pub fn parse_token_request(
    own_intro: &[u8; 32],
    datagram: &[u8],
) -> Result<TokenRequestInfo, HandshakeError> {
    if datagram.len() < MIN_OUT_OF_SESSION_LEN {
        return Err(HandshakeError::TooShort);
    }
    let header = unmask_header(datagram, own_intro, own_intro);
    if header.ty != MessageType::TokenRequest as u8 {
        return Err(HandshakeError::WrongType {
            expected: MessageType::TokenRequest as u8,
            got: header.ty,
        });
    }
    if !(SSU2_VERSION_CLASSIC..=SSU2_VERSION_MLKEM768).contains(&header.flags[0]) {
        return Err(HandshakeError::BadVersion {
            got: header.flags[0],
        });
    }
    let mut headerx: Vec<u8> = datagram[16..32].to_vec();
    chacha20_xor(own_intro, &[0u8; 12], &mut headerx);
    let source_conn_id = u64::from_le_bytes(headerx[..8].try_into().unwrap());

    let mut aad = Vec::with_capacity(32);
    aad.extend_from_slice(&header.encode());
    aad.extend_from_slice(&headerx);
    let plain = aead_open(
        own_intro,
        &create_nonce(header.packet_num as u64),
        &aad,
        &datagram[32..],
    )?;
    Ok(TokenRequestInfo {
        source_conn_id,
        version: header.flags[0],
        now_secs: parse_datetime(&plain).unwrap_or(0),
    })
}

#[cfg(test)]
mod tests;
