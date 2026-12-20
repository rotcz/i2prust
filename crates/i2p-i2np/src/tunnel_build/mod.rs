//! Standard I2P tunnel build records.
//!
//! # Request record (528 bytes) `[to-peer hash:16][encrypted:512]`, where the encrypted
//! section is `[ephemeral X25519 pub:32][AEAD(464-byte cleartext):480]` under the
//! Noise_N_25519_ChaChaPoly_SHA256 pattern:
//!
//! * `ck = "Noise_N_25519_ChaChaPoly_SHA256" || 0x00` (32 bytes)
//! * `h  = SHA256(hh || hop_static_pub)`
//! * `h  = SHA256(h || sepk)`, `ck = HKDF(ck, x25519(sesk, hop_pub), "", 64)`
//! * AEAD with `key = ck[32..64]`, nonce = 0, AAD = `h`
//! * `h  = SHA256(h || ciphertext)` (final state used for the reply)
//!
//! # Reply onion At build time the creator CBC-DECRYPTS the records after hop `k` with
//! hop `k`'s reply key, for all hops. Each responding or forwarding hop CBC-ENCRYPTS
//! every record except its own with its reply key, and AEAD-encrypts its own with key
//! `ck[0..32]`, AAD equal to the final `h`, nonce 0, the tag at `[512..528]`, and the
//! return code at `[511]`. The creator unwinds with the mirror image: AEAD-decrypt hop
//! `k`'s record with its saved state, then CBC-decrypt all earlier records with hop
//! `k`'s reply key, for `k = n-1 .. 0`.

use aes::Aes256;
use cbc::cipher::block_padding::NoPadding;
use cbc::cipher::{BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use cbc::{Decryptor, Encryptor};
use chacha20poly1305::aead::{Aead, Payload};
use chacha20poly1305::{ChaCha20Poly1305, KeyInit};
use rand::CryptoRng;
use rand::Rng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop};

/// This constant fixes the size of a long ECIES tunnel build record at 528 bytes.
pub const TUNNEL_BUILD_RECORD_SIZE: usize = 528;
/// This constant gives the offset of the 16-byte to-peer ident-hash prefix.
pub const BUILD_REQUEST_RECORD_TO_PEER_OFFSET: usize = 0;
/// This constant gives the offset at which the encrypted section begins.
pub const BUILD_REQUEST_RECORD_ENCRYPTED_OFFSET: usize = 16;
/// This constant fixes the request cleartext size at 464 bytes.
pub const ECIES_BUILD_REQUEST_RECORD_CLEAR_TEXT_SIZE: usize = 464;
/// This constant places the return code at offset 511 inside a decrypted response
/// record.
pub const ECIES_BUILD_RESPONSE_RECORD_RET_OFFSET: usize = 511;

/// These constants give the offsets of the cleartext fields: the receive tunnel, the
/// next tunnel, and the next ident.
pub const OFF_RECEIVE_TUNNEL: usize = 0;
pub const OFF_NEXT_TUNNEL: usize = 4;
pub const OFF_NEXT_IDENT: usize = 8;
pub const OFF_LAYER_KEY: usize = 40;
pub const OFF_IV_KEY: usize = 72;
pub const OFF_REPLY_KEY: usize = 104;
pub const OFF_REPLY_IV: usize = 136;
pub const OFF_FLAG: usize = 152;
pub const OFF_MORE_FLAGS: usize = 153;
pub const OFF_REQUEST_TIME: usize = 156;
pub const OFF_REQUEST_EXPIRATION: usize = 160;
pub const OFF_SEND_MSG_ID: usize = 164;
pub const OFF_PADDING: usize = 168;

/// These constants define the gateway and endpoint flags that mark a hop's position in
/// the build.
pub const TUNNEL_BUILD_RECORD_GATEWAY_FLAG: u8 = 0x80;
pub const TUNNEL_BUILD_RECORD_ENDPOINT_FLAG: u8 = 0x40;

/// These constants name the build response return codes used for ECIES records.
pub const BUILD_RET_SUCCESS: u8 = 0;
pub const BUILD_RET_REJECTED: u8 = 30; // Code 30 means the hop declined, often for bandwidth reasons.

/// This constant holds the Noise_N protocol name with its terminating NUL, the 32-byte
/// initial chaining key.
pub const NOISE_N_PROTOCOL: &[u8; 32] = b"Noise_N_25519_ChaChaPoly_SHA256\0";
/// This constant holds the published value
/// `SHA256("Noise_N_25519_ChaChaPoly_SHA256" || 0x00)`.
pub const NOISE_N_HH: [u8; 32] = [
    0x69, 0x4d, 0x52, 0x44, 0x5a, 0x27, 0xd9, 0xad, 0xfa, 0xd2, 0x9c, 0x76, 0x32, 0x39, 0x5d, 0xc1,
    0xe4, 0x35, 0x4c, 0x69, 0xb4, 0xf9, 0x2e, 0xac, 0x8a, 0x1e, 0xe4, 0x6a, 0x9e, 0xd2, 0x15, 0x54,
];

/// This constant sets the request expiration added to the request time at 600 seconds.
pub const REQUEST_EXPIRATION_SECS: u32 = 600;

/// This constant names the Proposal 168 request option key `m`, the minimum required
/// bandwidth in KBps.
pub const PROP168_MIN_BW_KEY: &str = "m";
/// This constant names the Proposal 168 request option key `r`, the requested bandwidth
/// in KBps.
pub const PROP168_REQ_BW_KEY: &str = "r";
/// This constant names the Proposal 168 request option key `l`, the inbound gateway
/// bandwidth limit in KBps, used only at the gateway.
pub const PROP168_LIMIT_BW_KEY: &str = "l";
/// This constant names the Proposal 168 response option key `b`, the hop's estimated
/// available bandwidth in KBps.
pub const PROP168_AVAIL_BW_KEY: &str = "b";

/// This struct holds the Proposal 168 tunnel build request bandwidth parameters, in
/// KBps.
///
/// They travel in the I2P Mapping at offset 168 (`OFF_PADDING`) for long ECIES build
/// records and at offset 56 (`SHORT_REQUEST_RECORD_PADDING_OFFSET`) for short records.
/// Every specified value is a positive integer in KBps satisfying `m <= r <= l`, with
/// `l` applicable only at inbound gateways.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Zeroize)]
pub struct TunnelBandwidthRequest {
    /// This field holds the minimum required bandwidth in KBps, carried under `m`.
    pub min_kbps: Option<u32>,
    /// This field holds the requested bandwidth in KBps, carried under `r`.
    pub req_kbps: Option<u32>,
    /// This field holds the inbound gateway's bandwidth limit in KBps, carried under
    /// `l` and honoured only at the gateway.
    pub limit_kbps: Option<u32>,
}

impl TunnelBandwidthRequest {
    /// Reports whether no Proposal 168 parameter is set at all.
    pub fn is_empty(&self) -> bool {
        self.min_kbps.is_none() && self.req_kbps.is_none() && self.limit_kbps.is_none()
    }

    /// Reports whether the creator asked for a bandwidth response by setting `m` or
    /// `r`.
    pub fn expects_reply_bandwidth(&self) -> bool {
        self.min_kbps.is_some() || self.req_kbps.is_some()
    }

    /// Validates the Proposal 168 invariants: every applicable field is positive, and
    /// `m <= r <= l` holds, with `l` applying only when `is_gateway` is true.
    pub fn validate(&self, is_gateway: bool) -> Result<(), &'static str> {
        if let Some(m) = self.min_kbps {
            if m == 0 {
                return Err("prop168: minimum bandwidth m must be > 0");
            }
        }
        if let Some(r) = self.req_kbps {
            if r == 0 {
                return Err("prop168: requested bandwidth r must be > 0");
            }
        }
        if is_gateway {
            if let Some(l) = self.limit_kbps {
                if l == 0 {
                    return Err("prop168: limit bandwidth l must be > 0");
                }
            }
        }
        if let (Some(m), Some(r)) = (self.min_kbps, self.req_kbps) {
            if m > r {
                return Err("prop168: m must be <= r");
            }
        }
        if is_gateway {
            if let Some(l) = self.limit_kbps {
                if let Some(m) = self.min_kbps {
                    if m > l {
                        return Err("prop168: m must be <= l");
                    }
                }
                if let Some(r) = self.req_kbps {
                    if r > l {
                        return Err("prop168: r must be <= l");
                    }
                }
            }
        }
        Ok(())
    }

    /// Encodes the Proposal 168 options into an I2P Mapping (`[size:2 BE]...`), sorted
    /// lexicographically as `l`, `m`, `r`. The `limit_kbps` option is written only when
    /// `is_gateway` is true.
    pub fn encode_mapping(&self, is_gateway: bool, max_bytes: usize) -> Option<Vec<u8>> {
        let l_str = if is_gateway {
            self.limit_kbps.filter(|&v| v > 0).map(|v| v.to_string())
        } else {
            None
        };
        let m_str = self.min_kbps.filter(|&v| v > 0).map(|v| v.to_string());
        let r_str = self.req_kbps.filter(|&v| v > 0).map(|v| v.to_string());
        let mut entries: Vec<(&str, &str)> = Vec::with_capacity(3);
        if let Some(ref v) = l_str {
            entries.push((PROP168_LIMIT_BW_KEY, v.as_str()));
        }
        if let Some(ref v) = m_str {
            entries.push((PROP168_MIN_BW_KEY, v.as_str()));
        }
        if let Some(ref v) = r_str {
            entries.push((PROP168_REQ_BW_KEY, v.as_str()));
        }
        encode_build_options_mapping(&entries, max_bytes)
    }

    /// Parses Proposal 168 options from an I2P Mapping slice inside a build request
    /// cleartext. Unknown keys are ignored; malformed framing, non-positive integers,
    /// or a violated `m <= r <= l` ordering returns `Err`.
    pub fn decode_mapping(buf: &[u8], is_gateway: bool) -> Result<Self, &'static str> {
        let entries = decode_build_options_mapping(buf)?;
        let mut req = Self::default();
        for (k, v) in entries {
            match k.as_str() {
                PROP168_MIN_BW_KEY => {
                    let parsed = parse_prop168_kbps(&v)?;
                    req.min_kbps = Some(parsed);
                }
                PROP168_REQ_BW_KEY => {
                    let parsed = parse_prop168_kbps(&v)?;
                    req.req_kbps = Some(parsed);
                }
                PROP168_LIMIT_BW_KEY if is_gateway => {
                    let parsed = parse_prop168_kbps(&v)?;
                    req.limit_kbps = Some(parsed);
                }
                _ => {}
            }
        }
        req.validate(is_gateway)?;
        Ok(req)
    }
}

/// The decoded result of one build reply record: a return code and, when offered, the
/// Proposal 168 available bandwidth `b` in KBps.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BuildReplyRecord {
    /// This field carries the hop's return code: zero accepts, 30 rejects, and `0xFF`
    /// marks a non-real slot.
    pub ret: u8,
    /// This field carries the estimated available bandwidth in KBps that the reply
    /// Mapping advertises under `b`.
    pub avail_bw_kbps: Option<u32>,
}

fn parse_prop168_kbps(raw: &str) -> Result<u32, &'static str> {
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err("prop168: bandwidth value is not an unsigned integer");
    }
    let val: u32 = raw
        .parse()
        .map_err(|_| "prop168: bandwidth value out of range")?;
    if val == 0 {
        return Err("prop168: bandwidth value must be > 0");
    }
    Ok(val)
}

/// Encodes key and value pairs into the I2P Mapping wire format,
/// `[body_len:2 BE]([klen:1][k][=][vlen:1][v][;])*`, sorted by key.
pub fn encode_build_options_mapping(entries: &[(&str, &str)], max_bytes: usize) -> Option<Vec<u8>> {
    if max_bytes < 2 {
        return None;
    }
    let mut sorted: Vec<(&str, &str)> = entries.to_vec();
    sorted.sort_by(|a, b| a.0.as_bytes().cmp(b.0.as_bytes()));
    let mut body = Vec::new();
    for (k, v) in sorted {
        let kb = k.as_bytes();
        let vb = v.as_bytes();
        if kb.len() > u8::MAX as usize || vb.len() > u8::MAX as usize {
            return None;
        }
        body.push(kb.len() as u8);
        body.extend_from_slice(kb);
        body.push(b'=');
        body.push(vb.len() as u8);
        body.extend_from_slice(vb);
        body.push(b';');
    }
    if body.len() > u16::MAX as usize || 2 + body.len() > max_bytes {
        return None;
    }
    let mut out = Vec::with_capacity(2 + body.len());
    out.extend_from_slice(&(body.len() as u16).to_be_bytes());
    out.extend_from_slice(&body);
    Some(out)
}

/// Decodes an I2P Mapping beginning at `buf[0..]` inside a build record.
pub fn decode_build_options_mapping(buf: &[u8]) -> Result<Vec<(String, String)>, &'static str> {
    if buf.len() < 2 {
        return Err("options mapping truncated");
    }
    let body_len = u16::from_be_bytes([buf[0], buf[1]]) as usize;
    if 2 + body_len > buf.len() {
        return Err("options mapping exceeds record bounds");
    }
    let body = &buf[2..2 + body_len];
    let mut pos = 0usize;
    let mut out = Vec::new();
    while pos < body.len() {
        let klen = body[pos] as usize;
        pos += 1;
        if pos + klen + 1 > body.len() {
            return Err("options mapping key truncated");
        }
        let key = std::str::from_utf8(&body[pos..pos + klen])
            .map_err(|_| "options mapping key not utf8")?
            .to_string();
        pos += klen;
        if body[pos] != b'=' {
            return Err("options mapping missing '='");
        }
        pos += 1;
        if pos >= body.len() {
            return Err("options mapping value length missing");
        }
        let vlen = body[pos] as usize;
        pos += 1;
        if pos + vlen + 1 > body.len() {
            return Err("options mapping value truncated");
        }
        let val = std::str::from_utf8(&body[pos..pos + vlen])
            .map_err(|_| "options mapping value not utf8")?
            .to_string();
        pos += vlen;
        if body[pos] != b';' {
            return Err("options mapping missing ';'");
        }
        pos += 1;
        out.push((key, val));
    }
    Ok(out)
}

fn decode_reply_avail_bw(mapping_area: &[u8]) -> Option<u32> {
    let entries = decode_build_options_mapping(mapping_area).ok()?;
    for (k, v) in entries {
        if k == PROP168_AVAIL_BW_KEY {
            return parse_prop168_kbps(&v).ok();
        }
    }
    None
}

// The types below hold the cleartext of long and short build records.

/// This struct holds the decoded cleartext of a long build request, 464 bytes.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct BuildRequestCleartext {
    pub tunnel_id: u32,
    pub next_tunnel_id: u32,
    pub next_ident: [u8; 32],
    pub layer_key: [u8; 32],
    pub iv_key: [u8; 32],
    pub reply_key: [u8; 32],
    pub reply_iv: [u8; 16],
    pub flags: u8,
    pub request_time_minutes: u32,
    pub request_expiration_secs: u32,
    pub send_msg_id: u32,
    /// This field holds the parsed Proposal 168 bandwidth parameters from the options
    /// Mapping at offset `OFF_PADDING` (168).
    pub bandwidth: TunnelBandwidthRequest,
    /// This flag is true when the options Mapping was malformed or violated the
    /// Proposal 168 constraints of positive integers and `m <= r <= l`; transit
    /// handlers then reply with `BUILD_RET_REJECTED`, which is 30.
    pub options_invalid: bool,
}

impl BuildRequestCleartext {
    pub fn is_gateway(&self) -> bool {
        self.flags & TUNNEL_BUILD_RECORD_GATEWAY_FLAG != 0
    }

    pub fn is_endpoint(&self) -> bool {
        self.flags & TUNNEL_BUILD_RECORD_ENDPOINT_FLAG != 0
    }

    /// Returns the validated Proposal 168 bandwidth request this record carries.
    pub fn bandwidth_request(&self) -> Result<TunnelBandwidthRequest, &'static str> {
        if self.options_invalid {
            return Err("prop168: invalid build request options");
        }
        self.bandwidth.validate(self.is_gateway())?;
        Ok(self.bandwidth)
    }

    pub fn encode(&self) -> [u8; ECIES_BUILD_REQUEST_RECORD_CLEAR_TEXT_SIZE] {
        let mut b = [0u8; ECIES_BUILD_REQUEST_RECORD_CLEAR_TEXT_SIZE];
        b[OFF_RECEIVE_TUNNEL..OFF_NEXT_TUNNEL].copy_from_slice(&self.tunnel_id.to_be_bytes());
        b[OFF_NEXT_TUNNEL..OFF_NEXT_IDENT].copy_from_slice(&self.next_tunnel_id.to_be_bytes());
        b[OFF_NEXT_IDENT..OFF_LAYER_KEY].copy_from_slice(&self.next_ident);
        b[OFF_LAYER_KEY..OFF_IV_KEY].copy_from_slice(&self.layer_key);
        b[OFF_IV_KEY..OFF_REPLY_KEY].copy_from_slice(&self.iv_key);
        b[OFF_REPLY_KEY..OFF_REPLY_IV].copy_from_slice(&self.reply_key);
        b[OFF_REPLY_IV..OFF_FLAG].copy_from_slice(&self.reply_iv);
        b[OFF_FLAG] = self.flags;
        b[OFF_MORE_FLAGS..OFF_REQUEST_TIME].fill(0); // The more-flags bytes remain zero.
        b[OFF_REQUEST_TIME..OFF_REQUEST_EXPIRATION]
            .copy_from_slice(&self.request_time_minutes.to_be_bytes());
        b[OFF_REQUEST_EXPIRATION..OFF_SEND_MSG_ID]
            .copy_from_slice(&self.request_expiration_secs.to_be_bytes());
        b[OFF_SEND_MSG_ID..OFF_PADDING].copy_from_slice(&self.send_msg_id.to_be_bytes());
        if let Some(opts) = self.bandwidth.encode_mapping(
            self.is_gateway(),
            ECIES_BUILD_REQUEST_RECORD_CLEAR_TEXT_SIZE - OFF_PADDING,
        ) {
            b[OFF_PADDING..OFF_PADDING + opts.len()].copy_from_slice(&opts);
        }
        b
    }

    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() != ECIES_BUILD_REQUEST_RECORD_CLEAR_TEXT_SIZE {
            return None;
        }
        let mut next_ident = [0u8; 32];
        next_ident.copy_from_slice(&b[OFF_NEXT_IDENT..OFF_LAYER_KEY]);
        let mut layer_key = [0u8; 32];
        layer_key.copy_from_slice(&b[OFF_LAYER_KEY..OFF_IV_KEY]);
        let mut iv_key = [0u8; 32];
        iv_key.copy_from_slice(&b[OFF_IV_KEY..OFF_REPLY_KEY]);
        let mut reply_key = [0u8; 32];
        reply_key.copy_from_slice(&b[OFF_REPLY_KEY..OFF_REPLY_IV]);
        let mut reply_iv = [0u8; 16];
        reply_iv.copy_from_slice(&b[OFF_REPLY_IV..OFF_FLAG]);
        let flags = b[OFF_FLAG];
        let is_gateway = flags & TUNNEL_BUILD_RECORD_GATEWAY_FLAG != 0;
        let (bandwidth, options_invalid) =
            match TunnelBandwidthRequest::decode_mapping(&b[OFF_PADDING..], is_gateway) {
                Ok(bw) => (bw, false),
                Err(_) => (TunnelBandwidthRequest::default(), true),
            };
        Some(Self {
            tunnel_id: u32::from_be_bytes(
                b[OFF_RECEIVE_TUNNEL..OFF_NEXT_TUNNEL].try_into().unwrap(),
            ),
            next_tunnel_id: u32::from_be_bytes(
                b[OFF_NEXT_TUNNEL..OFF_NEXT_IDENT].try_into().unwrap(),
            ),
            next_ident,
            layer_key,
            iv_key,
            reply_key,
            reply_iv,
            flags,
            request_time_minutes: u32::from_be_bytes(
                b[OFF_REQUEST_TIME..OFF_REQUEST_EXPIRATION]
                    .try_into()
                    .unwrap(),
            ),
            request_expiration_secs: u32::from_be_bytes(
                b[OFF_REQUEST_EXPIRATION..OFF_SEND_MSG_ID]
                    .try_into()
                    .unwrap(),
            ),
            send_msg_id: u32::from_be_bytes(b[OFF_SEND_MSG_ID..OFF_PADDING].try_into().unwrap()),
            bandwidth,
            options_invalid,
        })
    }
}

// The Noise_N state and key derivation helpers follow.

/// This struct holds the Noise_N symmetric state kept after one hop processes its
/// record.
#[derive(Clone, Debug, PartialEq, Eq, Zeroize, ZeroizeOnDrop)]
pub struct HopState {
    /// This field holds the current chaining key, 32 bytes long.
    pub ck: [u8; 32],
    /// This field holds the current transcript hash, 32 bytes long.
    pub h: [u8; 32],
}

pub(crate) fn mix_hash(h: &mut [u8; 32], data: &[u8]) {
    let mut hasher = Sha256::new();
    hasher.update(*h);
    hasher.update(data);
    *h = hasher.finalize().into();
}

/// Derives `ck = HKDF(ck, shared_secret, "", 64)` and returns the AEAD key
/// `ck[32..64]`.
pub(crate) fn mix_key(ck: &mut [u8; 32], shared_secret: &[u8; 32]) -> [u8; 32] {
    let mut out = [0u8; 64];
    i2p_crypto::hkdf_sha256(ck, shared_secret, b"", &mut out).expect("hkdf expand 64");
    ck.copy_from_slice(&out[..32]);
    let mut key = [0u8; 32];
    key.copy_from_slice(&out[32..]);
    out.zeroize();
    key
}

pub(crate) fn init_noise_n(hop_pub: &[u8; 32]) -> HopState {
    let mut ck = [0u8; 32];
    ck.copy_from_slice(NOISE_N_PROTOCOL);
    let mut h = NOISE_N_HH;
    mix_hash(&mut h, hop_pub);
    HopState { ck, h }
}

const ZERO_NONCE: [u8; 12] = [0u8; 12];

// The hop descriptions and routines that encrypt and decrypt build records follow.

/// This struct describes one hop of a tunnel build request, as the creator sees it.
#[derive(Clone, Debug)]
pub struct BuildHop {
    /// This field holds the hop's ident hash, of which the record carries the first 16
    /// bytes.
    pub to_peer: [u8; 32],
    /// This field holds the hop's static X25519 encryption public key.
    pub encryption_pub: [u8; 32],
    /// This field holds the tunnel id the hop listens on.
    pub tunnel_id: u32,
    /// This field holds the tunnel id at the next hop, zero for the endpoint.
    pub next_tunnel_id: u32,
    /// This field holds the next hop's ident hash, which for the endpoint is the
    /// creator and reply target.
    pub next_ident: [u8; 32],
    pub is_gateway: bool,
    pub is_endpoint: bool,
}

/// This struct describes one encrypted hop: its record, the Noise state kept for the
/// reply, its reply key and IV, and the tunnel layer keys.
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct EncryptedHop {
    pub record: [u8; TUNNEL_BUILD_RECORD_SIZE],
    pub state: HopState,
    pub reply_key: [u8; 32],
    pub reply_iv: [u8; 16],
    pub layer_key: [u8; 32],
    pub layer_iv_key: [u8; 32],
}

/// Encrypts one long build-request record under the Noise_N handshake.
pub fn encrypt_request_record<R: Rng + CryptoRng>(
    hop: &BuildHop,
    reply_msg_id: u32,
    request_time_minutes: u32,
    rng: &mut R,
) -> EncryptedHop {
    encrypt_request_record_with_options(
        hop,
        reply_msg_id,
        request_time_minutes,
        TunnelBandwidthRequest::default(),
        rng,
    )
}

/// Encrypts one long build-request record with optional Proposal 168 bandwidth
/// parameters: `m`, `r`, and `l` for an inbound gateway.
pub fn encrypt_request_record_with_options<R: Rng + CryptoRng>(
    hop: &BuildHop,
    reply_msg_id: u32,
    request_time_minutes: u32,
    bandwidth: TunnelBandwidthRequest,
    rng: &mut R,
) -> EncryptedHop {
    let mut record = [0u8; TUNNEL_BUILD_RECORD_SIZE];
    rng.fill_bytes(&mut record);
    record[..16].copy_from_slice(&hop.to_peer[..16]);

    let mut state = init_noise_n(&hop.encryption_pub);
    let sesk = StaticSecret::random_from_rng(&mut *rng);
    let sepk = PublicKey::from(&sesk);
    record[16..48].copy_from_slice(sepk.as_bytes());
    mix_hash(&mut state.h, sepk.as_bytes());
    let shared = sesk.diffie_hellman(&PublicKey::from(hop.encryption_pub));
    let mut key = mix_key(&mut state.ck, shared.as_bytes());

    let mut layer_key = [0u8; 32];
    let mut iv_key = [0u8; 32];
    let mut reply_key = [0u8; 32];
    let mut reply_iv = [0u8; 16];
    rng.fill_bytes(&mut layer_key);
    rng.fill_bytes(&mut iv_key);
    rng.fill_bytes(&mut reply_key);
    rng.fill_bytes(&mut reply_iv);

    let mut flags = 0u8;
    if hop.is_gateway {
        flags |= TUNNEL_BUILD_RECORD_GATEWAY_FLAG;
    }
    if hop.is_endpoint {
        flags |= TUNNEL_BUILD_RECORD_ENDPOINT_FLAG;
    }
    let mut clear = BuildRequestCleartext {
        tunnel_id: hop.tunnel_id,
        next_tunnel_id: hop.next_tunnel_id,
        next_ident: hop.next_ident,
        layer_key,
        iv_key,
        reply_key,
        reply_iv,
        flags,
        request_time_minutes,
        request_expiration_secs: REQUEST_EXPIRATION_SECS,
        send_msg_id: reply_msg_id,
        bandwidth,
        options_invalid: false,
    }
    .encode();

    let cipher = ChaCha20Poly1305::new((&key).into());
    let ct = cipher
        .encrypt(
            (&ZERO_NONCE).into(),
            Payload {
                msg: &clear,
                aad: &state.h,
            },
        )
        .expect("valid ChaCha20Poly1305 input");
    key.zeroize();
    clear.zeroize();
    record[48..].copy_from_slice(&ct); // The 464-byte cleartext and 16-byte tag fill the 480-byte ciphertext area.
    mix_hash(&mut state.h, &record[48..]);

    EncryptedHop {
        record,
        state,
        reply_key,
        reply_iv,
        layer_key,
        layer_iv_key: iv_key,
    }
}

/// Decrypts a long build-request record with our static key. The caller checks the
/// `to_peer` prefix before calling.
pub fn decrypt_request_record(
    record: &[u8; TUNNEL_BUILD_RECORD_SIZE],
    static_secret: &StaticSecret,
) -> Option<(BuildRequestCleartext, HopState)> {
    let mut state = init_noise_n(PublicKey::from(static_secret).as_bytes());
    let sepk = &record[16..48];
    mix_hash(&mut state.h, sepk);
    let sepk_arr: [u8; 32] = sepk.try_into().ok()?;
    let mut shared = i2p_crypto::x25519_agree_checked(static_secret, &PublicKey::from(sepk_arr))?;
    let mut key = mix_key(&mut state.ck, &shared);
    shared.zeroize();

    let cipher = ChaCha20Poly1305::new((&key).into());
    key.zeroize();
    let ct = &record[48..];
    let mut plain = cipher
        .decrypt(
            (&ZERO_NONCE).into(),
            Payload {
                msg: ct,
                aad: &state.h,
            },
        )
        .ok()?;
    mix_hash(&mut state.h, ct);
    let clear = BuildRequestCleartext::decode(&plain);
    plain.zeroize();
    Some((clear?, state))
}

// The short 218-byte build record layout and its helpers follow.

/// This constant fixes `SHORT_REQUEST_RECORD_CLEAR_TEXT_SIZE` at 154 bytes.
pub const SHORT_REQUEST_RECORD_CLEAR_TEXT_SIZE: usize = 154;
/// This constant gives the offset of the to-peer ident-hash prefix, 16 bytes before the
/// encrypted area.
pub const SHORT_REQUEST_RECORD_TO_PEER_OFFSET: usize = 0;
/// This constant gives the offset of the encrypted area holding the ephemeral public
/// key and the AEAD output.
pub const SHORT_REQUEST_RECORD_ENCRYPTED_OFFSET: usize = 16;
/// This constant gives the cleartext offset of the tunnel id this hop listens on.
pub const SHORT_REQUEST_RECORD_RECEIVE_TUNNEL_OFFSET: usize = 0;
/// This constant gives the cleartext offset of the next hop's receive id.
pub const SHORT_REQUEST_RECORD_NEXT_TUNNEL_OFFSET: usize = 4;
/// This constant gives the cleartext offset of the next hop's ident hash, or of the
/// reply route at the endpoint.
pub const SHORT_REQUEST_RECORD_NEXT_IDENT_OFFSET: usize = 8;
/// This constant gives the cleartext offset of the gateway and endpoint flags byte.
pub const SHORT_REQUEST_RECORD_FLAG_OFFSET: usize = 40;
/// This constant gives the offset of the two more-flags bytes, kept at zero for
/// compatibility.
pub const SHORT_REQUEST_RECORD_MORE_FLAGS_OFFSET: usize = 41;
/// This constant gives the offset of the layer encryption type field, where zero means
/// AES256.
pub const SHORT_REQUEST_RECORD_LAYER_ENCRYPTION_TYPE: usize = 43;
/// This constant gives the offset of the request time, counted in minutes since the
/// epoch.
pub const SHORT_REQUEST_RECORD_REQUEST_TIME_OFFSET: usize = 44;
/// This constant gives the offset of the request expiration, counted in seconds.
pub const SHORT_REQUEST_RECORD_REQUEST_EXPIRATION_OFFSET: usize = 48;
/// This constant gives the offset of the reply message id, which goes into the response
/// header.
pub const SHORT_REQUEST_RECORD_SEND_MSG_ID_OFFSET: usize = 52;
/// This constant gives the offset of the zero padding area.
pub const SHORT_REQUEST_RECORD_PADDING_OFFSET: usize = 56;
/// This constant gives the offset of the two-byte response options field, which the
/// responder fills.
pub const SHORT_RESPONSE_RECORD_OPTIONS_OFFSET: usize = 0;
/// This constant gives the offset of the response return code, the last cleartext byte.
pub const SHORT_RESPONSE_RECORD_RET_OFFSET: usize = 201;

/// This struct holds the cleartext of a short tunnel build request record.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ShortRequestCleartext {
    /// This field holds the tunnel id this hop listens on.
    pub tunnel_id: u32,
    /// This field holds the receive id the next hop expects.
    pub next_tunnel_id: u32,
    /// This field holds the next hop's ident hash, which is the reply route for the
    /// endpoint.
    pub next_ident: [u8; 32],
    /// This byte combines the gateway flag `0x80` and the endpoint flag `0x40`.
    pub flags: u8,
    /// This field holds the layer encryption type at offset 43, where zero means
    /// AES256. A transit hop rejects any other value.
    pub layer_encryption_type: u8,
    /// This field holds the request time in minutes since the epoch.
    pub request_time_minutes: u32,
    /// This field holds the expiration in seconds.
    pub request_expiration_secs: u32,
    /// This field holds the message id for the reply.
    pub send_msg_id: u32,
    /// This field holds the parsed Proposal 168 bandwidth parameters from the options
    /// Mapping at offset `SHORT_REQUEST_RECORD_PADDING_OFFSET` (56).
    pub bandwidth: TunnelBandwidthRequest,
    /// This flag is true when the options Mapping was malformed or violated the
    /// Proposal 168 constraints.
    pub options_invalid: bool,
}

impl ShortRequestCleartext {
    /// Reports whether this hop is the tunnel gateway.
    pub fn is_gateway(&self) -> bool {
        self.flags & TUNNEL_BUILD_RECORD_GATEWAY_FLAG != 0
    }

    /// Reports whether this hop is the tunnel endpoint, the last hop.
    pub fn is_endpoint(&self) -> bool {
        self.flags & TUNNEL_BUILD_RECORD_ENDPOINT_FLAG != 0
    }

    /// Returns the validated Proposal 168 bandwidth request this short record carries.
    pub fn bandwidth_request(&self) -> Result<TunnelBandwidthRequest, &'static str> {
        if self.options_invalid {
            return Err("prop168: invalid short build request options");
        }
        self.bandwidth.validate(self.is_gateway())?;
        Ok(self.bandwidth)
    }

    /// Encodes the record into the 154-byte cleartext layout.
    pub fn encode(&self) -> [u8; SHORT_REQUEST_RECORD_CLEAR_TEXT_SIZE] {
        let mut b = [0u8; SHORT_REQUEST_RECORD_CLEAR_TEXT_SIZE];
        b[SHORT_REQUEST_RECORD_RECEIVE_TUNNEL_OFFSET
            ..SHORT_REQUEST_RECORD_RECEIVE_TUNNEL_OFFSET + 4]
            .copy_from_slice(&self.tunnel_id.to_be_bytes());
        b[SHORT_REQUEST_RECORD_NEXT_TUNNEL_OFFSET..SHORT_REQUEST_RECORD_NEXT_TUNNEL_OFFSET + 4]
            .copy_from_slice(&self.next_tunnel_id.to_be_bytes());
        b[SHORT_REQUEST_RECORD_NEXT_IDENT_OFFSET..SHORT_REQUEST_RECORD_NEXT_IDENT_OFFSET + 32]
            .copy_from_slice(&self.next_ident);
        b[SHORT_REQUEST_RECORD_FLAG_OFFSET] = self.flags;
        // The two more-flags bytes stay zero.
        b[SHORT_REQUEST_RECORD_LAYER_ENCRYPTION_TYPE] = self.layer_encryption_type;
        b[SHORT_REQUEST_RECORD_REQUEST_TIME_OFFSET..SHORT_REQUEST_RECORD_REQUEST_TIME_OFFSET + 4]
            .copy_from_slice(&self.request_time_minutes.to_be_bytes());
        b[SHORT_REQUEST_RECORD_REQUEST_EXPIRATION_OFFSET
            ..SHORT_REQUEST_RECORD_REQUEST_EXPIRATION_OFFSET + 4]
            .copy_from_slice(&self.request_expiration_secs.to_be_bytes());
        b[SHORT_REQUEST_RECORD_SEND_MSG_ID_OFFSET..SHORT_REQUEST_RECORD_SEND_MSG_ID_OFFSET + 4]
            .copy_from_slice(&self.send_msg_id.to_be_bytes());
        if let Some(opts) = self.bandwidth.encode_mapping(
            self.is_gateway(),
            SHORT_REQUEST_RECORD_CLEAR_TEXT_SIZE - SHORT_REQUEST_RECORD_PADDING_OFFSET,
        ) {
            b[SHORT_REQUEST_RECORD_PADDING_OFFSET
                ..SHORT_REQUEST_RECORD_PADDING_OFFSET + opts.len()]
                .copy_from_slice(&opts);
        }
        b
    }

    /// Decodes the record from the 154-byte cleartext layout.
    pub fn decode(b: &[u8]) -> Option<Self> {
        if b.len() != SHORT_REQUEST_RECORD_CLEAR_TEXT_SIZE {
            return None;
        }
        let mut next_ident = [0u8; 32];
        next_ident.copy_from_slice(&b[SHORT_REQUEST_RECORD_NEXT_IDENT_OFFSET..][..32]);
        let flags = b[SHORT_REQUEST_RECORD_FLAG_OFFSET];
        let is_gateway = flags & TUNNEL_BUILD_RECORD_GATEWAY_FLAG != 0;
        let (bandwidth, options_invalid) = match TunnelBandwidthRequest::decode_mapping(
            &b[SHORT_REQUEST_RECORD_PADDING_OFFSET..],
            is_gateway,
        ) {
            Ok(bw) => (bw, false),
            Err(_) => (TunnelBandwidthRequest::default(), true),
        };
        Some(Self {
            tunnel_id: u32::from_be_bytes(
                b[SHORT_REQUEST_RECORD_RECEIVE_TUNNEL_OFFSET..][..4]
                    .try_into()
                    .ok()?,
            ),
            next_tunnel_id: u32::from_be_bytes(
                b[SHORT_REQUEST_RECORD_NEXT_TUNNEL_OFFSET..][..4]
                    .try_into()
                    .ok()?,
            ),
            next_ident,
            flags,
            layer_encryption_type: b[SHORT_REQUEST_RECORD_LAYER_ENCRYPTION_TYPE],
            request_time_minutes: u32::from_be_bytes(
                b[SHORT_REQUEST_RECORD_REQUEST_TIME_OFFSET..][..4]
                    .try_into()
                    .ok()?,
            ),
            request_expiration_secs: u32::from_be_bytes(
                b[SHORT_REQUEST_RECORD_REQUEST_EXPIRATION_OFFSET..][..4]
                    .try_into()
                    .ok()?,
            ),
            send_msg_id: u32::from_be_bytes(
                b[SHORT_REQUEST_RECORD_SEND_MSG_ID_OFFSET..][..4]
                    .try_into()
                    .ok()?,
            ),
            bandwidth,
            options_invalid,
        })
    }
}

/// This struct holds the per-hop keys derived from the short-record ECIES handshake
/// through the reply, layer, IV, and garlic key chain.
#[derive(Clone, Debug, Zeroize, ZeroizeOnDrop)]
pub struct ShortHopKeys {
    /// This field holds the Noise hash `h` after the request ciphertext, which becomes
    /// the reply AEAD AAD.
    pub h: [u8; 32],
    /// This field holds the reply-layer key: AEAD for our own record and ChaCha20 for
    /// the others.
    pub reply_key: [u8; 32],
    /// This field holds the key that encrypts tunnel data layers.
    pub layer_key: [u8; 32],
    /// This field holds the 32-byte tunnel layer IV key used by the AES-ECB transform.
    pub iv_key: [u8; 32],
    /// This field holds the endpoint reply garlic key from the key-and-tag pair.
    pub garlic_key: [u8; 32],
    /// This field holds the endpoint reply garlic tag, the first eight bytes of the
    /// chaining key.
    pub garlic_tag: [u8; 8],
}

/// Computes `HKDF(ck, "", label, 64)`, returns the derived key `out[32..64]` and
/// updates `ck = out[0..32]` for the next link in the chain.
fn hkdf_link(ck: &mut [u8; 32], label: &[u8]) -> [u8; 32] {
    let mut out = [0u8; 64];
    i2p_crypto::hkdf_sha256(ck, &[], label, &mut out).expect("hkdf expand 64");
    let mut derived = [0u8; 32];
    derived.copy_from_slice(&out[32..]);
    ck.copy_from_slice(&out[..32]);
    out.zeroize();
    derived
}

fn derive_short_keys(state: &HopState, is_endpoint: bool) -> ShortHopKeys {
    let mut ck = state.ck;
    let reply_key = hkdf_link(&mut ck, b"SMTunnelReplyKey");
    let layer_key = hkdf_link(&mut ck, b"SMTunnelLayerKey");
    if is_endpoint {
        let iv_key = hkdf_link(&mut ck, b"TunnelLayerIVKey");
        let garlic_key = hkdf_link(&mut ck, b"RGarlicKeyAndTag");
        let mut garlic_tag = [0u8; 8];
        garlic_tag.copy_from_slice(&ck[..8]);
        ck.zeroize();
        ShortHopKeys {
            h: state.h,
            reply_key,
            layer_key,
            iv_key,
            garlic_key,
            garlic_tag,
        }
    } else {
        // In the last link, the first half of the HKDF output becomes the IV key
        // directly.
        let iv_key = ck;
        ck.zeroize();
        ShortHopKeys {
            h: state.h,
            reply_key,
            layer_key,
            iv_key,
            garlic_key: [0u8; 32],
            garlic_tag: [0u8; 8],
        }
    }
}

/// Decrypts one short request record with our static key. The caller checks the 16-byte
/// `to_peer` prefix first.
pub fn decrypt_short_request_record(
    record: &[u8; crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE],
    static_secret: &StaticSecret,
) -> Option<(ShortRequestCleartext, ShortHopKeys)> {
    let mut state = init_noise_n(PublicKey::from(static_secret).as_bytes());
    let sepk =
        &record[SHORT_REQUEST_RECORD_ENCRYPTED_OFFSET..SHORT_REQUEST_RECORD_ENCRYPTED_OFFSET + 32];
    mix_hash(&mut state.h, sepk);
    let sepk_arr: [u8; 32] = sepk.try_into().ok()?;
    let mut shared = i2p_crypto::x25519_agree_checked(static_secret, &PublicKey::from(sepk_arr))?;
    let mut key = mix_key(&mut state.ck, &shared);
    shared.zeroize();

    let cipher = ChaCha20Poly1305::new((&key).into());
    key.zeroize();
    let ct = &record[SHORT_REQUEST_RECORD_ENCRYPTED_OFFSET + 32..];
    let mut plain = cipher
        .decrypt(
            (&ZERO_NONCE).into(),
            Payload {
                msg: ct,
                aad: &state.h,
            },
        )
        .ok()?;
    mix_hash(&mut state.h, ct);
    let clear = ShortRequestCleartext::decode(&plain);
    plain.zeroize();
    let clear = clear?;
    let keys = derive_short_keys(&state, clear.is_endpoint());
    Some((clear, keys))
}

/// Encrypts one short request record on the creator side, returning the record and the
/// per-hop derived keys that the reply onion will need later.
pub fn encrypt_short_request_record<R: Rng + CryptoRng>(
    hop: &BuildHop,
    reply_msg_id: u32,
    request_time_minutes: u32,
    rng: &mut R,
) -> (
    [u8; crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE],
    ShortHopKeys,
) {
    encrypt_short_request_record_with_options(
        hop,
        reply_msg_id,
        request_time_minutes,
        TunnelBandwidthRequest::default(),
        rng,
    )
}

/// Encrypts one short build-request record with optional Proposal 168 bandwidth
/// parameters: `m`, `r`, and `l` for an inbound gateway.
pub fn encrypt_short_request_record_with_options<R: Rng + CryptoRng>(
    hop: &BuildHop,
    reply_msg_id: u32,
    request_time_minutes: u32,
    bandwidth: TunnelBandwidthRequest,
    rng: &mut R,
) -> (
    [u8; crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE],
    ShortHopKeys,
) {
    let mut record = [0u8; crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE];
    rng.fill_bytes(&mut record);
    record[..16].copy_from_slice(&hop.to_peer[..16]);

    let mut state = init_noise_n(&hop.encryption_pub);
    let sesk = StaticSecret::random_from_rng(&mut *rng);
    let sepk = PublicKey::from(&sesk);
    record[16..48].copy_from_slice(sepk.as_bytes());
    mix_hash(&mut state.h, sepk.as_bytes());
    let shared = sesk.diffie_hellman(&PublicKey::from(hop.encryption_pub));
    let mut key = mix_key(&mut state.ck, shared.as_bytes());

    let mut flags = 0u8;
    if hop.is_gateway {
        flags |= TUNNEL_BUILD_RECORD_GATEWAY_FLAG;
    }
    if hop.is_endpoint {
        flags |= TUNNEL_BUILD_RECORD_ENDPOINT_FLAG;
    }
    let mut clear = ShortRequestCleartext {
        tunnel_id: hop.tunnel_id,
        next_tunnel_id: hop.next_tunnel_id,
        next_ident: hop.next_ident,
        flags,
        layer_encryption_type: 0, // Layer encryption type zero selects AES.
        request_time_minutes,
        request_expiration_secs: REQUEST_EXPIRATION_SECS,
        send_msg_id: reply_msg_id,
        bandwidth,
        options_invalid: false,
    }
    .encode();

    let cipher = ChaCha20Poly1305::new((&key).into());
    let ct = cipher
        .encrypt(
            (&ZERO_NONCE).into(),
            Payload {
                msg: &clear,
                aad: &state.h,
            },
        )
        .expect("valid ChaCha20Poly1305 input");
    key.zeroize();
    clear.zeroize();
    record[SHORT_REQUEST_RECORD_ENCRYPTED_OFFSET + 32..].copy_from_slice(&ct);
    mix_hash(
        &mut state.h,
        &record[SHORT_REQUEST_RECORD_ENCRYPTED_OFFSET + 32..],
    );

    let keys = derive_short_keys(&state, hop.is_endpoint);
    (record, keys)
}

/// Creates the filler record appended to inbound builds that use fewer than the maximum
/// number of hops. Its cleartext prefix is our own ident hash, so an observer cannot
/// tell which record is a real hop; the encrypted offset holds a fresh X25519 public
/// key, and the rest is random. Nobody ever decrypts or answers it, so no keys are
/// returned.
pub fn create_phony_long_record<R: Rng + CryptoRng>(
    own_hash: &[u8; 32],
    rng: &mut R,
) -> [u8; TUNNEL_BUILD_RECORD_SIZE] {
    let mut record = [0u8; TUNNEL_BUILD_RECORD_SIZE];
    rng.fill_bytes(&mut record);
    record[..16].copy_from_slice(&own_hash[..16]);
    let sesk = StaticSecret::random_from_rng(&mut *rng);
    record[16..48].copy_from_slice(PublicKey::from(&sesk).as_bytes());
    record
}

/// This function builds the 218-byte short variant of [`create_phony_long_record`].
pub fn create_phony_short_record<R: Rng + CryptoRng>(
    own_hash: &[u8; 32],
    rng: &mut R,
) -> [u8; crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE] {
    let mut record = [0u8; crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE];
    rng.fill_bytes(&mut record);
    record[..16].copy_from_slice(&own_hash[..16]);
    let sesk = StaticSecret::random_from_rng(&mut *rng);
    record[16..48].copy_from_slice(PublicKey::from(&sesk).as_bytes());
    record
}

/// Applies one hop's reply layer to the short records buffer: our own record becomes
/// the AEAD-encrypted response with options zero, its return code at offset 201, AAD
/// equal to the reply `h`, and nonce `[0,0,0,0,index,0,0,0,0,0,0,0]`; every other
/// record is ChaCha20-encrypted in place with our reply key.
pub fn short_reply_transform(
    records: &mut [[u8; crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE]],
    our_index: usize,
    keys: &ShortHopKeys,
    ret: u8,
) {
    short_reply_transform_with_options(records, our_index, keys, ret, None);
}

/// A variant of [`short_reply_transform`] that writes an optional Proposal 168
/// available bandwidth `b` in KBps into the response Mapping when
/// `ret == BUILD_RET_SUCCESS` and `avail_bw_kbps` carries a value above zero.
pub fn short_reply_transform_with_options(
    records: &mut [[u8; crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE]],
    our_index: usize,
    keys: &ShortHopKeys,
    ret: u8,
    avail_bw_kbps: Option<u32>,
) {
    for (j, rec) in records.iter_mut().enumerate() {
        let mut nonce = [0u8; 12];
        nonce[4] = j as u8;
        if j == our_index {
            // The response options Mapping is encoded at offset 0, and the
            // remaining padding bytes before the return code are filled with fresh
            // random bytes (Proposal 168).
            let mut rng = rand::rng();
            let b_str = (ret == BUILD_RET_SUCCESS)
                .then(|| avail_bw_kbps.filter(|&b| b > 0).map(|b| b.to_string()))
                .flatten();
            let entries: Vec<(&str, &str)> = b_str
                .as_deref()
                .map(|v| vec![(PROP168_AVAIL_BW_KEY, v)])
                .unwrap_or_default();
            let opts = encode_build_options_mapping(
                &entries,
                SHORT_RESPONSE_RECORD_RET_OFFSET - SHORT_RESPONSE_RECORD_OPTIONS_OFFSET,
            )
            .unwrap_or_else(|| vec![0, 0]);
            let opts_end = SHORT_RESPONSE_RECORD_OPTIONS_OFFSET + opts.len();
            rec[SHORT_RESPONSE_RECORD_OPTIONS_OFFSET..opts_end].copy_from_slice(&opts);
            rng.fill_bytes(&mut rec[opts_end..SHORT_RESPONSE_RECORD_RET_OFFSET]);
            rec[SHORT_RESPONSE_RECORD_RET_OFFSET] = ret;
            let cipher = ChaCha20Poly1305::new((&keys.reply_key).into());
            let ct = cipher
                .encrypt(
                    (&nonce).into(),
                    Payload {
                        msg: &rec[..crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE - 16],
                        aad: &keys.h,
                    },
                )
                .expect("valid ChaCha20Poly1305 input");
            rec.copy_from_slice(&ct);
        } else {
            // Raw ChaCha20 at counter 1 runs over the full record.
            i2p_crypto::ssu2::chacha20_xor(&keys.reply_key, &nonce, rec);
        }
    }
}

/// The creator-side short-build request onion: hop `k`, from the last down to the
/// first, ChaCha20-XORs every record of a later hop with its derived reply key.
/// Including `k = n - 1` seals an inbound build's trailing phony hop, whose record
/// maps to the sentinel `record_hop_of == n`, so the last real hop never sees the
/// creator's `own_hash[..16]` in cleartext before applying its reply transform.
/// Each preceding hop's reply transform cancels exactly one layer as the message
/// walks the tunnel, so a hop's cleartext `to_peer` prefix becomes readable exactly
/// before that hop processes the message.
pub fn apply_short_request_onion(
    records: &mut [[u8; crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE]],
    num: usize,
    record_hop_of: &[usize],
    hops: &[ShortHopKeys],
) {
    let n = num.min(records.len());
    for k in (0..hops.len()).rev() {
        for j in 0..n {
            if record_hop_of[j] == usize::MAX || record_hop_of[j] <= k {
                continue;
            }
            let mut nonce = [0u8; 12];
            nonce[4] = j as u8;
            i2p_crypto::ssu2::chacha20_xor(&hops[k].reply_key, &nonce, &mut records[j]);
        }
    }
}

/// The creator unwinds a short-build response and returns per-record return codes. Each
/// responding hop AEAD-encrypted its own record with nonce byte 4 set to the record
/// index and AAD equal to its reply `h`, and ChaCha20-XORed every earlier record with
/// its reply key; the creator unwinds the hops from last to first.
pub fn process_short_build_response(
    records: &mut [[u8; crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE]],
    num: usize,
    record_hop_of: &[usize],
    hops: &[ShortHopKeys],
) -> Result<Vec<u8>, &'static str> {
    process_short_build_response_with_options(records, num, record_hop_of, hops)
        .map(|v| v.into_iter().map(|r| r.ret).collect())
}

/// The creator unwinds a short-build response and extracts both the per-record return
/// code and any Proposal 168 available bandwidth `b` in KBps.
pub fn process_short_build_response_with_options(
    records: &mut [[u8; crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE]],
    num: usize,
    record_hop_of: &[usize],
    hops: &[ShortHopKeys],
) -> Result<Vec<BuildReplyRecord>, &'static str> {
    let mut out = vec![
        BuildReplyRecord {
            ret: 0xFF,
            avail_bw_kbps: None,
        };
        num
    ];
    for k in (0..hops.len()).rev() {
        let Some(record_index) = record_hop_of.iter().position(|&h| h == k) else {
            continue;
        };
        // Every hop index is bounded by the received record count; without this guard
        // an incoming reply with fewer records than our layout would index out of range
        // and panic.
        if record_index >= num {
            return Err("short reply record index out of range");
        }
        let mut nonce = [0u8; 12];
        nonce[4] = record_index as u8;
        let cipher = ChaCha20Poly1305::new((&hops[k].reply_key).into());
        let plain = cipher
            .decrypt(
                (&nonce).into(),
                Payload {
                    msg: &records[record_index],
                    aad: &hops[k].h,
                },
            )
            .map_err(|_| "short reply record AEAD decryption failed")?;
        records[record_index][..crate::msg::SHORT_TUNNEL_BUILD_RECORD_SIZE - 16]
            .copy_from_slice(&plain);
        out[record_index] = BuildReplyRecord {
            ret: plain[SHORT_RESPONSE_RECORD_RET_OFFSET],
            avail_bw_kbps: decode_reply_avail_bw(
                &plain[SHORT_RESPONSE_RECORD_OPTIONS_OFFSET..SHORT_RESPONSE_RECORD_RET_OFFSET],
            ),
        };
        // Every record before hop `k` is ChaCha20-unwound with hop `k`'s reply key,
        // with nonce byte 4 set to the record index being unwound. Iterating the
        // layout, with the same `idx < num` guard, skips records the message does not
        // carry.
        for (j, &hop_of) in record_hop_of.iter().enumerate() {
            if hop_of == usize::MAX || hop_of >= k || j >= num {
                continue;
            }
            let mut nonce = [0u8; 12];
            nonce[4] = j as u8;
            i2p_crypto::ssu2::chacha20_xor(&hops[k].reply_key, &nonce, &mut records[j]);
        }
    }
    Ok(out)
}

// The long-record onion routines follow.

fn aes256_cbc_crypt(
    record: &mut [u8; TUNNEL_BUILD_RECORD_SIZE],
    key: &[u8; 32],
    iv: &[u8; 16],
    encrypt: bool,
) {
    // Raw AES-256-CBC runs over exactly 528 bytes, 33 blocks, with no padding.
    let buf = record.to_vec();
    if encrypt {
        let c = Encryptor::<Aes256>::new_from_slices(key, iv).expect("valid key/iv");
        let out = c.encrypt_padded_vec::<NoPadding>(&buf);
        record.copy_from_slice(&out);
    } else {
        let c = Decryptor::<Aes256>::new_from_slices(key, iv).expect("valid key/iv");
        let out = c
            .decrypt_padded_vec::<NoPadding>(&buf)
            .expect("no padding, full blocks");
        record.copy_from_slice(&out);
    }
}

/// The build-time onion: for hop `k`, CBC-decrypt all records after `k` with hop `k`'s
/// reply key and IV. The `hops` slice is in hop order, while `records` is indexed by
/// record index, so pass the per-record hop map: `record_hop_of[j]` is the hop index
/// for record `j`, or `usize::MAX` for a filler slot.
pub fn apply_request_onion(
    records: &mut [[u8; TUNNEL_BUILD_RECORD_SIZE]],
    num: usize,
    record_hop_of: &[usize],
    hops: &[EncryptedHop],
) {
    // `k` descends from the last hop to the first, so the first hop's key is the last
    // decryption applied to later records, and each forwarding hop's CBC encryption,
    // applied in hop order, cancels exactly that layer.
    let n = num.min(records.len());
    for k in (0..hops.len()).rev() {
        for j in 0..n {
            if record_hop_of[j] == usize::MAX || record_hop_of[j] <= k {
                continue; // Only records after hop `k` are touched; filler slots are skipped.
            }
            aes256_cbc_crypt(
                &mut records[j],
                &hops[k].reply_key,
                &hops[k].reply_iv,
                false,
            );
        }
    }
}

/// A responding or forwarding hop replaces its own record with the AEAD-encrypted
/// response and CBC-encrypts all other records with its reply key.
pub fn create_build_response(
    records: &mut [[u8; TUNNEL_BUILD_RECORD_SIZE]],
    num: usize,
    own_index: usize,
    state: &HopState,
    reply_key: &[u8; 32],
    reply_iv: &[u8; 16],
    ret: u8,
) {
    create_build_response_with_options(records, num, own_index, state, reply_key, reply_iv, ret, None);
}

/// A variant of [`create_build_response`] that writes an optional Proposal 168
/// available bandwidth `b` in KBps into the response Mapping when
/// `ret == BUILD_RET_SUCCESS` and `avail_bw_kbps` carries a value above zero.
#[allow(clippy::too_many_arguments)]
pub fn create_build_response_with_options(
    records: &mut [[u8; TUNNEL_BUILD_RECORD_SIZE]],
    num: usize,
    own_index: usize,
    state: &HopState,
    reply_key: &[u8; 32],
    reply_iv: &[u8; 16],
    ret: u8,
    avail_bw_kbps: Option<u32>,
) {
    for (j, rec) in records.iter_mut().enumerate().take(num) {
        if j == own_index {
            // The response options Mapping is encoded at offset 0, and the
            // remaining padding bytes before the return code are filled with fresh
            // random bytes (Proposal 168).
            let mut rng = rand::rng();
            let b_str = (ret == BUILD_RET_SUCCESS)
                .then(|| avail_bw_kbps.filter(|&b| b > 0).map(|b| b.to_string()))
                .flatten();
            let entries: Vec<(&str, &str)> = b_str
                .as_deref()
                .map(|v| vec![(PROP168_AVAIL_BW_KEY, v)])
                .unwrap_or_default();
            let opts = encode_build_options_mapping(&entries, ECIES_BUILD_RESPONSE_RECORD_RET_OFFSET)
                .unwrap_or_else(|| vec![0, 0]);
            rec[..opts.len()].copy_from_slice(&opts);
            rng.fill_bytes(&mut rec[opts.len()..ECIES_BUILD_RESPONSE_RECORD_RET_OFFSET]);
            rec[ECIES_BUILD_RESPONSE_RECORD_RET_OFFSET] = ret;
            // AEAD seals the first 512 bytes, and its tag lands at [512..528].
            let cipher = ChaCha20Poly1305::new((&state.ck).into());
            let ct = cipher
                .encrypt(
                    (&ZERO_NONCE).into(),
                    Payload {
                        msg: &rec[..512],
                        aad: &state.h,
                    },
                )
                .expect("valid ChaCha20Poly1305 input");
            rec.copy_from_slice(&ct);
        } else {
            aes256_cbc_crypt(rec, reply_key, reply_iv, true);
        }
    }
}

/// The creator unwinds the long-build response and returns per-record return codes.
pub fn process_build_response(
    records: &mut [[u8; TUNNEL_BUILD_RECORD_SIZE]],
    num: usize,
    record_hop_of: &[usize],
    hops: &[EncryptedHop],
) -> Result<Vec<u8>, &'static str> {
    process_build_response_with_options(records, num, record_hop_of, hops)
        .map(|v| v.into_iter().map(|r| r.ret).collect())
}

/// The creator unwinds a long-build response and extracts both the per-record return
/// code and any Proposal 168 available bandwidth `b` in KBps.
pub fn process_build_response_with_options(
    records: &mut [[u8; TUNNEL_BUILD_RECORD_SIZE]],
    num: usize,
    record_hop_of: &[usize],
    hops: &[EncryptedHop],
) -> Result<Vec<BuildReplyRecord>, &'static str> {
    let mut out = vec![
        BuildReplyRecord {
            ret: 0xFF,
            avail_bw_kbps: None,
        };
        num
    ];
    for k in (0..hops.len()).rev() {
        // The record index belonging to hop `k` is located first.
        let Some(record_index) = record_hop_of.iter().position(|&h| h == k) else {
            continue;
        };
        // A hop index outside the received record count is rejected rather than
        // indexed, guarding against a remote panic.
        if record_index >= num {
            return Err("reply record index out of range");
        }
        // The hop's own record is AEAD-decrypted with its saved state.
        let cipher = ChaCha20Poly1305::new((&hops[k].state.ck).into());
        let plain = cipher
            .decrypt(
                (&ZERO_NONCE).into(),
                Payload {
                    msg: &records[record_index],
                    aad: &hops[k].state.h,
                },
            )
            .map_err(|_| "reply record AEAD decryption failed")?;
        out[record_index] = BuildReplyRecord {
            ret: plain[ECIES_BUILD_RESPONSE_RECORD_RET_OFFSET],
            avail_bw_kbps: decode_reply_avail_bw(&plain[..ECIES_BUILD_RESPONSE_RECORD_RET_OFFSET]),
        };
        // All records before hop `k` are CBC-decrypted with hop `k`'s reply key.
        // Iterating the layout mirrors the hop list, with the same `idx < num` guard
        // that skips records the message lacks.
        for (j, &hop_of) in record_hop_of.iter().enumerate() {
            if hop_of == usize::MAX || hop_of >= k || j >= num {
                continue;
            }
            aes256_cbc_crypt(
                &mut records[j],
                &hops[k].reply_key,
                &hops[k].reply_iv,
                false,
            );
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests;
