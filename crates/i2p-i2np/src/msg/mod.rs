//! I2NP message types and their wire encoding.
//!
//! The module gathers the core I2NP (I2P Network Protocol) message types and the code
//! that encodes and decodes their wire formats:
//!
//! - [`I2npMessageType`]: every I2NP message type as an enum
//! - [`I2npMessage`]: a raw I2NP message with type and payload
//! - [`I2npEnvelope`]: a decoded message with its header metadata
//! - Database messages: [`DatabaseLookup`], [`DatabaseStore`], [`DatabaseSearchReply`]
//! - Tunnel build messages: [`TunnelBuildMsg`], [`VariableTunnelBuildMsg`],
//!   [`TunnelBuildReplyMsg`], [`VariableTunnelBuildReplyMsg`]
//! - [`TunnelDataMsg`]: a tunnel data message
//! - [`TunnelBuildRecord`]: a 528-byte tunnel build record

use anyhow::{anyhow, Result};
use bytes::{Buf, BufMut, Bytes, BytesMut};
use rand::Rng;
use serde::{Deserialize, Serialize};
use std::time::{SystemTime, UNIX_EPOCH};

/// The I2NP message type identifiers.
///
/// Each value is the type byte the I2NP protocol assigns, as listed in section 4.2 of
/// the specification.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub enum I2npMessageType {
    /// The DatabaseStore type, numbered 1, carries a database entry.
    DatabaseStore = 1,
    /// The DatabaseLookup type, numbered 2, asks for an entry.
    DatabaseLookup = 2,
    /// The DatabaseSearchReply type, numbered 3, suggests closer peers.
    DatabaseSearchReply = 3,
    /// The DeliveryStatus type, numbered 10, confirms delivery of a message.
    DeliveryStatus = 10,
    /// The Garlic type, numbered 11, wraps one or more cloves.
    Garlic = 11,
    /// The TunnelData type, numbered 18, carries an encrypted tunnel block.
    TunnelData = 18,
    /// The TunnelGateway type, numbered 19, hands a message to a tunnel.
    TunnelGateway = 19,
    /// The DataMessage type, numbered 20, carries the destination application payload.
    DataMessage = 20,
    /// The TunnelBuild type, numbered 21, requests a fixed eight-record build.
    TunnelBuild = 21,
    /// The TunnelBuildReply type, numbered 22, answers a fixed build.
    TunnelBuildReply = 22,
    /// The VariableTunnelBuild type, numbered 23, requests a build of one to eight
    /// records.
    VariableTunnelBuild = 23,
    /// The VariableTunnelBuildReply type, numbered 24, answers a variable-length build.
    VariableTunnelBuildReply = 24,
    /// The ShortTunnelBuild type, numbered 25, requests a build with 218-byte
    /// ECIES-X25519 records.
    ShortTunnelBuild = 25,
    /// The ShortTunnelBuildReply type, numbered 26, answers a short-record build.
    ShortTunnelBuildReply = 26,
    /// The TunnelTest type, numbered 231, serves as a pool liveness probe whose payload
    /// is `[msgID:4][ts:8]`, a four-byte id and an eight-byte timestamp.
    TunnelTest = 231,
}

impl I2npMessageType {
    /// Maps a wire type byte back to the enum, returning `None` for a type this router
    /// does not recognise so the caller can drop the message.
    pub fn from_wire(value: u8) -> Option<Self> {
        Some(match value {
            1 => Self::DatabaseStore,
            2 => Self::DatabaseLookup,
            3 => Self::DatabaseSearchReply,
            10 => Self::DeliveryStatus,
            11 => Self::Garlic,
            18 => Self::TunnelData,
            19 => Self::TunnelGateway,
            20 => Self::DataMessage,
            21 => Self::TunnelBuild,
            22 => Self::TunnelBuildReply,
            23 => Self::VariableTunnelBuild,
            24 => Self::VariableTunnelBuildReply,
            25 => Self::ShortTunnelBuild,
            26 => Self::ShortTunnelBuildReply,
            231 => Self::TunnelTest,
            _ => return None,
        })
    }
}

/// A raw I2NP message with its type and payload.
///
/// This is the core message type for encoding and decoding I2NP frames. The payload
/// stays opaque here; the type-specific structs parse it further.
#[derive(Debug, Serialize, Deserialize)]
pub struct I2npMessage {    /// The type byte identifying which I2NP message this is.
    pub msg_type: I2npMessageType,
    /// The payload exactly as it travels on the wire.
    pub payload: Vec<u8>,
}

impl Clone for I2npMessage {
    fn clone(&self) -> Self {
        #[cfg(feature = "copy-probe")]
        copy_probe::note_payload_copy();
        Self {
            msg_type: self.msg_type.clone(),
            payload: self.payload.clone(),
        }
    }
}

/// Test-only payload-copy accounting for [`I2npMessage`], behind the `copy-probe`
/// feature.
///
/// The counter is **thread-local**, so a single-threaded (`current_thread` runtime)
/// test can prove that a send path hands a message over by ownership without racing
/// other tests that clone messages on their own threads. The probe is enabled only
/// through `i2p-router`'s dev-dependencies.
#[cfg(feature = "copy-probe")]
pub mod copy_probe {
    use std::cell::Cell;

    thread_local! {
        static PAYLOAD_COPIES: Cell<u64> = const { Cell::new(0) };
    }

    /// Counts one `I2npMessage::clone`, which copies the full payload.
    pub fn note_payload_copy() {
        PAYLOAD_COPIES.with(|c| c.set(c.get() + 1));
    }

    /// The payload copies made on this thread since the last [`reset_payload_copies`].
    pub fn payload_copies() -> u64 {
        PAYLOAD_COPIES.with(|c| c.get())
    }

    /// Resets the thread-local counter and starts a new measurement window.
    pub fn reset_payload_copies() {
        PAYLOAD_COPIES.with(|c| c.set(0));
    }
}

impl I2npMessage {
    /// This constant fixes the standard I2NP header size at 16 bytes: a one-byte type,
    /// four-byte message id, eight-byte expiration, two-byte size, and one checksum
    /// byte.
    pub const HEADER_SIZE: usize = 16;
    /// This constant fixes the NTCP2 short header size at nine bytes: a one-byte type,
    /// four-byte message id, and four-byte expiration in seconds.
    pub const NTCP2_HEADER_SIZE: usize = 9;

    /// Encodes a full I2NP frame with the standard 16-byte header.
    ///
    /// The layout is `[type:1][msg_id:4][expiration:8 ms][size:2][chks:1][payload]`,
    /// where `chks` is the first byte of SHA-256 over the payload.
    pub fn encode_full(&self, msg_id: u32, expiration_ms: u64) -> Bytes {
        use sha2::{Digest, Sha256};
        // The two-byte size field caps at 65535, and the protocol additionally bounds
        // I2NP payloads at 62708 bytes, `I2NP_MAX_MESSAGE_SIZE`. The body is clamped to
        // the declared size so header and body always agree; a bare `as u16` would wrap
        // the length and corrupt the frame, so debug builds flag the mismatch instead.
        let declared = self.payload.len().min(u16::MAX as usize);
        debug_assert_eq!(
            declared,
            self.payload.len(),
            "I2NP payload exceeds the 65535-byte size field"
        );
        let size = declared as u16;
        let chks = Sha256::digest(&self.payload[..declared])[0];
        let mut b = BytesMut::with_capacity(Self::HEADER_SIZE + declared);
        b.put_u8(self.msg_type.clone() as u8);
        b.put_u32(msg_id);
        b.put_u64(expiration_ms);
        b.put_u16(size);
        b.put_u8(chks);
        b.extend_from_slice(&self.payload[..declared]);
        b.freeze()
    }

    /// Decodes a full I2NP frame from raw bytes with the standard 16-byte header.
    ///
    /// The payload checksum, the first byte of SHA-256 over the payload, is verified.
    /// Returns the message, its message id, and its expiration in milliseconds.
    pub fn decode_full(mut data: &[u8]) -> anyhow::Result<(I2npMessage, u32, u64)> {
        use sha2::{Digest, Sha256};
        if data.len() < Self::HEADER_SIZE {
            anyhow::bail!("short I2NP header");
        }
        let msg_type = I2npMessageType::from_wire(data.get_u8())
            .ok_or_else(|| anyhow!("unknown I2NP type"))?;
        let msg_id = data.get_u32();
        let expiration = data.get_u64();
        let size = data.get_u16() as usize;
        let chks = data.get_u8();
        // The declared size bounds the payload and trailing bytes are ignored: the
        // reader takes `size` bytes, and only an overrun is rejected.
        if data.len() < size {
            anyhow::bail!("bad I2NP size");
        }
        let body = &data[..size];
        if Sha256::digest(body)[0] != chks {
            anyhow::bail!("bad I2NP checksum");
        }
        let payload = body.to_vec();
        Ok((I2npMessage { msg_type, payload }, msg_id, expiration))
    }

    /// Encodes the message with the shortened nine-byte NTCP2 header:
    /// `[type:1][msg_id:4 BE][expiration:4 BE seconds][payload]`.
    ///
    /// This form is used inside NTCP2 data-phase I2NP blocks of block type 3; the block
    /// size replaces the two-byte size field, and the checksum is omitted because the
    /// AEAD frame already provides integrity.
    pub fn encode_ntcp2(&self, msg_id: u32, expiration_secs: u32) -> Vec<u8> {
        let mut v = Vec::with_capacity(Self::NTCP2_HEADER_SIZE + self.payload.len());
        v.push(self.msg_type.clone() as u8);
        v.extend_from_slice(&msg_id.to_be_bytes());
        v.extend_from_slice(&expiration_secs.to_be_bytes());
        v.extend_from_slice(&self.payload);
        v
    }

    /// Decodes an NTCP2-format message with its nine-byte header and payload.
    ///
    /// Returns the message, message id, and expiration in **seconds**.
    pub fn decode_ntcp2(data: &[u8]) -> anyhow::Result<(I2npMessage, u32, u32)> {
        if data.len() < Self::NTCP2_HEADER_SIZE {
            anyhow::bail!("short NTCP2 I2NP header");
        }
        let msg_type = match data[0] {
            1 => I2npMessageType::DatabaseStore,
            2 => I2npMessageType::DatabaseLookup,
            3 => I2npMessageType::DatabaseSearchReply,
            10 => I2npMessageType::DeliveryStatus,
            11 => I2npMessageType::Garlic,
            18 => I2npMessageType::TunnelData,
            19 => I2npMessageType::TunnelGateway,
            20 => I2npMessageType::DataMessage,
            21 => I2npMessageType::TunnelBuild,
            22 => I2npMessageType::TunnelBuildReply,
            23 => I2npMessageType::VariableTunnelBuild,
            24 => I2npMessageType::VariableTunnelBuildReply,
            25 => I2npMessageType::ShortTunnelBuild,
            26 => I2npMessageType::ShortTunnelBuildReply,
            231 => I2npMessageType::TunnelTest,
            _ => anyhow::bail!("unknown I2NP type"),
        };
        let msg_id = u32::from_be_bytes([data[1], data[2], data[3], data[4]]);
        let expiration_secs = u32::from_be_bytes([data[5], data[6], data[7], data[8]]);
        let payload = data[Self::NTCP2_HEADER_SIZE..].to_vec();
        Ok((I2npMessage { msg_type, payload }, msg_id, expiration_secs))
    }
}

/// A decoded I2NP message together with its header metadata.
///
/// This convenience wrapper is what [`I2npEnvelope::decode`] returns.
#[derive(Debug, Clone)]
pub struct I2npEnvelope {
    /// This field holds the message itself, already decoded.
    pub msg: I2npMessage,
    /// This field holds the id that accompanied the message.
    pub msg_id: u32,
    /// This field holds the expiration timestamp, in milliseconds since the epoch.
    pub expiration: u64,
}

impl I2npEnvelope {
    /// Decodes an I2NP envelope from raw bytes.
    pub fn decode(data: &[u8]) -> Result<Self> {
        let (msg, msg_id, expiration) = I2npMessage::decode_full(data)?;
        Ok(I2npEnvelope {
            msg,
            msg_id,
            expiration,
        })
    }
}

/// Generates an I2NP message id.
///
/// Message ids are drawn from a CSPRNG, because a global counter (`1, 2, 3, ...`)
/// let every peer compute our uptime and message rate from the ids alone and reused
/// the same small values after each restart.
///
/// The id comes from the buffered thread-local CSPRNG (`ChaCha12Rng`, reseeded from
/// `OsRng`) instead of a kernel syscall per message, so a transit cell no longer
/// pays for `getrandom` on every hop.
pub fn next_message_id() -> u32 {
    let mut b = [0u8; 4];
    rand::rng().fill_bytes(&mut b);
    // Zero means "no message id" in several wrappers, such as SSU2 transport-internal
    // RouterInfos.
    match u32::from_be_bytes(b) {
        0 => 1,
        id => id,
    }
}

/// Returns the current time in milliseconds since the UNIX epoch.
pub fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

/// Returns a default expiration, ten seconds from now.
pub fn default_expiration() -> u64 {
    now_ms() + 10_000
}

// The database payloads below cover the subset of DatabaseLookup and DatabaseStore
// needed for initial routing.

/// The payload of a DatabaseLookup message.
///
/// The standard I2P layout is `[key:32][from:32][flags:1]`, then, when the delivery
/// flag is set, `[reply_tunnel_id:4]`, followed by `[num_excluded:2][excluded...]`, and
/// then, when a reply-encryption flag is set, `[reply_key:32][tags...]` (see
/// [`ReplyEncryption`]).
///
/// Replies go to `from`, not to the transport source. Without a reply tunnel `from` is
/// the sender's ident hash; with one it is the **gateway** ident hash of the reply
/// tunnel.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseLookup {
    /// The 32-byte key this lookup seeks.
    pub key: [u8; 32],
    /// The `from` field, the reply target: the sender's ident hash, or the reply
    /// tunnel's gateway ident when [`Self::reply_tunnel_id`] is non-zero.
    pub reply_ident: [u8; 32],
    /// The flag byte steering how the lookup is answered and delivered.
    pub flags: u8,
    /// The reply tunnel id, present under `flags & 0x01`: responses are wrapped in a
    /// `TunnelGateway` for this id and addressed to [`Self::reply_ident`].
    pub reply_tunnel_id: u32,
    /// The peers the answer should exclude: a requesting router lists the floodfills it
    /// has already tried, plus itself when it is a floodfill. The list is capped at 512
    /// entries on both ends and skipped when candidates are chosen.
    #[serde(default)]
    pub excluded_peers: Vec<[u8; 32]>,
    /// The reply-encryption trailer, marked by the encryption and ECIES reply
    /// flags: the responder must encrypt its answer under this key and prefix it
    /// with one of the tags, so the inbound gateway of the reply tunnel cannot read
    /// which lease set was requested.
    #[serde(default)]
    pub reply: Option<ReplyEncryption>,
}

/// The reply-encryption trailer of a [`DatabaseLookup`].
///
/// The legacy AES-256 form is marked by flag `0x02` and uses 32-byte tags; the
/// ECIES-X25519 form is marked by flag `0x10` and uses a single 8-byte ratchet tag.
/// Either trailer is `[reply_key:32]` followed by the tags, whose size the flag
/// decides.
///
/// The ECIES form is what private LeaseSet lookups use: the answer comes back as an
/// `Existing Session` garlic under a key only the destination holds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ReplyEncryption {
    /// This variant describes a legacy AES-256 reply under flag `0x02`, carried with
    /// 32-byte tags.
    Aes {
        /// This field holds the symmetric key that seals the reply.
        key: [u8; 32],
        /// This field holds the session tags with which the responder may prefix the
        /// encrypted reply.
        tags: Vec<[u8; 32]>,
    },
    /// This variant describes an ECIES-X25519 reply under flag `0x10`, carried with
    /// 8-byte ratchet tags.
    Ecies {
        /// This field holds the pre-shared key of the one-time `Existing Session`
        /// garlic.
        key: [u8; 32],
        /// This field holds the ratchet session tags, normally exactly one.
        tags: Vec<[u8; 8]>,
    },
}

/// This constant holds the DatabaseLookup flag announcing legacy AES-256 reply
/// encryption.
pub const DATABASE_LOOKUP_FLAG_ENCRYPTED_REPLY: u8 = 0x02;
/// This constant holds the DatabaseLookup flag announcing an ECIES-X25519 reply key
/// with an 8-byte tag.
pub const DATABASE_LOOKUP_FLAG_ECIES_REPLY: u8 = 0x10;
/// This constant masks both reply-encryption flags together.
pub const DATABASE_LOOKUP_FLAG_REPLY_ENCRYPTION: u8 =
    DATABASE_LOOKUP_FLAG_ENCRYPTED_REPLY | DATABASE_LOOKUP_FLAG_ECIES_REPLY;

impl ReplyEncryption {
    /// The flag bit that this trailer writes into [`DatabaseLookup::flags`].
    pub fn flag(&self) -> u8 {
        match self {
            Self::Aes { .. } => DATABASE_LOOKUP_FLAG_ENCRYPTED_REPLY,
            Self::Ecies { .. } => DATABASE_LOOKUP_FLAG_ECIES_REPLY,
        }
    }

    /// This method returns the key that must encrypt the reply.
    pub fn key(&self) -> &[u8; 32] {
        match self {
            Self::Aes { key, .. } | Self::Ecies { key, .. } => key,
        }
    }

    /// This method returns the first tag the responder should use, since only the first
    /// tag is taken.
    pub fn first_tag(&self) -> Option<Vec<u8>> {
        match self {
            Self::Aes { tags, .. } => tags.first().map(|t| t.to_vec()),
            Self::Ecies { tags, .. } => tags.first().map(|t| t.to_vec()),
        }
    }
}


/// The DatabaseLookup flag marking delivery to a reply tunnel, `0x01`.
///
/// The lookup *type* lives in bits 2 and 3 (`0x0C` mask: `0x04` is LEASESET, `0x08` is
/// ROUTERINFO, and `0x0C` is EXPLORATORY). An earlier `0x04` constant conflated the
/// type bits with delivery and broke reply-tunnel lookups against other implementations
/// (batch J fix).
pub const DATABASE_LOOKUP_FLAG_REPLY_TUNNEL: u8 = 0x01;

impl DatabaseLookup {
    /// Encodes the lookup to wire format, with the reply tunnel id directly after the
    /// flag and then the excluded-peer list, capped at 512 entries.
    pub fn encode(&self) -> Vec<u8> {
        let count = self.excluded_peers.len().min(512);
        let mut b = Vec::with_capacity(71 + count * 32);
        b.extend_from_slice(&self.key);
        b.extend_from_slice(&self.reply_ident);
        let delivery = self.flags & DATABASE_LOOKUP_FLAG_REPLY_TUNNEL != 0;
        let flags = self
            .reply
            .as_ref()
            .map(|r| self.flags | r.flag())
            .unwrap_or(self.flags);
        b.push(flags);
        if delivery {
            b.extend_from_slice(&self.reply_tunnel_id.to_be_bytes());
        }
        b.extend_from_slice(&(count as u16).to_be_bytes());
        for p in self.excluded_peers.iter().take(count) {
            b.extend_from_slice(p);
        }
        // The reply-encryption trailer follows the layout
        // `[reply_key:32][tags_count:1][tags...]`.
        match &self.reply {
            Some(ReplyEncryption::Aes { key, tags }) => {
                let tag_count = tags.len().min(u8::MAX as usize);
                b.extend_from_slice(key);
                b.push(tag_count as u8);
                for tag in tags.iter().take(tag_count) {
                    b.extend_from_slice(tag);
                }
            }
            Some(ReplyEncryption::Ecies { key, tags }) => {
                let tag_count = tags.len().min(u8::MAX as usize);
                b.extend_from_slice(key);
                b.push(tag_count as u8);
                for tag in tags.iter().take(tag_count) {
                    b.extend_from_slice(tag);
                }
            }
            None => {}
        }
        b
    }

    /// Decodes a lookup from wire format.
    ///
    /// The excluded list is validated strictly: a count above 512 or a truncated list
    /// drops the message. A reply-encryption trailer is parsed when its flag is set;
    /// the key is mandatory and the tags are read in whole units of their flag-defined
    /// size. Without the flag, any trailing bytes stay ignored.
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() < 67 {
            return Err(anyhow!("dblookup too short"));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&data[0..32]);
        let mut reply_ident = [0u8; 32];
        reply_ident.copy_from_slice(&data[32..64]);
        let flags = data[64];
        let mut off = 65usize;
        let mut reply_tunnel_id = 0u32;
        if flags & DATABASE_LOOKUP_FLAG_REPLY_TUNNEL != 0 {
            if data.len() < off + 4 {
                return Err(anyhow!("dblookup reply tunnel truncated"));
            }
            reply_tunnel_id = u32::from_be_bytes(data[off..off + 4].try_into().unwrap());
            off += 4;
        }
        if data.len() < off + 2 {
            return Err(anyhow!("dblookup excluded count truncated"));
        }
        let num_excluded = u16::from_be_bytes(data[off..off + 2].try_into().unwrap()) as usize;
        // A lookup naming more than 512 excluded peers is dropped.
        if num_excluded > 512 {
            return Err(anyhow!("dblookup too many excluded peers: {num_excluded}"));
        }
        if data.len() < off + 2 + num_excluded * 32 {
            return Err(anyhow!("dblookup excluded list truncated"));
        }
        let mut excluded_peers = Vec::with_capacity(num_excluded);
        let mut eoff = off + 2;
        for _ in 0..num_excluded {
            let mut h = [0u8; 32];
            h.copy_from_slice(&data[eoff..eoff + 32]);
            eoff += 32;
            excluded_peers.push(h);
        }
        let mut reply = None;
        let enc_flags = flags & DATABASE_LOOKUP_FLAG_REPLY_ENCRYPTION;
        if enc_flags != 0 {
            if enc_flags == DATABASE_LOOKUP_FLAG_REPLY_ENCRYPTION {
                return Err(anyhow!("dblookup unsupported ECIES New Session reply flags 0x12"));
            }
            if data.len() < eoff + 33 {
                return Err(anyhow!("dblookup reply key or tag count truncated"));
            }
            let mut rkey = [0u8; 32];
            rkey.copy_from_slice(&data[eoff..eoff + 32]);
            let num_tags = data[eoff + 32] as usize;
            if num_tags == 0 || num_tags > 32 {
                return Err(anyhow!("dblookup invalid reply tag count: {num_tags}"));
            }
            let tag_start = eoff + 33;
            if enc_flags == DATABASE_LOOKUP_FLAG_ECIES_REPLY {
                let need = tag_start + num_tags * 8;
                if data.len() < need {
                    return Err(anyhow!("dblookup ECIES reply tags truncated"));
                }
                let list = data[tag_start..need].as_chunks::<8>().0.to_vec();
                reply = Some(ReplyEncryption::Ecies { key: rkey, tags: list });
            } else {
                let need = tag_start + num_tags * 32;
                if data.len() < need {
                    return Err(anyhow!("dblookup AES reply tags truncated"));
                }
                let list = data[tag_start..need].as_chunks::<32>().0.to_vec();
                reply = Some(ReplyEncryption::Aes { key: rkey, tags: list });
            }
        }
        Ok(Self {
            key,
            reply_ident,
            flags,
            reply_tunnel_id,
            excluded_peers,
            reply,
        })
    }
}

/// The payload of a DatabaseStore message.
///
/// The wire layout is `[key:32][type:1][reply_token:4]`, then the reply tunnel
/// `[tunnel_id:4][reply_ident:32]` when a token is set, then `[size:2][gzip(value)]`
/// for RouterInfo values.
///
/// Store types are 0 for RouterInfo, 1 for a legacy LeaseSet, 3 for a standard
/// LeaseSet2, 5 for an encrypted LeaseSet2, and 7 for a meta LeaseSet2.
pub const STORE_TYPE_ROUTER_INFO: u8 = 0;
/// This constant names the legacy LeaseSet store type, numbered 1.
pub const STORE_TYPE_LEASESET: u8 = 1;
/// This constant names the standard LeaseSet2 store type, numbered 3.
pub const STORE_TYPE_STANDARD_LEASESET2: u8 = 3;
/// This constant names the encrypted LeaseSet2 store type, numbered 5, stored opaquely.
pub const STORE_TYPE_ENCRYPTED_LEASESET2: u8 = 5;
/// This constant names the meta LeaseSet2 store type, numbered 7.
pub const STORE_TYPE_META_LEASESET2: u8 = 7;

/// This constant fixes the decompression bound for RouterInfo stores at 3072 bytes.
pub const MAX_RI_BUFFER_SIZE: usize = 3072;
/// This constant fixes the bound for raw lease-set store values at 4096 bytes.
pub const MAX_LS_BUFFER_SIZE: usize = 4096;

/// This constant fixes `I2NP_MAX_MESSAGE_SIZE` at 62708 bytes: destination
/// `DataMessage` bodies, which carry the I2CP envelope, and reassembled tunnel messages
/// must both fit within it.
pub const I2NP_MAX_MESSAGE_SIZE: usize = 62708;

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct DatabaseStore {
    /// This field holds the 32-byte key this store writes under.
    pub key: [u8; 32],
    /// This field holds the store type: 0 for RouterInfo and 1, 3, 5, or 7 for the
    /// LeaseSet forms.
    #[serde(default)]
    pub store_type: u8,
    /// This field holds the value to store as raw bytes, with gzip applied on the wire
    /// when the type calls for it.
    pub value: Vec<u8>,
    /// The reply token, zero when none is requested. A non-zero token, other than
    /// `0xFFFFFFFF`, asks the receiver to send a `DeliveryStatus` with this token back
    /// to `reply_ident`.
    #[serde(default)]
    pub reply_token: u32,
    /// This field holds the reply tunnel id, zero for direct delivery to `reply_ident`.
    #[serde(default)]
    pub reply_tunnel_id: u32,
    /// This field holds the reply destination hash, or the tunnel gateway that receives
    /// the answer.
    #[serde(default)]
    pub reply_ident: [u8; 32],
}

impl DatabaseStore {
    /// Encodes the store to wire format.
    ///
    /// The layout is `[key:32][type:1][reply_token:4]`, followed by
    /// `[tunnel_id:4][reply_ident:32]` when the token is set, and then the value.
    /// RouterInfo values are gzip-compressed behind a two-byte compressed-size prefix.
    /// Lease-set values are sent **raw**, with no size prefix and no compression.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(75 + self.value.len());
        b.extend_from_slice(&self.key);
        b.push(self.store_type);
        b.extend_from_slice(&self.reply_token.to_be_bytes());
        if self.reply_token != 0 {
            b.extend_from_slice(&self.reply_tunnel_id.to_be_bytes());
            b.extend_from_slice(&self.reply_ident);
        }
        if self.store_type == STORE_TYPE_ROUTER_INFO {
            use flate2::write::GzEncoder;
            use flate2::Compression;
            use std::io::Write;
            let mut gz = GzEncoder::new(Vec::new(), Compression::default());
            gz.write_all(&self.value).expect("gzip encode");
            let gz = gz.finish().expect("gzip finish");
            b.extend_from_slice(&(gz.len() as u16).to_be_bytes());
            b.extend_from_slice(&gz);
        } else {
            b.extend_from_slice(&self.value);
        }
        b
    }

    /// Decodes a store from wire format.
    ///
    /// The optional reply-tunnel block is read when `reply_token != 0`. RouterInfo
    /// values are gzip-inflated after their two-byte compressed size, while lease-set
    /// values are taken raw.
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() < 37 {
            return Err(anyhow!("dbstore too short"));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&data[0..32]);
        let store_type = data[32];
        let reply_token = u32::from_be_bytes(data[33..37].try_into().unwrap());
        let mut reply_tunnel_id = 0u32;
        let mut reply_ident = [0u8; 32];
        let mut off = 37usize;
        if reply_token != 0 {
            if data.len() < off + 36 {
                return Err(anyhow!("dbstore reply block truncated"));
            }
            reply_tunnel_id = u32::from_be_bytes(data[off..off + 4].try_into().unwrap());
            reply_ident.copy_from_slice(&data[off + 4..off + 36]);
            off += 36; // The reply tunnel id and gateway hash follow here.
        }
        if off > data.len() {
            return Err(anyhow!("dbstore truncated"));
        }
        if store_type != STORE_TYPE_ROUTER_INFO {
            // The LeaseSet family carries its value raw: compression is bypassed
            // for these types. The cap is checked before copying.
            let value_len = data.len() - off;
            if value_len > MAX_LS_BUFFER_SIZE {
                return Err(anyhow!("dbstore too large: {value_len} bytes"));
            }
            if value_len == 0 {
                return Err(anyhow!("dbstore empty lease set"));
            }
            let value = data[off..].to_vec();
            return Ok(Self {
                key,
                store_type,
                value,
                reply_token,
                reply_tunnel_id,
                reply_ident,
            });
        }
        if data.len() < off + 2 {
            return Err(anyhow!("dbstore truncated"));
        }
        let len = u16::from_be_bytes(data[off..off + 2].try_into().unwrap()) as usize;
        // The declared size and the inflated output are both bounded by 3072 bytes to
        // protect against decompression bombs from arbitrary peers.
        if len > MAX_RI_BUFFER_SIZE {
            return Err(anyhow!("dbstore too large: {} > {} bytes", len, MAX_RI_BUFFER_SIZE));
        }
        // Trailing bytes after the declared size are accepted; only an overrun is
        // rejected.
        if data.len() < off + 2 + len {
            return Err(anyhow!("dbstore length mismatch"));
        }
        use flate2::read::GzDecoder;
        use std::io::Read;
        let dec = GzDecoder::new(&data[off + 2..off + 2 + len]);
        let mut value = Vec::new();
        let mut limited = dec.take(MAX_RI_BUFFER_SIZE as u64 + 1);
        limited
            .read_to_end(&mut value)
            .map_err(|_| anyhow!("dbstore gzip decode failed"))?;
        // Only an uncompressed size strictly between zero and 3072 is accepted: exactly
        // 3072 is rejected as too large.
        if value.is_empty() || value.len() >= MAX_RI_BUFFER_SIZE {
            return Err(anyhow!(
                "dbstore inflate size {} outside 1..{}",
                value.len(),
                MAX_RI_BUFFER_SIZE
            ));
        }
        Ok(Self {
            key,
            store_type,
            value,
            reply_token,
            reply_tunnel_id,
            reply_ident,
        })
    }
}

/// The payload of a DatabaseSearchReply message.
///
/// It repeats the original lookup key and lists closer peers the sender suggests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DatabaseSearchReply {
    /// This field repeats the key the original lookup asked for.
    pub key: [u8; 32],
    /// This field holds the suggested closer router identities, each a 32-byte hash.
    pub peers: Vec<[u8; 32]>,
    /// This field holds the sender's RouterHash, appended on the wire as the `from`
    /// field.
    #[serde(default)]
    pub from: [u8; 32],
}

impl DatabaseSearchReply {
    /// Encodes the search reply to wire format:
    /// `[key:32][count:1][peer_0:32]...[peer_N:32][from:32]`.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(32 + 1 + self.peers.len() * 32 + 32);
        b.extend_from_slice(&self.key);
        b.push(self.peers.len() as u8);
        for p in &self.peers {
            b.extend_from_slice(p);
        }
        b.extend_from_slice(&self.from);
        b
    }

    /// Decodes a search reply from wire format.
    ///
    /// The trailing 32-byte sender hash is what the wire convention emits, but replies
    /// without it, such as those from older local tests, are still accepted.
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() < 33 {
            return Err(anyhow!("dbsearchreply too short"));
        }
        let mut key = [0u8; 32];
        key.copy_from_slice(&data[0..32]);
        let count = data[32] as usize;
        let base = 33 + count * 32;
        // Only an overrun is rejected, and trailing bytes are tolerated.
        if data.len() < base {
            return Err(anyhow!("dbsearchreply length mismatch"));
        }
        let mut peers = Vec::with_capacity(count);
        let mut i = 33;
        for _ in 0..count {
            let mut pk = [0u8; 32];
            pk.copy_from_slice(&data[i..i + 32]);
            i += 32;
            peers.push(pk);
        }
        let mut from = [0u8; 32];
        if data.len() >= base + 32 {
            from.copy_from_slice(&data[base..base + 32]);
        }
        Ok(Self { key, peers, from })
    }
}

// The early placeholder encoding modelled a build request as a variable number of hop
// descriptors, each 64 bytes shaped as `[peer_id:32][iv_key:16][layer_key:16]`. Real
// I2P fixes the record size and layers encryption over it; the model here kept
// placeholders until the 528-byte records described below took over.

// The spec-like scaffold for Tunnel Build uses fixed 528-byte records per hop. Real
// builds carry eight records, some of them unused padding, while this model allows one
// through eight and encodes them as
// `[count:1][record0 528][record1 528]...[recordN-1 528]`. Each record is still a
// plaintext placeholder awaiting layered encryption, with the layout:
//  0..32   target hop peer hash (here a 32-byte public key)
// 32..48   layer key (16)
// 48..64   iv key (16)
// 64..96   next hop peer id (32), or zeros for the last hop
// 96..528  random padding (432 bytes)
// This development placeholder offers no production anonymity and must not be relied
// upon for it.

/// This struct wraps a tunnel build record of 528 bytes, the fixed size used in tunnel
/// build messages.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelBuildRecord(pub [u8; 528]);

impl Serialize for TunnelBuildRecord {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.0)
    }
}

impl<'de> Deserialize<'de> for TunnelBuildRecord {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes: &[u8] = serde::Deserialize::deserialize(deserializer)?;
        if bytes.len() != 528 {
            return Err(serde::de::Error::custom("expected 528 bytes"));
        }
        let mut arr = [0u8; 528];
        arr.copy_from_slice(bytes);
        Ok(TunnelBuildRecord(arr))
    }
}

/// A tunnel build message with eight fixed records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelBuildMsg {
    /// This field holds the eight build records.
    pub records: [TunnelBuildRecord; 8],
}

impl TunnelBuildMsg {
    /// Encodes the records to wire format as `[record0:528]...[record7:528]`.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(8 * 528);
        for r in &self.records {
            b.extend_from_slice(&r.0);
        }
        b
    }

    /// Decodes eight records from wire format, rejecting any other length.
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() != 8 * 528 {
            return Err(anyhow!("fixed tunnel build length mismatch"));
        }
        let mut i = 0;
        let mut vec: Vec<TunnelBuildRecord> = Vec::with_capacity(8);
        for _ in 0..8 {
            let mut rec = [0u8; 528];
            rec.copy_from_slice(&data[i..i + 528]);
            i += 528;
            vec.push(TunnelBuildRecord(rec));
        }
        let records: [TunnelBuildRecord; 8] = vec.try_into().expect("len 8");
        Ok(Self { records })
    }
}

/// A tunnel build message of one to eight records.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariableTunnelBuildMsg {
    /// This field holds the build records, one through eight in number.
    pub records: Vec<TunnelBuildRecord>,
}

impl VariableTunnelBuildMsg {
    /// Encodes to wire format as `[count:1][record0:528]...[recordN:528]`.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(1 + self.records.len() * 528);
        b.push(self.records.len() as u8);
        for r in &self.records {
            b.extend_from_slice(&r.0);
        }
        b
    }

    /// Decodes a variable build message from wire format.
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.is_empty() {
            return Err(anyhow!("vtbm empty"));
        }
        let count = data[0] as usize;
        if count == 0 || count > 8 {
            return Err(anyhow!("vtbm count"));
        }
        // Trailing bytes after the declared records are accepted.
        if data.len() < 1 + count * 528 {
            return Err(anyhow!("vtbm length"));
        }
        let mut records = Vec::with_capacity(count);
        let mut i = 1;
        for _ in 0..count {
            let mut rec = [0u8; 528];
            rec.copy_from_slice(&data[i..i + 528]);
            i += 528;
            records.push(TunnelBuildRecord(rec));
        }
        Ok(Self { records })
    }
}

/// This constant fixes `SHORT_TUNNEL_BUILD_RECORD_SIZE`, the size of a short
/// ECIES-X25519 tunnel build record, at 218 bytes.
pub const SHORT_TUNNEL_BUILD_RECORD_SIZE: usize = 218;

/// A short tunnel build message with 218-byte ECIES-X25519 records, used by types 25
/// and 26.
///
/// The wire format is `[count:1][record0:218]...[recordN:218]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ShortTunnelBuildMsg {
    /// This field holds the short build records, one through eight in number.
    pub records: Vec<[u8; SHORT_TUNNEL_BUILD_RECORD_SIZE]>,
}

impl Serialize for ShortTunnelBuildMsg {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_bytes(&self.encode())
    }
}

impl<'de> Deserialize<'de> for ShortTunnelBuildMsg {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let bytes: &[u8] = serde::Deserialize::deserialize(deserializer)?;
        Self::decode(bytes).map_err(serde::de::Error::custom)
    }
}

impl ShortTunnelBuildMsg {
    /// Encodes to wire format as a one-byte count followed by 218-byte records.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(1 + self.records.len() * SHORT_TUNNEL_BUILD_RECORD_SIZE);
        b.push(self.records.len() as u8);
        for r in &self.records {
            b.extend_from_slice(r);
        }
        b
    }

    /// Decodes a short build message from wire format.
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.is_empty() {
            return Err(anyhow!("stbm empty"));
        }
        let count = data[0] as usize;
        if count == 0 || count > 8 {
            return Err(anyhow!("stbm count"));
        }
        // Trailing bytes after the declared records are accepted.
        if data.len() < 1 + count * SHORT_TUNNEL_BUILD_RECORD_SIZE {
            return Err(anyhow!("stbm length"));
        }
        let mut records = Vec::with_capacity(count);
        let mut i = 1;
        for _ in 0..count {
            let mut rec = [0u8; SHORT_TUNNEL_BUILD_RECORD_SIZE];
            rec.copy_from_slice(&data[i..i + SHORT_TUNNEL_BUILD_RECORD_SIZE]);
            i += SHORT_TUNNEL_BUILD_RECORD_SIZE;
            records.push(rec);
        }
        Ok(Self { records })
    }
}

/// A tunnel build reply message with eight fixed records in standard wire format.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TunnelBuildReplyMsg {
    /// This field holds the eight reply records, each 528 bytes.
    pub records: [TunnelBuildRecord; 8],
}

impl TunnelBuildReplyMsg {
    /// Encodes the reply as `[record0:528]...[record7:528]`.
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(8 * 528);
        for r in &self.records {
            b.extend_from_slice(&r.0);
        }
        b
    }

    /// Decodes eight reply records from wire format.
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() != 8 * 528 {
            return Err(anyhow!("tunnel build reply length mismatch"));
        }
        let mut records = Vec::with_capacity(8);
        for i in 0..8 {
            let mut rec = [0u8; 528];
            rec.copy_from_slice(&data[i * 528..(i + 1) * 528]);
            records.push(TunnelBuildRecord(rec));
        }
        let records: [TunnelBuildRecord; 8] = records.try_into().expect("len 8");
        Ok(Self { records })
    }
}

/// A variable-length tunnel build reply message in standard wire format:
/// `[count:1][record0:528]...[recordN:528]`.
///
/// The per-hop return codes sit inside the records at offset 511 and become readable
/// only after the creator's onion decryption
/// (`i2p_i2np::tunnel_build::process_build_response`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VariableTunnelBuildReplyMsg {
    /// This field holds the reply records carried by this message.
    pub records: Vec<TunnelBuildRecord>,
}

impl VariableTunnelBuildReplyMsg {
    /// Encodes the reply records to wire format behind a one-byte count.
    pub fn encode(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(1 + self.records.len() * 528);
        v.push(self.records.len() as u8);
        for r in &self.records {
            v.extend_from_slice(&r.0);
        }
        v
    }

    /// Decodes a variable build reply from wire format.
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.is_empty() {
            return Err(anyhow!("vtbm reply empty"));
        }
        let count = data[0] as usize;
        if count == 0 || count > 8 {
            return Err(anyhow!("vtbm reply count"));
        }
        // Trailing bytes after the declared records are accepted.
        if data.len() < 1 + count * 528 {
            return Err(anyhow!("vtbm reply length"));
        }
        let mut records = Vec::with_capacity(count);
        for i in 0..count {
            let mut rec = [0u8; 528];
            rec.copy_from_slice(&data[1 + i * 528..1 + (i + 1) * 528]);
            records.push(TunnelBuildRecord(rec));
        }
        Ok(Self { records })
    }
}

/// A tunnel gateway message, `[tunnel_id:4 BE][len:2 BE][msg]`, which asks the
/// receiving router to wrap `msg` into a `TunnelData` message and send it through the
/// tunnel named by `tunnel_id`.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelGatewayMsg {
    pub tunnel_id: u32,
    pub msg: Vec<u8>,
}

impl TunnelGatewayMsg {
    /// Encodes the gateway message to wire format.
    pub fn encode(&self) -> Vec<u8> {
        // The two-byte length field is clamped to match the body, since an overlong
        // payload is a caller bug and would otherwise disagree with its length.
        let declared = self.msg.len().min(u16::MAX as usize);
        debug_assert_eq!(
            declared,
            self.msg.len(),
            "tunnel gateway payload exceeds the 65535-byte length field"
        );
        let mut b = Vec::with_capacity(6 + declared);
        b.extend_from_slice(&self.tunnel_id.to_be_bytes());
        b.extend_from_slice(&(declared as u16).to_be_bytes());
        b.extend_from_slice(&self.msg[..declared]);
        b
    }

    /// Decodes a gateway message from wire format.
    ///
    /// Trailing bytes after the declared length are tolerated, since the length only
    /// bounds the payload; an empty payload is rejected.
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() < 6 {
            return Err(anyhow!("tunnel gateway too short"));
        }
        let tunnel_id = u32::from_be_bytes(data[0..4].try_into().unwrap());
        let ln = u16::from_be_bytes([data[4], data[5]]) as usize;
        if ln == 0 {
            return Err(anyhow!("tunnel gateway empty payload"));
        }
        if data.len() < 6 + ln {
            return Err(anyhow!("tunnel gateway length mismatch"));
        }
        Ok(Self {
            tunnel_id,
            msg: data[6..6 + ln].to_vec(),
        })
    }
}

/// A tunnel data message.
///
/// The fixed wire format puts the I2NP payload at `[tunnel_id:4][block:1024]`, 1028
/// bytes in all; the block itself is `[iv:16][cbc region:1008]`, a size fixed by
/// `TUNNEL_DATA_BLOCK_SIZE`, and there is no inner length field.
///
/// The message owns the full 1028-byte wire payload so that the transit forward
/// path can rewrite the tunnel id and re-encrypt the block **in place**, without a
/// single heap allocation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TunnelDataMsg {
    /// This field holds the full wire payload, a four-byte tunnel id followed by the
    /// 1024-byte block.
    pub payload: Vec<u8>,
}

impl TunnelDataMsg {
    /// This constant gives the total wire size: a four-byte tunnel id plus a 1024-byte
    /// block.
    pub const WIRE_SIZE: usize = 4 + i2p_crypto::tunnel_crypto::TUNNEL_DATA_BLOCK_SIZE;

    /// Builds a tunnel data message from a tunnel id and an encrypted 1024-byte block.
    ///
    /// The block is fixed-size in every implementation; a different length is a caller
    /// bug and would produce a frame that every peer, including this one, rejects.
    pub fn new(tunnel_id: u32, data: Vec<u8>) -> Self {
        assert_eq!(
            data.len(),
            i2p_crypto::tunnel_crypto::TUNNEL_DATA_BLOCK_SIZE,
            "tunnel data block must be 1024 bytes"
        );
        let mut payload = Vec::with_capacity(Self::WIRE_SIZE);
        payload.extend_from_slice(&tunnel_id.to_be_bytes());
        payload.extend_from_slice(&data);
        Self { payload }
    }

    /// This method returns the tunnel id read from the first four bytes.
    pub fn tunnel_id(&self) -> u32 {
        u32::from_be_bytes(
            self.payload[..4]
                .try_into()
                .expect("the payload starts with the tunnel id"),
        )
    }

    /// This method returns the encrypted 1024-byte block that follows the tunnel id.
    pub fn data(&self) -> &[u8] {
        &self.payload[4..]
    }

    /// Encodes to wire format as `[tunnel_id:4][data]`, copying the payload.
    pub fn encode(&self) -> Vec<u8> {
        self.payload.clone()
    }

    /// Hands back the owned wire payload without copying it.
    pub fn into_payload(self) -> Vec<u8> {
        self.payload
    }

    /// Decodes a tunnel data message from wire format.
    ///
    /// `data` must be exactly 1028 bytes, the block size plus four.
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() != Self::WIRE_SIZE {
            return Err(anyhow!(
                "tunneldata must be {} bytes, got {}",
                Self::WIRE_SIZE,
                data.len()
            ));
        }
        Ok(Self {
            payload: data.to_vec(),
        })
    }

    /// Decodes from an already-owned wire payload without copying it: the inbound
    /// `TunnelData` handler hands its buffer over and the transit hop mutates that
    /// same allocation in place.
    pub fn from_owned_payload(payload: Vec<u8>) -> Result<Self> {
        if payload.len() != Self::WIRE_SIZE {
            return Err(anyhow!(
                "tunneldata must be {} bytes, got {}",
                Self::WIRE_SIZE,
                payload.len()
            ));
        }
        Ok(Self { payload })
    }
}

/// An I2NP `DeliveryStatus` message (type 10).
///
/// The wire payload is always exactly **12 bytes**: `[msg_id:4 BE][timestamp_ms:8 BE]`,
/// as the I2NP specification prescribes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DeliveryStatusMsg {
    /// This field holds the reply token, or message id, being confirmed.
    pub msg_id: u32,
    /// This field holds the creation timestamp in milliseconds since the Unix epoch, or
    /// a monotonic marker when the status serves as a self-probe.
    pub timestamp_ms: u64,
}

impl DeliveryStatusMsg {
    /// This constant fixes the wire size of a DeliveryStatus payload at four bytes plus
    /// eight, twelve in all.
    pub const WIRE_SIZE: usize = 12;

    pub const fn new(msg_id: u32, timestamp_ms: u64) -> Self {
        Self {
            msg_id,
            timestamp_ms,
        }
    }

    /// Encodes the message as the 12-byte big-endian wire payload.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(Self::WIRE_SIZE);
        out.extend_from_slice(&self.msg_id.to_be_bytes());
        out.extend_from_slice(&self.timestamp_ms.to_be_bytes());
        out
    }

    /// Decodes from a payload that must be exactly 12 bytes long.
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() != Self::WIRE_SIZE {
            return Err(anyhow!(
                "delivery status must be {} bytes, got {}",
                Self::WIRE_SIZE,
                data.len()
            ));
        }
        let msg_id = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
        let timestamp_ms = u64::from_be_bytes([
            data[4], data[5], data[6], data[7], data[8], data[9], data[10], data[11],
        ]);
        Ok(Self {
            msg_id,
            timestamp_ms,
        })
    }

    /// Wraps the status into an [`I2npMessage`] of type
    /// [`I2npMessageType::DeliveryStatus`].
    pub fn to_i2np_message(&self) -> I2npMessage {
        I2npMessage {
            msg_type: I2npMessageType::DeliveryStatus,
            payload: self.encode(),
        }
    }
}

#[cfg(test)]
mod tests;
