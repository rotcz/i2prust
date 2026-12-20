//! Garlic message support as the I2NP specification describes it.
//!
//! Garlic wraps I2NP messages in layers of encryption, and this module offers two
//! modes: an **ElGamal/AES** mode that exchanges keys with ElGamal and carries bulk
//! data under AES-256-CBC, and an **ECIES/X25519** mode that performs X25519 ECDH and
//! seals with ChaCha20Poly1305 AEAD in a ratcheted session.
//!
//! ## Garlic Envelope (ElGamal/AES mode)
//!
//! Two variants exist.
//!
//! **New session (no tag):**
//! ```text
//! [ElGamalBlock:514]  -- encrypted with recipient's ElGamal public key
//!   + sessionKey:32   -- random AES-256 session key
//!   + preIV:32        -- random pre-IV (SHA256 -> IV)
//!   + padding:158
//! [AESBlock...]       -- AES-256-CBC encrypted
//! ```
//!
//! **Existing session (with tag):**
//! ```text
//! [SessionTag:32]     -- previously shared session tag
//! [AESBlock...]       -- AES-256-CBC encrypted
//! ```
//!
//! ## AESBlock Format
//!
//! ```text
//! [tagCount:2]        -- number of new session tags (0 if none)
//! [tags:tagCount*32]  -- new session tags
//! [payloadSize:4]     -- size of garlic payload
//! [payloadHash:32]    -- SHA256 of payload
//! [flag:1]            -- bit0 = has new session key
//! [newKey?:32]        -- optional new AES session key
//! [payload...]        -- garlic payload (AES-256-CBC encrypted)
//! ```
//!
//! ## Garlic Payload Format
//!
//! ```text
//! [numCloves:1]       -- number of cloves
//! [cloves...]         -- repeated clove structures
//! [certificate:3]     -- always zeros
//! [msgID:4]           -- random message ID
//! [expiration:8]      -- milliseconds since epoch
//! ```
//!
//! ## Garlic Clove Format
//!
//! ```text
//! [flag:1]            -- bits: 7=encrypted, 6-5=deliveryType
//! [deliveryInstructions...]
//!   Local:            -- nothing
//!   Destination:      [destHash:32]
//!   Router:           [routerHash:32]
//!   Tunnel:           [gwHash:32][gwTunnel:4]
//! [I2NPmessage...]    -- full I2NP message (type + header + payload)
//! [cloveID:4]         -- random clove ID
//! [expiration:8]      -- milliseconds since epoch
//! [certificate:3]     -- always zeros
//! ```
//!
//! ## Delivery Types
//!
//! | Value | Type        | Description                          |
//! |-------|-------------|--------------------------------------|
//! | 0     | Local       | Message for this router/destination  |
//! | 1     | Destination | Forward to destination (by IdentHash)|
//! | 2     | Router      | Forward to router (by IdentHash)     |
//! | 3     | Tunnel      | Forward through tunnel (gwHash+tunnelID) |

use crate::msg::{I2npMessage, I2npMessageType};
use anyhow::{anyhow, Result};
use rand::rngs::SysRng;
use rand::{CryptoRng, Rng, TryRng};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

// The constants gathered here fix the block sizes, key lengths, and default timings of
// the garlic layer.

/// The ElGamal plaintext block is 222 bytes: a 32-byte session key, a 32-byte pre-IV,
/// and 158 bytes of padding. The ciphertext is 514 bytes, shaped as
/// `[0x00][a:256][0x00][b:256]`.
pub const ELGAMAL_BLOCK_SIZE: usize = i2p_crypto::elgamal::ELGAMAL_PT_SIZE;

/// An AES session key occupies 32 bytes.
pub const AES_KEY_SIZE: usize = 32;

/// A session tag occupies 32 bytes.
pub const TAG_SIZE: usize = 32;

/// A SHA-256 hash occupies 32 bytes.
pub const HASH_SIZE: usize = 32;

/// By default a new session mints eight fresh session tags.
pub const DEFAULT_NUM_TAGS: u16 = 8;

/// By default a message expires eight seconds from the present.
pub const DEFAULT_EXPIRATION_OFFSET_MS: u64 = 8000;

// A garlic clove names where its message should go with a two-bit delivery type.

/// The garlic delivery type occupies two bits, stored in bits 5 and 6 of the clove flag
/// byte.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GarlicDeliveryType {
    /// A clove of this type is kept for local processing.
    Local = 0,
    /// A clove of this type is forwarded to a destination identified by its ident hash.
    Destination = 1,
    /// A clove of this type is forwarded to a router identified by its ident hash.
    Router = 2,
    /// A clove of this type is forwarded through a tunnel to its gateway.
    Tunnel = 3,
}

impl GarlicDeliveryType {
    /// Reads the two-bit delivery type out of a flag byte, returning `None` when the
    /// value is unknown.
    pub fn from_flag(flag: u8) -> Option<Self> {
        match (flag >> 5) & 0x03 {
            0 => Some(GarlicDeliveryType::Local),
            1 => Some(GarlicDeliveryType::Destination),
            2 => Some(GarlicDeliveryType::Router),
            3 => Some(GarlicDeliveryType::Tunnel),
            _ => None,
        }
    }

    /// Places the delivery type into bits 5 and 6 of a flag byte.
    pub fn to_flag_byte(self) -> u8 {
        (self as u8) << 5
    }
}

// Delivery instructions combine the type with the addresses each forwarding mode needs.

/// These are the delivery instructions a garlic clove carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeliveryInstructions {
    /// The clove is processed here.
    Local,
    /// The clove is forwarded to the destination whose ident hash is given.
    Destination([u8; 32]),
    /// The clove is forwarded to the router whose ident hash is given.
    Router([u8; 32]),
    /// The clove is forwarded through the named tunnel at its gateway.
    Tunnel {
        /// This field holds the gateway router's ident hash.
        gw_hash: [u8; 32],
        /// This field holds the tunnel id expected at the gateway.
        gw_tunnel: u32,
    },
}

impl DeliveryInstructions {
    /// Reports which delivery type these instructions describe.
    pub fn delivery_type(&self) -> GarlicDeliveryType {
        match self {
            DeliveryInstructions::Local => GarlicDeliveryType::Local,
            DeliveryInstructions::Destination(_) => GarlicDeliveryType::Destination,
            DeliveryInstructions::Router(_) => GarlicDeliveryType::Router,
            DeliveryInstructions::Tunnel { .. } => GarlicDeliveryType::Tunnel,
        }
    }

    /// Encodes the delivery instructions, returning the flag byte and the instruction
    /// bytes that follow it.
    pub fn encode(&self) -> (u8, Vec<u8>) {
        let flag = self.delivery_type().to_flag_byte();
        let mut instructions = Vec::new();
        match self {
            DeliveryInstructions::Local => {}
            DeliveryInstructions::Destination(hash) => {
                instructions.extend_from_slice(hash);
            }
            DeliveryInstructions::Router(hash) => {
                instructions.extend_from_slice(hash);
            }
            DeliveryInstructions::Tunnel { gw_hash, gw_tunnel } => {
                instructions.extend_from_slice(gw_hash);
                instructions.extend_from_slice(&gw_tunnel.to_be_bytes());
            }
        }
        (flag, instructions)
    }

    /// Decodes delivery instructions from a flag byte and the bytes that follow,
    /// returning the instructions and the number of bytes consumed.
    pub fn decode(flag: u8, data: &[u8]) -> Result<(Self, usize)> {
        // Legacy encrypted cloves, marked by bit 7 of the flag, place a 32-byte session
        // key ahead of the delivery instructions. No current sender emits them, but
        // consuming the key keeps the rest of such a clove parseable should one ever
        // arrive.
        let mut offset = 0usize;
        if flag & 0x80 != 0 {
            if data.len() < 32 {
                return Err(anyhow!("truncated encrypted clove session key"));
            }
            offset = 32;
        }
        let data = &data[offset..];
        let delivery_type = GarlicDeliveryType::from_flag(flag)
            .ok_or_else(|| anyhow!("invalid delivery type in flag {:#04x}", flag))?;
        match delivery_type {
            GarlicDeliveryType::Local => Ok((DeliveryInstructions::Local, offset)),
            GarlicDeliveryType::Destination => {
                if data.len() < 32 {
                    return Err(anyhow!("truncated destination hash"));
                }
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&data[..32]);
                Ok((DeliveryInstructions::Destination(hash), offset + 32))
            }
            GarlicDeliveryType::Router => {
                if data.len() < 32 {
                    return Err(anyhow!("truncated router hash"));
                }
                let mut hash = [0u8; 32];
                hash.copy_from_slice(&data[..32]);
                Ok((DeliveryInstructions::Router(hash), offset + 32))
            }
            GarlicDeliveryType::Tunnel => {
                if data.len() < 36 {
                    return Err(anyhow!("truncated tunnel instructions"));
                }
                let mut gw_hash = [0u8; 32];
                gw_hash.copy_from_slice(&data[..32]);
                let gw_tunnel = u32::from_be_bytes([data[32], data[33], data[34], data[35]]);
                Ok((
                    DeliveryInstructions::Tunnel { gw_hash, gw_tunnel },
                    offset + 36,
                ))
            }
        }
    }
}

// A garlic clove binds one I2NP message to its delivery instructions and timestamps.

/// One garlic clove holds an I2NP message together with the instructions for delivering
/// it.
#[derive(Debug, Clone)]
pub struct GarlicClove {
    /// This field says where and how the clove should be delivered.
    pub delivery: DeliveryInstructions,
    /// This field holds the complete I2NP frame, type byte, header, and payload
    /// together.
    pub message: I2npMessage,
    /// This field carries an identifier chosen at random for this clove.
    pub clove_id: u32,
    /// This field records the moment the clove expires, in milliseconds since the
    /// epoch.
    pub expiration: u64,
}

impl GarlicClove {
    /// Creates a garlic clove with fresh random id and expiry for the given delivery
    /// and message.
    pub fn new(delivery: DeliveryInstructions, message: I2npMessage) -> Self {
        let mut clove_id = [0u8; 4];
        rand::rng().fill_bytes(&mut clove_id);
        let clove_id = u32::from_be_bytes(clove_id);
        let expiration = crate::msg::now_ms() + DEFAULT_EXPIRATION_OFFSET_MS;
        GarlicClove {
            delivery,
            message,
            clove_id,
            expiration,
        }
    }

    /// Encodes the clove as
    /// `[flag:1][instructions...][I2NPmsg][cloveID:4][expiration:8][cert:3]`.
    pub fn encode(&self) -> Vec<u8> {
        let (flag, instructions) = self.delivery.encode();
        // The embedded I2NP header always carries a fresh random message id and an
        // expiration of eight seconds from now. Leaving those fields as zeros made
        // receivers see a zero-length, duplicate, or expired header.
        let mut id = [0u8; 4];
        rand::rng().fill_bytes(&mut id);
        let msg_bytes = self.message.encode_full(
            u32::from_be_bytes(id),
            crate::msg::now_ms() + DEFAULT_EXPIRATION_OFFSET_MS,
        );
        let mut out = Vec::new();
        out.push(flag);
        out.extend_from_slice(&instructions);
        out.extend_from_slice(&msg_bytes);
        out.extend_from_slice(&self.clove_id.to_be_bytes());
        out.extend_from_slice(&self.expiration.to_be_bytes());
        out.extend_from_slice(&[0u8; 3]); // The three certificate bytes are always zero.
        out
    }

    /// Decodes a clove from bytes, returning the clove and the number of bytes
    /// consumed.
    pub fn decode(data: &[u8]) -> Result<(Self, usize)> {
        if data.is_empty() {
            return Err(anyhow!("empty clove data"));
        }
        let flag = data[0];
        let mut offset = 1usize;

        // The delivery instructions come first.
        let (delivery, consumed) = DeliveryInstructions::decode(flag, &data[offset..])?;
        offset += consumed;

        // The I2NP message follows as a full frame with the standard 16-byte header.
        let remaining = &data[offset..];
        if remaining.len() < 16 {
            // A standard I2NP header is 16 bytes: one type byte, four id bytes, eight
            // expiration bytes, two size bytes, and one checksum byte.
            return Err(anyhow!("clove too short for I2NP message"));
        }
        // The header is read by hand so the payload size is known before slicing.
        let msg_type_byte = remaining[0];
        let msg_type = match msg_type_byte {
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
            _ => return Err(anyhow!("unknown I2NP type in clove")),
        };
        let _msg_id = u32::from_be_bytes([remaining[1], remaining[2], remaining[3], remaining[4]]);
        let _expiration = u64::from_be_bytes([
            remaining[5],
            remaining[6],
            remaining[7],
            remaining[8],
            remaining[9],
            remaining[10],
            remaining[11],
            remaining[12],
        ]);
        let payload_size = u16::from_be_bytes([remaining[13], remaining[14]]) as usize;
        // The header fields are one type byte, a four-byte id, an eight-byte
        // expiration, a two-byte size, and one checksum byte.
        let header_size = crate::msg::I2npMessage::HEADER_SIZE;
        if remaining.len() < header_size + payload_size {
            return Err(anyhow!("clove I2NP payload truncated"));
        }
        // The checksum is the first byte of SHA-256 over the payload.
        let chks = remaining[15];
        {
            use sha2::{Digest, Sha256};
            let payload_bytes = &remaining[header_size..header_size + payload_size];
            if Sha256::digest(payload_bytes)[0] != chks {
                return Err(anyhow!("clove I2NP checksum mismatch"));
            }
        }
        let payload = remaining[header_size..header_size + payload_size].to_vec();
        let msg = I2npMessage { msg_type, payload };
        let msg_size = header_size + payload_size;
        offset += msg_size;

        // The four-byte clove id follows the message.
        if offset + 4 > data.len() {
            return Err(anyhow!("truncated clove ID"));
        }
        let clove_id = u32::from_be_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]);
        offset += 4;

        // An eight-byte expiration follows the clove id.
        if offset + 8 > data.len() {
            return Err(anyhow!("truncated clove expiration"));
        }
        let expiration = u64::from_be_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
            data[offset + 4],
            data[offset + 5],
            data[offset + 6],
            data[offset + 7],
        ]);
        offset += 8;

        // The clove ends with three certificate bytes, always zero.
        if offset + 3 > data.len() {
            return Err(anyhow!("truncated clove certificate"));
        }
        offset += 3;

        Ok((
            GarlicClove {
                delivery,
                message: msg,
                clove_id,
                expiration,
            },
            offset,
        ))
    }
}

// The inner garlic payload gathers the cloves and stamps its own id and expiration.

/// This struct describes the inner garlic payload as it appears after AES decryption.
#[derive(Debug, Clone)]
pub struct GarlicPayload {
    /// This field holds the cloves carried by this payload.
    pub cloves: Vec<GarlicClove>,
    /// This field carries a message id drawn at random.
    pub msg_id: u32,
    /// This field records the payload's expiration, in milliseconds since the epoch.
    pub expiration: u64,
}

impl GarlicPayload {
    /// Creates a garlic payload around the given cloves with a fresh id and default
    /// expiry.
    pub fn new(cloves: Vec<GarlicClove>) -> Self {
        let mut msg_id_bytes = [0u8; 4];
        rand::rng().fill_bytes(&mut msg_id_bytes);
        let msg_id = u32::from_be_bytes(msg_id_bytes);
        let expiration = crate::msg::now_ms() + DEFAULT_EXPIRATION_OFFSET_MS;
        GarlicPayload {
            cloves,
            msg_id,
            expiration,
        }
    }

    /// Encodes the payload as
    /// `[numCloves:1][cloves...][cert:3][msgID:4][expiration:8]`.
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        out.push(self.cloves.len() as u8);
        for clove in &self.cloves {
            out.extend_from_slice(&clove.encode());
        }
        out.extend_from_slice(&[0u8; 3]); // The three certificate bytes are zero.
        out.extend_from_slice(&self.msg_id.to_be_bytes());
        out.extend_from_slice(&self.expiration.to_be_bytes());
        out
    }

    /// Decodes a garlic payload from its wire bytes.
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.is_empty() {
            return Err(anyhow!("empty garlic payload"));
        }
        let num_cloves = data[0] as usize;
        let mut offset = 1usize;
        let mut cloves = Vec::with_capacity(num_cloves);
        for _ in 0..num_cloves {
            let (clove, consumed) = GarlicClove::decode(&data[offset..])?;
            offset += consumed;
            cloves.push(clove);
        }

        // The three certificate bytes are read next.
        if offset + 3 > data.len() {
            return Err(anyhow!("truncated payload certificate"));
        }
        offset += 3;

        // The four-byte message id follows.
        if offset + 4 > data.len() {
            return Err(anyhow!("truncated payload msgID"));
        }
        let msg_id = u32::from_be_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
        ]);
        offset += 4;

        // The eight-byte expiration closes the payload.
        if offset + 8 > data.len() {
            return Err(anyhow!("truncated payload expiration"));
        }
        let expiration = u64::from_be_bytes([
            data[offset],
            data[offset + 1],
            data[offset + 2],
            data[offset + 3],
            data[offset + 4],
            data[offset + 5],
            data[offset + 6],
            data[offset + 7],
        ]);
        // The offset now rests past the expiration field.
        let _ = offset;

        Ok(GarlicPayload {
            cloves,
            msg_id,
            expiration,
        })
    }
}

// An AES block wraps the encrypted garlic payload together with the session tags it
// introduces.

/// This type represents a block inside a garlic message whose plaintext was sealed with
/// AES-256-CBC.
#[derive(Debug, Clone)]
pub struct AesBlock {
    /// This field holds the new session tags offered to the recipient, empty when none
    /// are offered.
    pub new_tags: Vec<[u8; 32]>,
    /// This field holds an optional replacement session key, absent when the sender
    /// keeps the current one.
    pub new_key: Option<[u8; 32]>,
    /// This field holds the garlic payload carried inside the block.
    pub payload: GarlicPayload,
}

impl AesBlock {
    /// Encodes and encrypts an AES block. The plaintext layout before encryption is
    /// `[tagCount:2][tags:tagCount*32][payloadSize:4][payloadHash:32][flag:1][newKey?:32][payload]`.
    pub fn encrypt(
        payload: GarlicPayload,
        new_tags: Vec<[u8; 32]>,
        new_key: Option<[u8; 32]>,
        key: &[u8; 32],
        iv: &[u8; 16],
    ) -> Result<Vec<u8>> {
        let payload_bytes = payload.encode();
        let payload_hash = Sha256::digest(&payload_bytes);

        let flag: u8 = if new_key.is_some() { 1 } else { 0 };

        // The plaintext is assembled field by field.
        let mut pt = Vec::new();
        // Two bytes announce how many tags follow.
        pt.extend_from_slice(&(new_tags.len() as u16).to_be_bytes());
        // Each session tag is written in full.
        for tag in &new_tags {
            pt.extend_from_slice(tag);
        }
        // Four bytes record the payload size.
        pt.extend_from_slice(&(payload_bytes.len() as u32).to_be_bytes());
        // The 32-byte payload hash comes next.
        pt.extend_from_slice(&payload_hash);
        // One flag byte signals whether a new key is present.
        pt.push(flag);
        // The optional new session key is written when present.
        if let Some(k) = &new_key {
            pt.extend_from_slice(k);
        }
        // The payload bytes close the plaintext.
        pt.extend_from_slice(&payload_bytes);

        // Zero padding brings the plaintext to a multiple of the 16-byte AES block
        // size.
        let rem = pt.len() % 16;
        if rem != 0 {
            pt.extend(std::iter::repeat_n(0u8, 16 - rem));
        }

        // The padded plaintext is encrypted with AES-256-CBC.
        use aes::Aes256;
        use cbc::cipher::{block_padding::NoPadding, BlockModeEncrypt, KeyIvInit};
        type Aes256CbcEnc = cbc::Encryptor<Aes256>;

        let cipher =
            Aes256CbcEnc::new_from_slices(key, iv).map_err(|_| anyhow!("AES-CBC init failed"))?;
        let ct = cipher.encrypt_padded_vec::<NoPadding>(&pt);

        Ok(ct)
    }

    /// Decrypts an AES block and decodes the fields within its plaintext.
    pub fn decrypt(data: &[u8], key: &[u8; 32], iv: &[u8; 16]) -> Result<Self> {
        if !data.len().is_multiple_of(16) {
            return Err(anyhow!("AES block not multiple of 16"));
        }

        // The ciphertext is opened with AES-256-CBC.
        use aes::Aes256;
        use cbc::cipher::{block_padding::NoPadding, BlockModeDecrypt, KeyIvInit};
        type Aes256CbcDec = cbc::Decryptor<Aes256>;

        let cipher = Aes256CbcDec::new_from_slices(key, iv)
            .map_err(|_| anyhow!("AES-CBC decrypt init failed"))?;
        let pt = cipher
            .decrypt_padded_vec::<NoPadding>(data)
            .map_err(|_| anyhow!("AES-CBC decrypt failed"))?;

        let mut offset = 0usize;

        // The tag count is read from the first two bytes.
        if offset + 2 > pt.len() {
            return Err(anyhow!("truncated AES block: tagCount"));
        }
        let tag_count = u16::from_be_bytes([pt[offset], pt[offset + 1]]) as usize;
        offset += 2;

        // Each announced session tag is read in turn.
        let mut new_tags = Vec::with_capacity(tag_count);
        for _ in 0..tag_count {
            if offset + 32 > pt.len() {
                return Err(anyhow!("truncated AES block: tag"));
            }
            let mut tag = [0u8; 32];
            tag.copy_from_slice(&pt[offset..offset + 32]);
            offset += 32;
            new_tags.push(tag);
        }

        // The four-byte payload size is read next.
        if offset + 4 > pt.len() {
            return Err(anyhow!("truncated AES block: payloadSize"));
        }
        let payload_size =
            u32::from_be_bytes([pt[offset], pt[offset + 1], pt[offset + 2], pt[offset + 3]])
                as usize;
        offset += 4;

        // The 32-byte expected hash follows.
        if offset + 32 > pt.len() {
            return Err(anyhow!("truncated AES block: payloadHash"));
        }
        let payload_hash = &pt[offset..offset + 32];
        offset += 32;

        // One flag byte decides whether a new key follows.
        if offset >= pt.len() {
            return Err(anyhow!("truncated AES block: flag"));
        }
        let flag = pt[offset];
        offset += 1;

        // A new key is read when the low flag bit is set.
        let new_key = if flag & 1 == 1 {
            if offset + 32 > pt.len() {
                return Err(anyhow!("truncated AES block: newKey"));
            }
            let mut k = [0u8; 32];
            k.copy_from_slice(&pt[offset..offset + 32]);
            offset += 32;
            Some(k)
        } else {
            None
        };

        // The payload occupies the declared number of bytes.
        if offset + payload_size > pt.len() {
            return Err(anyhow!("truncated AES block: payload"));
        }
        let payload_bytes = &pt[offset..offset + payload_size];

        // The payload hash is recomputed and compared before the payload is trusted.
        let computed_hash = Sha256::digest(payload_bytes);
        if computed_hash.as_slice() != payload_hash {
            return Err(anyhow!("garlic payload hash mismatch"));
        }

        let payload = GarlicPayload::decode(payload_bytes)?;

        Ok(AesBlock {
            new_tags,
            new_key,
            payload,
        })
    }
}

// The ElGamal/AES builder produces either a new-session envelope or one addressed by an
// existing tag.

/// Builds a garlic message with ElGamal/AES encryption.
///
/// This path is used when the recipient holds an ElGamal encryption key and either no
/// session tag exists yet, in which case an ElGamal block opens the message, or an
/// established session `(tag, session_key)` is supplied. The payload is a four-byte
/// length followed by `[ElGamalBlock:514]` or `[tag:32]` followed by `[AESBlock]`; the
/// receiving handler strips the four-byte length prefix before parsing.
pub fn build_elgamal_garlic(
    recipient_elgamal_pub: &[u8; 256],
    cloves: Vec<GarlicClove>,
    existing_session: Option<(&[u8; 32], &[u8; 32])>,
    generate_new_tags: u16,
) -> Result<I2npMessage> {
    let payload = GarlicPayload::new(cloves);

    // An established session reuses its stored session key; a random key is generated
    // only for the ElGamal block that opens a new session.
    let mut session_key = [0u8; 32];
    match existing_session {
        Some((_, key)) => session_key.copy_from_slice(key),
        None => SysRng.try_fill_bytes(&mut session_key).expect("OS CSPRNG"),
    }

    // Fresh session tags are generated when the caller requests them.
    let new_tags: Vec<[u8; 32]> = if generate_new_tags > 0 {
        let mut tags = Vec::with_capacity(generate_new_tags as usize);
        for _ in 0..generate_new_tags {
            let mut tag = [0u8; 32];
            SysRng.try_fill_bytes(&mut tag).expect("OS CSPRNG");
            tags.push(tag);
        }
        tags
    } else {
        Vec::new()
    };

    // A random pre-IV is drawn so the AES IV can be derived from it.
    let mut pre_iv = [0u8; 32];
    SysRng.try_fill_bytes(&mut pre_iv).expect("OS CSPRNG");
    let iv = Sha256::digest(pre_iv);
    let mut iv16 = [0u8; 16];
    iv16.copy_from_slice(&iv[..16]);

    // The body is assembled before its outer length prefix is added.
    let mut body = Vec::new();

    match existing_session {
        None => {
            // A new session opens with the ElGamal block, whose 222-byte plaintext is
            // `[sessionKey:32][preIV:32][padding:158]`.
            let mut elgamal_plain = [0u8; i2p_crypto::elgamal::ELGAMAL_PT_SIZE];
            elgamal_plain[..32].copy_from_slice(&session_key);
            elgamal_plain[32..64].copy_from_slice(&pre_iv);
            // The trailing 158 bytes are already zero from initialization.

            // The AES block is encrypted under the IV derived from the pre-IV.
            let aes_block = AesBlock::encrypt(payload, new_tags, None, &session_key, &iv16)?;

            // ElGamal encryption turns the 222-byte block into 514 ciphertext bytes.
            let encrypted = elgamal_encrypt(recipient_elgamal_pub, &elgamal_plain)?;
            body.extend_from_slice(&encrypted);
            body.extend_from_slice(&aes_block);
        }
        Some((tag, _)) => {
            // An existing session replaces the ElGamal block with the session tag; the
            // IV comes from the tag, and the established key encrypts the block.
            body.extend_from_slice(tag);
            let tag_iv = Sha256::digest(tag);
            iv16.copy_from_slice(&tag_iv[..16]);
            let aes_block = AesBlock::encrypt(payload, new_tags, None, &session_key, &iv16)?;
            body.extend_from_slice(&aes_block);
        }
    }

    // A four-byte big-endian length announces everything that follows.
    let mut out = Vec::with_capacity(4 + body.len());
    out.extend_from_slice(&(body.len() as u32).to_be_bytes());
    out.extend_from_slice(&body);

    Ok(I2npMessage {
        msg_type: I2npMessageType::Garlic,
        payload: out,
    })
}

/// Decrypts a garlic message with ElGamal/AES, returning the garlic payload and any new
/// session tags it introduced.
pub fn decrypt_elgamal_garlic(
    own_elgamal_priv: &[u8; 256],
    data: &[u8],
    known_tags: &HashMap<[u8; 32], [u8; 32]>, // The map associates each known tag with its session key.
) -> Result<(GarlicPayload, Vec<[u8; 32]>)> {
    // The payload opens with a four-byte length announcing everything after it.
    if data.len() < 4 {
        return Err(anyhow!("garlic message too short for length prefix"));
    }
    let len = u32::from_be_bytes(data[..4].try_into().unwrap()) as usize;
    if data.len() < 4 + len {
        return Err(anyhow!("garlic payload truncated"));
    }
    let data = &data[4..4 + len];
    if data.len() < 32 {
        return Err(anyhow!("garlic message too short"));
    }

    // Dispatch looks up the first 32 bytes as a session tag: a known tag selects the
    // tag-encrypted path, while an unknown one selects a 514-byte ElGamal block opening
    // a new session.
    let mut tag = [0u8; 32];
    tag.copy_from_slice(&data[..32]);

    let (session_key, iv16, aes_data) = if let Some(known_key) = known_tags.get(&tag) {
        // On the existing-session path the IV is the first 16 bytes of SHA256(tag).
        let session_key = *known_key;
        let tag_iv = Sha256::digest(tag);
        let mut iv16 = [0u8; 16];
        iv16.copy_from_slice(&tag_iv[..16]);

        let aes_data = &data[32..];
        (session_key, iv16, aes_data)
    } else {
        // A new session opens with the 514-byte ElGamal block the specification
        // prescribes.
        if data.len() < i2p_crypto::elgamal::ELGAMAL_CT_SIZE + 16 {
            return Err(anyhow!("garlic message too short for ElGamal block"));
        }
        let elgamal_ct = &data[..i2p_crypto::elgamal::ELGAMAL_CT_SIZE];
        let elgamal_pt = elgamal_decrypt(own_elgamal_priv, elgamal_ct)?;

        // The decrypted block is laid out as `[sessionKey:32][preIV:32][padding:158]`.
        let session_key = {
            let mut k = [0u8; 32];
            k.copy_from_slice(&elgamal_pt[..32]);
            k
        };
        let pre_iv = {
            let mut iv = [0u8; 32];
            iv.copy_from_slice(&elgamal_pt[32..64]);
            iv
        };
        // The IV is the first 16 bytes of SHA256 over the pre-IV.
        let iv = Sha256::digest(pre_iv);
        let mut iv16 = [0u8; 16];
        iv16.copy_from_slice(&iv[..16]);

        let aes_data = &data[i2p_crypto::elgamal::ELGAMAL_CT_SIZE..];
        (session_key, iv16, aes_data)
    };

    let aes_block = AesBlock::decrypt(aes_data, &session_key, &iv16)?;

    Ok((aes_block.payload, aes_block.new_tags))
}

// The ECIES garlic formats come from the ratchet block conventions used by tunnel build
// messages and short tunnel build replies.

/// This constant names garlic block type 0, the DateTime block.
pub const ECIES_BLOCK_DATETIME: u8 = 0;
/// This constant names garlic block type 11, a garlic clove.
pub const ECIES_BLOCK_GARLIC_CLOVE: u8 = 11;
/// This constant names garlic block type 254, padding.
pub const ECIES_BLOCK_PADDING: u8 = 254;

/// This enum describes ECIES garlic clove delivery instructions, with the delivery type
/// in flag bits 7 through 5. The byte layouts match those of the I2NP garlic
/// specification but omit the ElGamal-only extension fields: local is `[flag]` (1
/// byte), destination and router are `[flag][hash:32]` (33 bytes), and tunnel is
/// `[flag][gateway:32][tunnel id:4 BE]` (37 bytes).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum EciesDelivery {
    /// This variant delivers the clove locally, which is the default.
    Local,
    /// This variant delivers to a destination, marked by flag `1 << 5`.
    Destination([u8; 32]),
    /// This variant delivers to a router, marked by flag `2 << 5`.
    Router([u8; 32]),
    /// This variant delivers through an outbound tunnel, marked by flag `3 << 5`.
    Tunnel { gateway: [u8; 32], tunnel_id: u32 },
}

impl EciesDelivery {
    /// Reports how many bytes the encoded delivery instructions will occupy.
    pub fn encoded_len(&self) -> usize {
        match self {
            EciesDelivery::Local => 1,
            EciesDelivery::Destination(_) | EciesDelivery::Router(_) => 33,
            EciesDelivery::Tunnel { .. } => 37,
        }
    }
}

/// This struct represents one garlic clove, a single I2NP message carried inside an
/// ECIES garlic payload.
#[derive(Debug, Clone)]
pub struct RouterGarlicClove {
    /// This field holds the instructions that steer this clove.
    pub delivery: EciesDelivery,
    /// This field holds the I2NP message type byte.
    pub msg_type: u8,
    /// This field holds the I2NP message id.
    pub msg_id: u32,
    /// This field records the clove's expiration, expressed in seconds.
    pub expiration_secs: u32,
    /// This field holds the I2NP payload bytes, with the header left off.
    pub payload: Vec<u8>,
}

/// Builds the body of a garlic clove without the `[11][size:2]` block header, suitable
/// for handing to a garlic-clove payload block.
pub fn build_ecies_clove_body(
    delivery: &EciesDelivery,
    msg_type: u8,
    msg_id: u32,
    exp_secs: u32,
    payload: &[u8],
) -> Vec<u8> {
    let mut b = Vec::with_capacity(delivery.encoded_len() + 9 + payload.len());
    match delivery {
        EciesDelivery::Local => b.push(0),
        EciesDelivery::Destination(hash) => {
            b.push(1 << 5);
            b.extend_from_slice(hash);
        }
        EciesDelivery::Router(hash) => {
            b.push(2 << 5);
            b.extend_from_slice(hash);
        }
        EciesDelivery::Tunnel { gateway, tunnel_id } => {
            b.push(3 << 5);
            b.extend_from_slice(gateway);
            b.extend_from_slice(&tunnel_id.to_be_bytes());
        }
    }
    b.push(msg_type);
    b.extend_from_slice(&msg_id.to_be_bytes());
    b.extend_from_slice(&exp_secs.to_be_bytes());
    b.extend_from_slice(payload);
    b
}

/// Builds a complete garlic clove block:
/// `[11][size:2][delivery][type:1][msgID:4 BE][exp:4 BE][payload]`.
pub fn build_ecies_clove(
    delivery: &EciesDelivery,
    msg_type: u8,
    msg_id: u32,
    exp_secs: u32,
    payload: &[u8],
) -> Vec<u8> {
    let body = build_ecies_clove_body(delivery, msg_type, msg_id, exp_secs, payload);
    debug_assert!(body.len() <= u16::MAX as usize);
    let mut b = Vec::with_capacity(3 + body.len());
    b.push(ECIES_BLOCK_GARLIC_CLOVE);
    b.extend_from_slice(&(body.len() as u16).to_be_bytes());
    b.extend_from_slice(&body);
    b
}

/// Parses a garlic clove body, the block data that follows the `[11][size:2]` header.
pub fn parse_ecies_clove(body: &[u8]) -> Option<RouterGarlicClove> {
    fn take<'a>(body: &'a [u8], pos: &mut usize, n: usize) -> Option<&'a [u8]> {
        let s = body.get(*pos..*pos + n)?;
        *pos += n;
        Some(s)
    }
    fn take_u32(body: &[u8], pos: &mut usize) -> Option<u32> {
        let s = take(body, pos, 4)?;
        Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }

    let flag = *body.first()?;
    let mut pos = 1usize;
    let delivery = match (flag >> 5) & 0x03 {
        0 => EciesDelivery::Local,
        1 => EciesDelivery::Destination(take(body, &mut pos, 32)?.try_into().ok()?),
        2 => EciesDelivery::Router(take(body, &mut pos, 32)?.try_into().ok()?),
        3 => {
            let gateway: [u8; 32] = take(body, &mut pos, 32)?.try_into().ok()?;
            let tunnel_id = take_u32(body, &mut pos)?;
            EciesDelivery::Tunnel { gateway, tunnel_id }
        }
        _ => return None,
    };
    let msg_type = *body.get(pos)?;
    pos += 1;
    let msg_id = take_u32(body, &mut pos)?;
    let expiration_secs = take_u32(body, &mut pos)?;
    Some(RouterGarlicClove {
        delivery,
        msg_type,
        msg_id,
        expiration_secs,
        payload: body[pos..].to_vec(),
    })
}

/// Builds a locally delivered garlic clove block with no DateTime block.
fn garlic_clove_block(msg_type: u8, msg_id: u32, exp_secs: u32, payload: &[u8]) -> Vec<u8> {
    build_ecies_clove(&EciesDelivery::Local, msg_type, msg_id, exp_secs, payload)
}

/// Wraps an ECIES ratchet message (NS, NSR, or ES) into an I2NP Garlic payload as
/// `[size:4 BE][message]`. The result is sent as an [`I2npMessageType::Garlic`]
/// message.
pub fn wrap_ratchet_message(message: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(4 + message.len());
    out.extend_from_slice(&(message.len() as u32).to_be_bytes());
    out.extend_from_slice(message);
    out
}

/// Unwraps an I2NP Garlic payload carrying an ECIES ratchet message and returns the
/// message slice, which is classified as NSR, ES, or NS only after this framing has
/// been removed.
pub fn unwrap_ratchet_message(payload: &[u8]) -> Option<&[u8]> {
    if payload.len() < 4 {
        return None;
    }
    let len = u32::from_be_bytes(payload[..4].try_into().ok()?) as usize;
    let message = payload.get(4..4 + len)?;
    if payload.len() != 4 + len {
        return None; // Trailing bytes are refused.
    }
    Some(message)
}

/// The garlic padding rule appends a `Padding` block unless the payload already lies
/// within 0..=3 bytes of the optimal size. When the payload is oversized (`delta < 0`)
/// the block is still appended, with a random size drawn from 0..=15; the clamp
/// `pad %= delta - 3` applies only when `delta > 3`. Whether a padding block exists
/// therefore never correlates with a clean size, which keeps the sizes from
/// fingerprinting the sender.
fn append_garlic_padding(garlic: &mut Vec<u8>, optimal: usize, rng: &mut impl Rng) {
    let delta = optimal as isize - garlic.len() as isize;
    if !(0..=3).contains(&delta) {
        let mut pad = (rng.next_u32() & 0x0F) as isize;
        if delta > 3 {
            let cap = delta - 3; // The cap is at least one here.
            if pad > cap {
                pad %= cap;
            }
        }
        garlic.push(ECIES_BLOCK_PADDING);
        garlic.extend_from_slice(&(pad as u16).to_be_bytes());
        garlic.extend(std::iter::repeat_n(0u8, pad as usize));
    }
}

/// Builds a tag-based one-time garlic in which the key is pre-shared with the
/// recipient, as the short-build garlic key and tag are.
///
/// Returns the I2NP **Garlic payload** `[len:4][tag:8][AEAD]`; wrapping it into an
/// [`I2npMessage`] of type [`I2npMessageType::Garlic`] prepares it for sending.
pub fn wrap_tag_garlic(
    msg_type: u8,
    msg_id: u32,
    exp_secs: u32,
    payload: &[u8],
    key: &[u8; 32],
    tag: &[u8; 8],
    rng: &mut impl Rng,
) -> Vec<u8> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload as AeadPayload};
    use chacha20poly1305::ChaCha20Poly1305;

    let mut garlic = garlic_clove_block(msg_type, msg_id, exp_secs, payload);
    // Padding targets the optimal garlic size of 956 bytes for this wrap.
    append_garlic_padding(&mut garlic, 956, rng);
    let cipher = ChaCha20Poly1305::new(key.into());
    let nonce = [0u8; 12];
    let ct = cipher
        .encrypt(
            (&nonce).into(),
            AeadPayload {
                msg: &garlic,
                aad: tag,
            },
        )
        .expect("valid ChaCha20Poly1305 input");

    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&((8 + ct.len()) as u32).to_be_bytes());
    out.extend_from_slice(tag);
    out.extend_from_slice(&ct);
    out
}

/// Unwraps a tag-based one-time garlic whose layout is `[len:4 BE][tag:8][AEAD]` under
/// the pre-shared key, with the tag as AAD and a zero nonce. The caller obtains `key`
/// by looking the tag up in its one-time key registry. Returns the parsed cloves, or
/// `None` when the layout is malformed or authentication fails.
pub fn unwrap_tag_garlic(payload: &[u8], key: &[u8; 32]) -> Option<Vec<RouterGarlicClove>> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload as AeadPayload};
    use chacha20poly1305::ChaCha20Poly1305;

    if payload.len() < 4 + 8 {
        return None;
    }
    let len = u32::from_be_bytes(payload[..4].try_into().ok()?) as usize;
    if len < 8 || payload.len() != 4 + len {
        return None;
    }
    let tag: [u8; 8] = payload[4..12].try_into().ok()?;
    let cipher = ChaCha20Poly1305::new(key.into());
    let plain = cipher
        .decrypt(
            (&[0u8; 12]).into(),
            AeadPayload {
                msg: &payload[12..],
                aad: &tag,
            },
        )
        .ok()?;
    Some(parse_garlic_cloves(&plain))
}

/// Walks the garlic payload block sequence and returns every clove it finds, since a
/// router garlic may carry more than one.
fn parse_garlic_cloves(garlic: &[u8]) -> Vec<RouterGarlicClove> {
    let mut cloves = Vec::new();
    let mut pos = 0usize;
    while pos < garlic.len() {
        let block = garlic[pos];
        pos += 1;
        if pos + 2 > garlic.len() {
            break;
        }
        let size = u16::from_be_bytes([garlic[pos], garlic[pos + 1]]) as usize;
        pos += 2;
        let Some(end) = pos.checked_add(size) else {
            break;
        };
        if end > garlic.len() {
            break;
        }
        if block == ECIES_BLOCK_GARLIC_CLOVE {
            if let Some(clove) = parse_ecies_clove(&garlic[pos..end]) {
                cloves.push(clove);
            }
        }
        // DateTime, Padding, and any other ECIES TLV block are skipped by their
        // declared length, so an unfamiliar header block cannot hide a following clove.
        pos = end;
    }
    cloves
}

/// Returns only the first clove, for tests.
#[cfg(test)]
fn parse_garlic_clove(garlic: &[u8]) -> Option<RouterGarlicClove> {
    parse_garlic_cloves(garlic).into_iter().next()
}

/// Unwraps the Noise-N one-time ECIES garlic whose layout is
/// `[len:4][ephemeral_pub:32][AEAD(garlic payload)]`, sealed under the Noise_N
/// handshake with our router static key.
fn unwrap_router_garlic_payload(
    static_secret: &x25519_dalek::StaticSecret,
    payload: &[u8],
) -> Option<Vec<RouterGarlicClove>> {
    use crate::tunnel_build::{init_noise_n, mix_hash, mix_key};
    use chacha20poly1305::aead::{Aead, KeyInit, Payload as AeadPayload};
    use chacha20poly1305::ChaCha20Poly1305;
    use x25519_dalek::PublicKey as X25519PublicKey;

    // The four-byte length is our own framing prefix: the protocol itself reads the
    // ephemeral key straight from the start of the payload. Our prefix counts the
    // 32-byte ephemeral key plus the AEAD ciphertext, so a length below 32 + 16,
    // the Poly1305 tag, cannot be valid and must be rejected before slicing. The
    // earlier total-length guard let `[len = 16][>= 48 bytes]` reach `body[..32]`,
    // a remote panic.
    let len = u32::from_be_bytes(payload.get(..4)?.try_into().ok()?) as usize;
    if len < 32 + 16 {
        return None;
    }
    // `checked_add` keeps a huge `len` from wrapping `usize` on 32-bit targets and
    // slipping past the bounds check; bytes past `4 + len` are still ignored.
    let end = 4usize.checked_add(len)?;
    if payload.len() < end {
        return None;
    }
    let body = &payload[4..end];
    let epk: [u8; 32] = body[..32].try_into().ok()?;
    let ct = &body[32..];

    let mut state = init_noise_n(X25519PublicKey::from(static_secret).as_bytes());
    mix_hash(&mut state.h, &epk);
    let shared = i2p_crypto::x25519_agree_checked(static_secret, &X25519PublicKey::from(epk))?;
    let key = mix_key(&mut state.ck, &shared);

    let cipher = ChaCha20Poly1305::new((&key).into());
    let nonce = [0u8; 12];
    let garlic = cipher
        .decrypt(
            (&nonce).into(),
            AeadPayload {
                msg: ct,
                aad: &state.h,
            },
        )
        .ok()?;
    Some(parse_garlic_cloves(&garlic))
}

/// This variant behaves like `unwrap_router_garlic_payload`, but keeps every clove,
/// since the payload handler walks all garlic clove blocks.
pub fn unwrap_router_garlic_all(
    static_secret: &x25519_dalek::StaticSecret,
    payload: &[u8],
) -> Vec<RouterGarlicClove> {
    unwrap_router_garlic_payload(static_secret, payload).unwrap_or_default()
}

/// Unwraps the router garlic and returns only the first clove.
pub fn unwrap_router_garlic(
    static_secret: &x25519_dalek::StaticSecret,
    payload: &[u8],
) -> Option<RouterGarlicClove> {
    unwrap_router_garlic_payload(static_secret, payload).and_then(|c| c.into_iter().next())
}

/// Wraps a Noise-N one-time garlic to a router's static X25519 key with a leading
/// DateTime block. Returns the I2NP **Garlic payload**
/// `[len:4][ephemeral_pub:32][AEAD]`.
pub fn wrap_router_garlic(
    recipient_pub: &[u8; 32],
    msg_type: u8,
    msg_id: u32,
    exp_secs: u32,
    payload: &[u8],
    rng: &mut impl CryptoRng,
) -> Vec<u8> {
    use crate::tunnel_build::{init_noise_n, mix_hash, mix_key};
    use chacha20poly1305::aead::{Aead, KeyInit, Payload as AeadPayload};
    use chacha20poly1305::ChaCha20Poly1305;
    use x25519_dalek::PublicKey as X25519PublicKey;

    let mut state = init_noise_n(recipient_pub);
    let mut garlic = Vec::with_capacity(128);
    // The leading DateTime block has type 0 and a four-byte body.
    garlic.push(ECIES_BLOCK_DATETIME);
    garlic.extend_from_slice(&4u16.to_be_bytes());
    let now_secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    garlic.extend_from_slice(&now_secs.to_be_bytes());
    garlic.extend_from_slice(&garlic_clove_block(msg_type, msg_id, exp_secs, payload));
    // Padding targets the optimal garlic size of 900 bytes for this router wrap.
    append_garlic_padding(&mut garlic, 900, rng);

    let esk = x25519_dalek::StaticSecret::random_from_rng(&mut *rng);
    let epk = X25519PublicKey::from(&esk);
    mix_hash(&mut state.h, epk.as_bytes());
    let shared = esk.diffie_hellman(&X25519PublicKey::from(*recipient_pub));
    let key = mix_key(&mut state.ck, shared.as_bytes());

    let cipher = ChaCha20Poly1305::new((&key).into());
    let nonce = [0u8; 12];
    let ct = cipher
        .encrypt(
            (&nonce).into(),
            AeadPayload {
                msg: &garlic,
                aad: &state.h,
            },
        )
        .expect("valid ChaCha20Poly1305 input");

    let mut out = Vec::with_capacity(4 + 32 + ct.len());
    out.extend_from_slice(&((32 + ct.len()) as u32).to_be_bytes());
    out.extend_from_slice(epk.as_bytes());
    out.extend_from_slice(&ct);
    out
}

// The ElGamal helpers below encrypt and decrypt the 222-byte session block.

/// Encrypts a 222-byte session block with ElGamal as the specification describes,
/// returning 514 bytes.
fn elgamal_encrypt(pub_key: &[u8; 256], plaintext: &[u8; 222]) -> Result<Vec<u8>> {
    let pk = i2p_crypto::elgamal::ElGamalPublicKey::from_bytes(*pub_key);
    i2p_crypto::elgamal::encrypt_block(&pk, plaintext)
}

/// Decrypts a 514-byte ElGamal ciphertext into the 222-byte session block.
fn elgamal_decrypt(priv_key: &[u8; 256], ciphertext: &[u8]) -> Result<[u8; 222]> {
    let sk = i2p_crypto::elgamal::ElGamalSecretKey::from_bytes(*priv_key);
    i2p_crypto::elgamal::decrypt_block(&sk, ciphertext)
}

// The unit tests for the garlic layer follow.

#[cfg(test)]
mod tests;
