//! This module provides cryptography for I2P tunnel data, together with
//! the message layout of the tunnel gateway buffer.
//!
//! A tunnel data message carries a fixed per-hop encrypted block after the
//! 4-byte tunnel id, 1028 bytes in all:
//!
//! ```text
//! [iv:16][cbc region:1008]  = 1024-byte block
//! region plaintext = [checksum:4][non-zero padding][0x00][fragments...]
//! ```
//!
//! The IV is NOT part of the 1008-byte region: the encrypted size is the CBC
//! input size, and the checksum is `SHA256(fragments || iv)[0..4]`. The
//! largest raw fragment stream is [`TUNNEL_DATA_MAX_PAYLOAD_SIZE`], 1003
//! bytes.
//!
//! Each hop applies a layer transform:
//! - a transit hop encrypts:
//!   `iv' = ECB_enc(iv_key, in[0..16])`
//!   `out[16..] = CBC_enc(layer_key, iv', in[16..])`
//!   `out[0..16] = ECB_enc(iv_key, iv')`
//! - the creator decrypts, applying one layer per hop in REVERSE hop order,
//!   endpoint first and gateway last:
//!   `iv' = ECB_dec(iv_key, in[0..16])`
//!   `out[16..] = CBC_dec(layer_key, iv', in[16..])`
//!   `out[0..16] = ECB_dec(iv_key, iv')`
//!
//! The two transforms undo each other, so the layers cancel hop by hop. No
//! CBC padding is used, since 1008 is 63 times 16.

use anyhow::{anyhow, Result};
use sha2::{Digest, Sha256};

/// This is the AES-CBC region of a tunnel data message, holding the
/// checksum, padding and fragments, EXCLUDING the 16-byte IV.
pub const TUNNEL_DATA_ENCRYPTED_SIZE: usize = 1008;
/// This is the per-hop encrypted block: a 16-byte IV followed by the CBC
/// region.
pub const TUNNEL_DATA_BLOCK_SIZE: usize = 16 + TUNNEL_DATA_ENCRYPTED_SIZE;
/// This is the total payload of a tunnel data message,
/// `[tunnel_id:4][block:1024]`, which comes to 1028 bytes.
pub const TUNNEL_DATA_MSG_SIZE: usize = 4 + TUNNEL_DATA_BLOCK_SIZE;
/// This is the largest raw fragment stream the region can hold: its 1008
/// bytes less the 4-byte checksum and the single zero byte.
pub const TUNNEL_DATA_MAX_PAYLOAD_SIZE: usize = TUNNEL_DATA_ENCRYPTED_SIZE - 5;

/// This holds precomputed AES-256 key schedules for ONE tunnel layer.
///
/// The stateless helpers below would re-derive the AES-256 key schedule for
/// every cell, three expansions in all: the CBC key and the two ECB blocks
/// that manufacture and conceal the IV. A hop's keys never change during
/// the lifetime of the tunnel, so a [`LayerCipher`] is built once and only
/// the per-cell IV is recomputed. The CBC transform is applied block by
/// block (`xor` followed by `encrypt_block`), which is exactly what
/// `Encryptor::<Aes256>::encrypt_padded_vec_mut::<NoPadding>` does, minus
/// the second allocation and the key expansion.
#[derive(zeroize::ZeroizeOnDrop)]
pub struct LayerCipher {
    cbc_enc: aes::Aes256Enc,
    cbc_dec: aes::Aes256Dec,
    iv_enc: aes::Aes256Enc,
    iv_dec: aes::Aes256Dec,
}

impl std::fmt::Debug for LayerCipher {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // The debug formatter prints only a placeholder; key material is never
        // shown.
        f.write_str("LayerCipher(..)")
    }
}

impl LayerCipher {
    /// Builds the schedules for `layer_key`, used by CBC, and `iv_key`, used by
    /// ECB.
    pub fn new(layer_key: &[u8; 32], iv_key: &[u8; 32]) -> Self {
        use aes::cipher::{Array, KeyInit};
        let layer = Array::from(*layer_key);
        let iv = Array::from(*iv_key);
        Self {
            cbc_enc: aes::Aes256Enc::new(&layer),
            cbc_dec: aes::Aes256Dec::new(&layer),
            iv_enc: aes::Aes256Enc::new(&iv),
            iv_dec: aes::Aes256Dec::new(&iv),
        }
    }

    /// Applies the transit-hop transform to a copy of the input through
    /// [`encrypt_in_place`](Self::encrypt_in_place).
    pub fn encrypt(&self, data: &[u8]) -> Result<Vec<u8>> {
        let mut out = data.to_vec();
        self.encrypt_in_place(&mut out)?;
        Ok(out)
    }

    /// Applies the transit-hop transform in place to a 1024-byte block,
    /// `[iv:16][cbc region:1008]`.
    ///
    /// CBC encryption is inherently sequential (`C_i = E(P_i XOR C_{i-1})`), so its
    /// blocks cannot be batched the way decryption's can; even so, the whole region
    /// is chained inside ONE
    /// [`encrypt_with_backend`](aes::cipher::BlockCipherEncrypt::encrypt_with_backend)
    /// entry rather than through 63 separate per-block dispatches.
    pub fn encrypt_in_place(&self, block: &mut [u8]) -> Result<()> {
        use aes::cipher::{Array, BlockCipherEncrypt};
        if block.len() != TUNNEL_DATA_BLOCK_SIZE {
            return Err(anyhow!(
                "tunnel layer input must be {} bytes, got {}",
                TUNNEL_DATA_BLOCK_SIZE,
                block.len()
            ));
        }
        // The new IV is derived first: iv' = ECB_enc(iv_key, in[0..16]).
        let mut iv_bytes = [0u8; 16];
        iv_bytes.copy_from_slice(&block[..16]);
        let mut iv = Array::from(iv_bytes);
        self.iv_enc.encrypt_block(&mut iv);
        // The derived IV is then concealed in its turn: out[0..16] =
        // ECB_enc(iv_key, iv').
        let mut out_iv = iv;
        self.iv_enc.encrypt_block(&mut out_iv);
        block[..16].copy_from_slice(&out_iv);
        // The region is encrypted in CBC mode under the derived IV: out[16..] =
        // CBC_enc(layer_key, iv', in[16..]).
        let mut chain: [u8; 16] = iv.into();
        self.cbc_enc.encrypt_with_backend(CbcChain {
            region: &mut block[16..],
            chain: &mut chain,
        });
        Ok(())
    }

    /// This is [`encrypt`](Self::encrypt) with `prefix` written in front of
    /// the transformed block.
    ///
    /// This yields the I2NP `TunnelData` payload layout,
    /// `[tunnel_id:4][block:1024]`, in a single allocation, instead of encrypting
    /// into a 1024-byte buffer and copying the result into a 1028-byte one (perf
    /// #7). The transit forward path goes one step further and reuses the cell's
    /// own buffer through [`encrypt_in_place`](Self::encrypt_in_place).
    pub fn encrypt_prefixed(&self, prefix: &[u8], data: &[u8]) -> Result<Vec<u8>> {
        if data.len() != TUNNEL_DATA_BLOCK_SIZE {
            return Err(anyhow!(
                "tunnel layer input must be {} bytes, got {}",
                TUNNEL_DATA_BLOCK_SIZE,
                data.len()
            ));
        }
        let mut out = Vec::with_capacity(prefix.len() + TUNNEL_DATA_BLOCK_SIZE);
        out.extend_from_slice(prefix);
        out.extend_from_slice(data);
        self.encrypt_in_place(&mut out[prefix.len()..])?;
        Ok(out)
    }

    /// This is the creator's layering transform.
    ///
    /// Returns a fresh buffer; [`decrypt_blocks`](Self::decrypt_blocks) is the
    /// in-place form used per cell and per hop on the send path.
    pub fn decrypt(&self, data: &[u8]) -> Result<Vec<u8>> {
        let mut out = data.to_vec();
        self.decrypt_blocks(&mut out)?;
        Ok(out)
    }

    /// This is [`decrypt`](Self::decrypt) applied in place to one
    /// [`TUNNEL_DATA_BLOCK_SIZE`] block.
    ///
    /// The output is byte-for-byte identical, without the per-hop allocation and
    /// copy of the whole 1024-byte block: in CBC decryption every ciphertext block
    /// is known up front, so the 63-block region is batch-decrypted through the
    /// cipher backend, 8 blocks per AES-NI round plus the tail, instead of 63
    /// separate `decrypt_block` dispatches. Each batch round-trips through a
    /// 128-byte stack array (`[GenericArray<u8, U16>; 8]`) and is XORed with the
    /// original previous ciphertext block, which is still untouched in `block` at
    /// that point.
    pub fn decrypt_blocks(&self, block: &mut [u8]) -> Result<()> {
        use aes::cipher::{array::Array, consts::U16, BlockCipherDecrypt};
        if block.len() != TUNNEL_DATA_BLOCK_SIZE {
            return Err(anyhow!(
                "tunnel layer input must be {} bytes, got {}",
                TUNNEL_DATA_BLOCK_SIZE,
                block.len()
            ));
        }
        // The new IV is recovered: iv' = ECB_dec(iv_key, in[0..16]).
        let mut iv_bytes = [0u8; 16];
        iv_bytes.copy_from_slice(&block[..16]);
        let mut iv = Array::from(iv_bytes);
        self.iv_dec.decrypt_block(&mut iv);
        // The original IV is recovered next: out[0..16] = ECB_dec(iv_key, iv').
        let mut out_iv = iv;
        self.iv_dec.decrypt_block(&mut out_iv);
        block[..16].copy_from_slice(&out_iv);
        // The region is decrypted in CBC mode under the recovered IV, eight blocks
        // at a time: out[16..] = CBC_dec(layer_key, iv', in[16..]).
        const PAR: usize = 8;
        let mut batch: [Array<u8, U16>; PAR] = Default::default();
        let mut prev: [u8; 16] = iv.into();
        let mut filled = 0usize;
        let mut offset = 16usize;
        while offset < block.len() {
            batch[filled].copy_from_slice(&block[offset..offset + 16]);
            filled += 1;
            offset += 16;
            if filled == PAR || offset == block.len() {
                let start = offset - filled * 16;
                self.cbc_dec.decrypt_blocks(&mut batch[..filled]);
                for j in 0..filled {
                    let prev_block: &[u8] = if j == 0 {
                        &prev
                    } else {
                        &block[start + (j - 1) * 16..start + j * 16]
                    };
                    for (b, k) in batch[j].iter_mut().zip(prev_block.iter()) {
                        *b ^= *k;
                    }
                }
                prev.copy_from_slice(&block[offset - 16..offset]);
                for (j, b) in batch[..filled].iter().enumerate() {
                    block[start + j * 16..start + (j + 1) * 16].copy_from_slice(b);
                }
                filled = 0;
            }
        }
        Ok(())
    }
}

/// A single
/// [`encrypt_with_backend`](aes::cipher::BlockCipherEncrypt::encrypt_with_backend)
/// entry chains the whole CBC region of a transit block through this adapter. CBC
/// encryption is sequential, so this spares the 63 per-block backend dispatches but
/// not the chaining itself.
struct CbcChain<'a> {
    region: &'a mut [u8],
    chain: &'a mut [u8; 16],
}

impl aes::cipher::BlockSizeUser for CbcChain<'_> {
    type BlockSize = aes::cipher::consts::U16;
}

impl aes::cipher::BlockCipherEncClosure for CbcChain<'_> {
    fn call<B: aes::cipher::BlockCipherEncBackend<BlockSize = Self::BlockSize>>(
        self,
        backend: &B,
    ) {
        let (chunks, _) = self.region.as_chunks_mut::<16>();
        for chunk in chunks {
            for (b, k) in chunk.iter_mut().zip(self.chain.iter()) {
                *b ^= *k;
            }
            let mut blk = aes::cipher::Array::from(*chunk);
            backend.encrypt_block_inplace(&mut blk);
            chunk.copy_from_slice(&blk);
            self.chain.copy_from_slice(chunk);
        }
    }
}

/// The tunnel layer transform applied by a TRANSIT HOP.
///
/// `data` must be exactly [`TUNNEL_DATA_BLOCK_SIZE`] bytes,
/// `[iv:16][cbc region:1008]`.
pub fn tunnel_layer_encrypt(
    layer_key: &[u8; 32],
    iv_key: &[u8; 32],
    data: &[u8],
) -> Result<Vec<u8>> {
    LayerCipher::new(layer_key, iv_key).encrypt(data)
}

/// The tunnel layer transform applied by the CREATOR when layering a
/// message.
///
/// It is applied once per hop in REVERSE hop order, endpoint first and
/// gateway last. `data` must be exactly [`TUNNEL_DATA_BLOCK_SIZE`] bytes,
/// `[iv:16][cbc region:1008]`.
pub fn tunnel_layer_decrypt(
    layer_key: &[u8; 32],
    iv_key: &[u8; 32],
    data: &[u8],
) -> Result<Vec<u8>> {
    LayerCipher::new(layer_key, iv_key).decrypt(data)
}

/// Builds the plaintext, pre-layering, 1024-byte per-hop block:
///
/// `[iv:16 random][checksum:4][non-zero padding][0x00][fragments]`
///
/// The 1008-byte region after the IV is the CBC input, and the checksum is
/// `SHA256(fragments || iv)[0..4]`. The endpoint scans for the first zero
/// byte after the checksum to locate the fragment stream.
///
/// `fragments` must fit, at most [`TUNNEL_DATA_MAX_PAYLOAD_SIZE`] bytes
/// (1003).
pub fn build_tunnel_inner_payload<R: rand::Rng>(
    fragments: &[u8],
    rng: &mut R,
) -> [u8; TUNNEL_DATA_BLOCK_SIZE] {
    let mut block = [0u8; TUNNEL_DATA_BLOCK_SIZE];
    let fixed = 4 + 1; // Four checksum bytes plus the terminating zero byte.
    if fragments.len() + fixed > TUNNEL_DATA_ENCRYPTED_SIZE {
        // An oversized call is poisoned and returned early; callers keep fragments
        // within `TUNNEL_DATA_MAX_PAYLOAD_SIZE`.
        block[16] = 0xEE;
        return block;
    }
    let padding_len = TUNNEL_DATA_ENCRYPTED_SIZE - fixed - fragments.len();
    // The IV is drawn at random and stands in its own field before the CBC
    // region.
    rng.fill_bytes(&mut block[..16]);
    let iv: [u8; 16] = block[..16].try_into().unwrap();
    // The padding is filled in place with uniform rejection sampling over 1..=255,
    // so that no zero byte appears; notes that replacing 0x00 with 0x01 doubled the
    // frequency of 0x01 and became a wire fingerprint.
    let pad_end = 16 + 4 + padding_len;
    let pad = &mut block[20..pad_end];
    rng.fill_bytes(pad);
    let mut refill = [0u8; 32];
    let mut rpos = refill.len();
    for b in pad.iter_mut() {
        while *b == 0 {
            if rpos >= refill.len() {
                rng.fill_bytes(&mut refill);
                rpos = 0;
            }
            *b = refill[rpos];
            rpos += 1;
        }
    }
    // The zero byte marks where the padding ends and the fragments begin.
    block[pad_end] = 0;
    // The fragment stream follows the terminator.
    let frag_start = 16 + 4 + padding_len + 1;
    block[frag_start..].copy_from_slice(fragments);
    // The first four bytes of SHA256(fragments || iv) form the checksum.
    let mut hasher = Sha256::new();
    hasher.update(fragments);
    hasher.update(iv);
    let hash = hasher.finalize();
    block[16..20].copy_from_slice(&hash[..4]);
    block
}

/// Parses and verifies the plaintext block, already unwrapped, at the tunnel
/// endpoint: the 1024-byte block is `[iv:16][region:1008]`, the region
/// begins with a 4-byte checksum, and the zero terminator after it marks
/// where the fragments start. The checksum is checked as
/// `SHA256(fragments || iv)[0..4]` before the fragments are returned.
pub fn parse_tunnel_inner_payload(block: &[u8]) -> Option<Vec<u8>> {
    if block.len() != TUNNEL_DATA_BLOCK_SIZE {
        return None;
    }
    let iv = &block[..16];
    let region = &block[16..];
    let checksum = &region[..4];
    let zero_pos = region[4..].iter().position(|&b| b == 0)?;
    let frag_start = 4 + zero_pos + 1;
    let fragments = &region[frag_start..];
    let mut hasher = Sha256::new();
    hasher.update(fragments);
    hasher.update(iv);
    let hash = hasher.finalize();
    if &hash[..4] != checksum {
        return None;
    }
    Some(fragments.to_vec())
}

/// Encodes a single non-fragmented tunnel fragment with LOCAL delivery
/// instructions, laid out as `[flag:1][size:2 BE][data]`.
pub fn encode_local_fragment(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(3 + data.len());
    out.push(0); // The flag byte is zero: a first fragment, not fragmented, with local delivery.
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// This enum names the tunnel delivery types, encoded in bits 5 and 6 of
/// the fragment flag byte.
pub const DELIVERY_LOCAL: u8 = 0;
pub const DELIVERY_TUNNEL: u8 = 1;
pub const DELIVERY_ROUTER: u8 = 2;

/// This represents a single fragment parsed from the tunnel fragment stream.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedFragment {
    /// True when bit 7 (`0x80`) of the fragment header is set, marking a
    /// follow-on fragment.
    pub is_follow_on: bool,
    /// This holds the delivery type, one of the `DELIVERY_*` constants.
    pub delivery_type: u8,
    /// This holds the 32-byte router hash carried by tunnel and router
    /// delivery.
    pub dest_hash: Option<[u8; 32]>,
    /// This holds the tunnel id used by tunnel delivery.
    pub dest_tunnel_id: u32,
    /// This holds the message id, present on the first fragment of a
    /// fragmented message.
    pub msg_id: Option<u32>,
    /// This holds the fragment number: 0 for the first fragment and 1..=63
    /// for follow-on fragments.
    pub fragment_num: u8,
    /// True when this is the last fragment of the message.
    pub is_last: bool,
    /// This holds the fragment payload, carrying the message bytes.
    pub data: Vec<u8>,
}

/// Encodes a single non-fragmented fragment with delivery instructions, the
/// first-and-last fragment case:
///
/// `[flag:1][tunnel_id:4 if tunnel][hash:32 if tunnel/router][size:2 BE][data]`
pub fn encode_delivery_fragment(
    delivery_type: u8,
    dest_hash: Option<[u8; 32]>,
    dest_tunnel_id: u32,
    data: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(44 + 2 + data.len());
    out.push((delivery_type & 0x03) << 5);
    match delivery_type {
        DELIVERY_TUNNEL => {
            out.extend_from_slice(&dest_tunnel_id.to_be_bytes());
            out.extend_from_slice(dest_hash.as_ref().unwrap_or(&[0u8; 32]));
        }
        DELIVERY_ROUTER => {
            out.extend_from_slice(dest_hash.as_ref().unwrap_or(&[0u8; 32]));
        }
        _ => {}
    }
    out.extend_from_slice(&(data.len() as u16).to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// Splits a message into a fragmented fragment stream, the fragmented case
/// of the gateway buffer. One fragment buffer is returned per tunnel-data
/// region, each at most `TUNNEL_DATA_MAX_PAYLOAD_SIZE` bytes: the first
/// fragment (`flag | 0x08`, `[msg_id:4][size:2]`) fills a whole region, and
/// follow-on fragments are `[0x80 | num<<1 | last][msg_id:4][size:2][chunk]`.
/// Callers wrap each returned buffer with [`build_tunnel_inner_payload`] into
/// a separate tunnel message.
///
/// This is called only when the message does not fit a single fragment;
/// otherwise one uses [`encode_delivery_fragment`] or
/// [`encode_local_fragment`].
pub fn encode_fragmented_message(
    delivery_type: u8,
    dest_hash: Option<[u8; 32]>,
    dest_tunnel_id: u32,
    msg_id: u32,
    payload: &[u8],
) -> Vec<Vec<u8>> {
    // The first fragment opens with its delivery instructions, followed by
    // [msg_id:4] and [size:2].
    let mut first = Vec::with_capacity(64);
    first.push(((delivery_type & 0x03) << 5) | 0x08);
    match delivery_type {
        DELIVERY_TUNNEL => {
            first.extend_from_slice(&dest_tunnel_id.to_be_bytes());
            first.extend_from_slice(dest_hash.as_ref().unwrap_or(&[0u8; 32]));
        }
        DELIVERY_ROUTER => {
            first.extend_from_slice(dest_hash.as_ref().unwrap_or(&[0u8; 32]));
        }
        _ => {}
    }
    let first_cap = TUNNEL_DATA_MAX_PAYLOAD_SIZE - first.len() - 6;
    debug_assert!(
        payload.len() > first_cap,
        "encode_fragmented_message called for a fitting message"
    );
    let first_len = payload.len().min(first_cap);
    first.extend_from_slice(&msg_id.to_be_bytes());
    first.extend_from_slice(&(first_len as u16).to_be_bytes());
    first.extend_from_slice(&payload[..first_len]);

    let mut out = vec![first];
    let mut off = first_len;
    let mut num: u8 = 1;
    while off < payload.len() {
        let chunk = (payload.len() - off).min(TUNNEL_DATA_MAX_PAYLOAD_SIZE - 7);
        let last = off + chunk >= payload.len();
        let mut region = Vec::with_capacity(7 + chunk);
        region.push(0x80 | ((num & 0x3F) << 1) | u8::from(last));
        region.extend_from_slice(&msg_id.to_be_bytes());
        region.extend_from_slice(&(chunk as u16).to_be_bytes());
        region.extend_from_slice(&payload[off..off + chunk]);
        out.push(region);
        off += chunk;
        num = num.wrapping_add(1);
    }
    out
}

/// This struct packs tunnel gateway cells.
///
/// Several small I2NP messages addressed through the same tunnel are packed
/// back-to-back into a single 1003-byte fragment region
/// (`TUNNEL_DATA_MAX_PAYLOAD_SIZE`), instead of emitting one padded 1024-byte
/// cell for each. A message that does not fit in a single cell has its first
/// fragment placed in the remaining space of the current region, provided at
/// least 1 payload byte fits without exceeding 63 follow-on fragments, and
/// any trailing incomplete follow-on stays buffered so that subsequent small
/// messages can share its cell.
#[derive(Debug, Default, Clone)]
pub struct TunnelGatewayBuffer {
    ready: Vec<Vec<u8>>,
    current: Vec<u8>,
}

impl TunnelGatewayBuffer {
    /// Creates an empty gateway packing buffer.
    pub fn new() -> Self {
        Self::default()
    }

    fn delivery_header_len(delivery_type: u8) -> usize {
        match delivery_type {
            DELIVERY_TUNNEL => 1 + 4 + 32,
            DELIVERY_ROUTER => 1 + 32,
            _ => 1,
        }
    }

    /// Packs one I2NP message, with explicit delivery instructions, into the
    /// buffer. Completed 1003-byte regions are queued in `ready` and can be
    /// drained at once through [`Self::take_ready`].
    pub fn put_message(
        &mut self,
        delivery_type: u8,
        dest_hash: Option<[u8; 32]>,
        dest_tunnel_id: u32,
        msg_id: u32,
        payload: &[u8],
    ) {
        let hdr_len = Self::delivery_header_len(delivery_type);
        let single_len = hdr_len + 2 + payload.len();
        if single_len <= TUNNEL_DATA_MAX_PAYLOAD_SIZE {
            let frag = encode_delivery_fragment(delivery_type, dest_hash, dest_tunnel_id, payload);
            if !self.current.is_empty()
                && self.current.len() + frag.len() > TUNNEL_DATA_MAX_PAYLOAD_SIZE
            {
                let full = std::mem::take(&mut self.current);
                self.ready.push(full);
            }
            self.current.extend_from_slice(&frag);
            if self.current.len() >= TUNNEL_DATA_MAX_PAYLOAD_SIZE {
                let full = std::mem::take(&mut self.current);
                self.ready.push(full);
            }
            return;
        }

        // A fragmented message begins `[flag|0x08][routing][msg_id:4][size:2]
        // [first_chunk]` and continues with `[0x80 | num<<1 | last][msg_id:4]
        // [size:2][chunk]`.
        let first_header_len = hdr_len + 4 + 2;
        let max_follow_on_bytes = 63 * (TUNNEL_DATA_MAX_PAYLOAD_SIZE - 7);
        if !self.current.is_empty() {
            let rem = TUNNEL_DATA_MAX_PAYLOAD_SIZE.saturating_sub(self.current.len());
            let first_cap_in_cur = rem.saturating_sub(first_header_len);
            if first_cap_in_cur == 0
                || payload.len().saturating_sub(first_cap_in_cur) > max_follow_on_bytes
            {
                let full = std::mem::take(&mut self.current);
                self.ready.push(full);
            }
        }

        let rem = TUNNEL_DATA_MAX_PAYLOAD_SIZE - self.current.len();
        let first_len = payload.len().min(rem - first_header_len);
        self.current.push(((delivery_type & 0x03) << 5) | 0x08);
        match delivery_type {
            DELIVERY_TUNNEL => {
                self.current.extend_from_slice(&dest_tunnel_id.to_be_bytes());
                self.current
                    .extend_from_slice(dest_hash.as_ref().unwrap_or(&[0u8; 32]));
            }
            DELIVERY_ROUTER => {
                self.current
                    .extend_from_slice(dest_hash.as_ref().unwrap_or(&[0u8; 32]));
            }
            _ => {}
        }
        self.current.extend_from_slice(&msg_id.to_be_bytes());
        self.current
            .extend_from_slice(&(first_len as u16).to_be_bytes());
        self.current.extend_from_slice(&payload[..first_len]);
        // The first fragment is sized to fill the rest of the cell, so
        // `self.current` is flushed to `ready` here.
        let full = std::mem::take(&mut self.current);
        self.ready.push(full);

        let mut off = first_len;
        let mut num: u8 = 1;
        while off < payload.len() {
            let chunk = (payload.len() - off).min(TUNNEL_DATA_MAX_PAYLOAD_SIZE - 7);
            let last = off + chunk >= payload.len();
            let mut region = Vec::with_capacity(7 + chunk);
            region.push(0x80 | ((num & 0x3F) << 1) | u8::from(last));
            region.extend_from_slice(&msg_id.to_be_bytes());
            region.extend_from_slice(&(chunk as u16).to_be_bytes());
            region.extend_from_slice(&payload[off..off + chunk]);
            if !last || region.len() >= TUNNEL_DATA_MAX_PAYLOAD_SIZE {
                self.ready.push(region);
            } else {
                self.current = region;
            }
            off += chunk;
            num = num.wrapping_add(1);
        }
    }

    /// This convenience wrapper sends a `DELIVERY_LOCAL` message, the form a
    /// transit IBGW uses.
    pub fn put_local(&mut self, msg_id: u32, payload: &[u8]) {
        self.put_message(DELIVERY_LOCAL, None, 0, msg_id, payload);
    }

    /// Drains only the fragment regions already complete, leaving any
    /// partially filled trailing region buffered for later packing.
    pub fn take_ready(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.ready)
    }

    /// Drains every complete region together with any partially filled trailing
    /// region.
    pub fn flush(&mut self) -> Vec<Vec<u8>> {
        let mut out = std::mem::take(&mut self.ready);
        if !self.current.is_empty() {
            out.push(std::mem::take(&mut self.current));
        }
        out
    }

    /// True when neither complete regions nor a partial trailing region are left.
    pub fn is_empty(&self) -> bool {
        self.ready.is_empty() && self.current.is_empty()
    }

    /// Returns the number of bytes currently buffered in the incomplete
    /// trailing region.
    pub fn buffered_bytes(&self) -> usize {
        self.current.len()
    }

    /// Returns the number of complete regions waiting to be drained.
    pub fn ready_count(&self) -> usize {
        self.ready.len()
    }
}

/// Parses a fragment stream. The fragments are returned in stream order, and
/// callers assemble multi-fragment messages with [`FragmentAssembler`].
pub fn parse_fragments(fragments: &[u8]) -> Vec<ParsedFragment> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < fragments.len() {
        let flag = fragments[pos];
        pos += 1;
        let is_follow_on = flag & 0x80 != 0;
        let mut frag = ParsedFragment {
            is_follow_on,
            delivery_type: DELIVERY_LOCAL,
            dest_hash: None,
            dest_tunnel_id: 0,
            msg_id: None,
            fragment_num: 0,
            is_last: true,
            data: Vec::new(),
        };
        if !is_follow_on {
            // Unimplemented header extensions are rejected, because their
            // variable-length fields would desynchronise the offsets (`0x10` is
            // delay and `0x04` is extended options), as is the invalid
            // `delivery_type == 3`.
            if flag & (0x10 | 0x04) != 0 {
                break;
            }
            frag.delivery_type = (flag >> 5) & 0x03;
            match frag.delivery_type {
                DELIVERY_LOCAL => {}
                DELIVERY_TUNNEL => {
                    if pos + 4 > fragments.len() {
                        break;
                    }
                    frag.dest_tunnel_id = u32::from_be_bytes([
                        fragments[pos],
                        fragments[pos + 1],
                        fragments[pos + 2],
                        fragments[pos + 3],
                    ]);
                    pos += 4;
                    if pos + 32 > fragments.len() {
                        break;
                    }
                    let mut h = [0u8; 32];
                    h.copy_from_slice(&fragments[pos..pos + 32]);
                    frag.dest_hash = Some(h);
                    pos += 32;
                }
                DELIVERY_ROUTER => {
                    if pos + 32 > fragments.len() {
                        break;
                    }
                    let mut h = [0u8; 32];
                    h.copy_from_slice(&fragments[pos..pos + 32]);
                    frag.dest_hash = Some(h);
                    pos += 32;
                }
                // The I2P tunnel-message specification reserves `delivery_type == 3` as
                // invalid.
                _ => break,
            }
            if flag & 0x08 != 0 {
                // A fragmented first fragment carries the message id in [msgID:4].
                if pos + 4 > fragments.len() {
                    break;
                }
                frag.msg_id = Some(u32::from_be_bytes([
                    fragments[pos],
                    fragments[pos + 1],
                    fragments[pos + 2],
                    fragments[pos + 3],
                ]));
                pos += 4;
                frag.is_last = false;
            }
        } else {
            // A follow-on fragment is laid out `[0x80 | num<<1 | last][msgID:4]`.
            frag.fragment_num = (flag >> 1) & 0x3F;
            // A follow-on fragment number lies in 1..=63, so 0 is invalid.
            if frag.fragment_num == 0 {
                break;
            }
            frag.is_last = flag & 0x01 != 0;
            if pos + 4 > fragments.len() {
                break;
            }
            frag.msg_id = Some(u32::from_be_bytes([
                fragments[pos],
                fragments[pos + 1],
                fragments[pos + 2],
                fragments[pos + 3],
            ]));
            pos += 4;
        }
        if pos + 2 > fragments.len() {
            break;
        }
        let size = u16::from_be_bytes([fragments[pos], fragments[pos + 1]]) as usize;
        pos += 2;
        if pos + size > fragments.len() {
            break;
        }
        frag.data = fragments[pos..pos + size].to_vec();
        pos += size;
        out.push(frag);
    }
    out
}

/// This represents a fully assembled tunnel message, delivery instructions
/// and payload together.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelMessage {
    pub delivery_type: u8,
    pub dest_hash: Option<[u8; 32]>,
    pub dest_tunnel_id: u32,
    pub data: Vec<u8>,
}

/// This is the largest reassembled tunnel message, 62708 bytes.
pub const I2NP_MAX_MESSAGE_SIZE: usize = 62708;
/// This is the lifetime of an incomplete or out-of-sequence fragment: 8 s.
pub const FRAGMENT_EXPIRY_MS: u64 = 8000;

/// This is the upper bound on stashed incomplete messages per endpoint,
/// applying both to our own inbound endpoints and to standalone
/// assemblers.
///
/// `incomplete` was once pruned only by `prune_expired`, which the endpoint
/// calls periodically, so an attacker feeding first fragments with fresh
/// `msg_id`s could grow it without limit between two passes; the
/// `out_of_sequence` map had already been capped at 64 for exactly this
/// reason.
pub const MAX_INCOMPLETE_MESSAGES: usize = 64;

/// This is a tighter per-endpoint cap for foreign transit OBEPs, paired with
/// [`TRANSIT_FRAGMENT_BUDGET_BYTES`] so that many concurrent transit endpoints
/// cannot exhaust the router's memory with uncompleted 62 KiB messages.
pub const TRANSIT_MAX_INCOMPLETE_MESSAGES: usize = 16;

/// This router-wide `Vec::capacity()` budget of 16 MiB is shared across every
/// transit OBEP [`FragmentAssembler`].
pub const TRANSIT_FRAGMENT_BUDGET_BYTES: usize = 16 * 1024 * 1024;

/// This shared atomic byte budget caps the total buffered `Vec::capacity()` across
/// every [`FragmentAssembler`] attached to it.
#[derive(Debug)]
pub struct FragmentBudget {
    used: std::sync::atomic::AtomicUsize,
    limit: usize,
}

impl FragmentBudget {
    /// Creates a shared budget capped at `limit` bytes.
    pub fn new(limit: usize) -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            used: std::sync::atomic::AtomicUsize::new(0),
            limit,
        })
    }

    /// Returns the bytes currently accounted across all attached assemblers.
    pub fn used(&self) -> usize {
        self.used.load(std::sync::atomic::Ordering::Relaxed)
    }

    /// Returns the maximum bytes allowed across all attached assemblers.
    pub fn limit(&self) -> usize {
        self.limit
    }

    fn try_acquire(&self, bytes: usize) -> bool {
        if bytes == 0 {
            return true;
        }
        use std::sync::atomic::Ordering;
        self.used
            .try_update(Ordering::AcqRel, Ordering::Acquire, |cur| {
                let next = cur.checked_add(bytes)?;
                (next <= self.limit).then_some(next)
            })
            .is_ok()
    }

    fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        self.used
            .fetch_sub(bytes, std::sync::atomic::Ordering::AcqRel);
    }
}

/// This clock returns monotonic milliseconds for internal fragment age bookkeeping,
/// immune to jumps of the wall clock. The clock starts at a non-zero base so that
/// age subtractions never underflow near process startup.
fn now_ms_crypto() -> u64 {
    static START: std::sync::OnceLock<std::time::Instant> = std::sync::OnceLock::new();
    const MONO_BASE_MS: u64 = 1_000_000_000;
    let elapsed = START
        .get_or_init(std::time::Instant::now)
        .elapsed()
        .as_millis() as u64;
    MONO_BASE_MS.saturating_add(elapsed)
}

/// Reassembles tunnel fragments into complete messages, including follow-ons
/// that arrive out of order.
///
/// The assembler is PERSISTENT for a tunnel endpoint: a fragmented message may span
/// several `TunnelData` cells, and the current message survives between them. When
/// attached to a [`FragmentBudget`], every byte of `Vec::capacity()` held across
/// `current`, `incomplete` and `out_of_sequence` is charged before storage or
/// growth and released on completion, eviction, oversize drop, `cleanup` or `Drop`.
#[derive(Debug)]
pub struct FragmentAssembler {
    current: Option<PartialMessage>,
    incomplete: std::collections::HashMap<u32, PartialMessage>,
    out_of_sequence: std::collections::HashMap<(u32, u8), (bool, Vec<u8>, u64)>,
    budget: Option<std::sync::Arc<FragmentBudget>>,
    max_incomplete: usize,
    accounted_bytes: usize,
}

impl Default for FragmentAssembler {
    fn default() -> Self {
        Self {
            current: None,
            incomplete: std::collections::HashMap::new(),
            out_of_sequence: std::collections::HashMap::new(),
            budget: None,
            max_incomplete: MAX_INCOMPLETE_MESSAGES,
            accounted_bytes: 0,
        }
    }
}

impl Clone for FragmentAssembler {
    fn clone(&self) -> Self {
        // The clone detaches from the shared budget, so dropping it never releases
        // bytes that are still accounted to the live original.
        Self {
            current: self.current.clone(),
            incomplete: self.incomplete.clone(),
            out_of_sequence: self.out_of_sequence.clone(),
            budget: None,
            max_incomplete: self.max_incomplete,
            accounted_bytes: 0,
        }
    }
}

impl Drop for FragmentAssembler {
    fn drop(&mut self) {
        if let Some(budget) = &self.budget {
            budget.release(self.accounted_bytes);
            self.accounted_bytes = 0;
        }
    }
}

#[derive(Debug, Clone)]
struct PartialMessage {
    delivery_type: u8,
    dest_hash: Option<[u8; 32]>,
    dest_tunnel_id: u32,
    msg_id: u32,
    next_fragment_num: u8,
    data: Vec<u8>,
    created_ms: u64,
}

/// Appends `chunk` to a buffer already stored inside a [`FragmentAssembler`],
/// checking both [`I2NP_MAX_MESSAGE_SIZE`] and any shared [`FragmentBudget`]
/// against `Vec::capacity()` before the buffer grows.
fn append_with_budget(
    budget: Option<&FragmentBudget>,
    accounted: &mut usize,
    buf: &mut Vec<u8>,
    chunk: &[u8],
) -> bool {
    let old_cap = buf.capacity();
    let needed_len = match buf.len().checked_add(chunk.len()) {
        Some(n) if n <= I2NP_MAX_MESSAGE_SIZE => n,
        _ => return false,
    };
    if needed_len > old_cap {
        let desired = old_cap
            .saturating_mul(2)
            .max(needed_len)
            .min(I2NP_MAX_MESSAGE_SIZE);
        let extra = desired.saturating_sub(old_cap);
        if let Some(b) = budget {
            if !b.try_acquire(extra) {
                return false;
            }
        }
        *accounted += extra;
        buf.reserve_exact(desired - buf.len());
        let actual_cap = buf.capacity();
        if actual_cap > old_cap + extra {
            let diff = actual_cap - (old_cap + extra);
            if let Some(b) = budget {
                if !b.try_acquire(diff) {
                    return false;
                }
            }
            *accounted += diff;
        } else if actual_cap < old_cap + extra {
            let over = (old_cap + extra) - actual_cap;
            if let Some(b) = budget {
                b.release(over);
            }
            *accounted -= over;
        }
    }
    buf.extend_from_slice(chunk);
    true
}

impl FragmentAssembler {
    pub fn new() -> Self {
        Self::default()
    }

    /// Creates an assembler attached to a shared [`FragmentBudget`], with a custom
    /// per-endpoint cap on incomplete messages.
    pub fn with_budget_and_cap(
        budget: std::sync::Arc<FragmentBudget>,
        max_incomplete: usize,
    ) -> Self {
        Self {
            current: None,
            incomplete: std::collections::HashMap::new(),
            out_of_sequence: std::collections::HashMap::new(),
            budget: Some(budget),
            max_incomplete: max_incomplete.max(1),
            accounted_bytes: 0,
        }
    }

    /// Returns the total `Vec::capacity()` currently held across `current`,
    /// `incomplete` and `out_of_sequence`.
    pub fn buffered_capacity(&self) -> usize {
        let cur = self.current.as_ref().map_or(0, |c| c.data.capacity());
        let inc: usize = self.incomplete.values().map(|m| m.data.capacity()).sum();
        let oos: usize = self
            .out_of_sequence
            .values()
            .map(|(_, d, _)| d.capacity())
            .sum();
        cur + inc + oos
    }

    fn try_charge(&mut self, extra: usize) -> bool {
        if extra == 0 {
            return true;
        }
        if let Some(budget) = &self.budget {
            if !budget.try_acquire(extra) {
                return false;
            }
        }
        self.accounted_bytes += extra;
        true
    }

    fn reconcile_release(&mut self) {
        let actual = self.buffered_capacity();
        if self.accounted_bytes > actual {
            let freed = self.accounted_bytes - actual;
            if let Some(budget) = &self.budget {
                budget.release(freed);
            }
            self.accounted_bytes = actual;
        }
    }

    /// Pushes one parsed fragment, returning a completed message when the
    /// fragment finishes one.
    ///
    /// A message that exceeds [`I2NP_MAX_MESSAGE_SIZE`] or the shared
    /// [`FragmentBudget`] is dropped cleanly, with every accounted byte
    /// returned.
    pub fn push(&mut self, frag: ParsedFragment) -> Option<TunnelMessage> {
        let out = self.push_inner(frag);
        debug_assert_eq!(self.accounted_bytes, self.buffered_capacity());
        out
    }

    fn push_inner(&mut self, frag: ParsedFragment) -> Option<TunnelMessage> {
        // The explicit `is_follow_on` bit is consulted rather than
        // `fragment_num > 0`, and an invalid `delivery_type` or a follow-on
        // numbered zero is rejected without disturbing `self.current`.
        if !frag.is_follow_on {
            if frag.delivery_type > DELIVERY_ROUTER {
                return None;
            }
            // A new first fragment arrives, so any incomplete previous message is
            // stashed.
            if let Some(cur) = self.current.take() {
                self.stash_incomplete(cur);
            }
            if frag.is_last {
                // First and last at once: the message is complete and is never stored.
                return Some(TunnelMessage {
                    delivery_type: frag.delivery_type,
                    dest_hash: frag.dest_hash,
                    dest_tunnel_id: frag.dest_tunnel_id,
                    data: frag.data,
                });
            }
            let Some(msg_id) = frag.msg_id else {
                return None; // A fragment announcing fragmentation without a message id is dropped.
            };
            if frag.data.len() > I2NP_MAX_MESSAGE_SIZE {
                return None;
            }
            if !self.try_charge(frag.data.capacity()) {
                return None;
            }
            let partial = PartialMessage {
                delivery_type: frag.delivery_type,
                dest_hash: frag.dest_hash,
                dest_tunnel_id: frag.dest_tunnel_id,
                msg_id,
                next_fragment_num: 1,
                data: frag.data,
                created_ms: now_ms_crypto(),
            };
            self.current = Some(partial);
            // Any out-of-sequence follow-ons already held are attached now.
            self.attach_current_continuations()
        } else {
            if frag.fragment_num == 0 {
                return None;
            }
            let msg_id = frag.msg_id?;
            // The fragment is first tested as a continuation of the current message.
            let matches_current = self
                .current
                .as_ref()
                .map(|c| c.msg_id == msg_id && c.next_fragment_num == frag.fragment_num)
                .unwrap_or(false);
            if matches_current {
                let ok = {
                    let cur = self.current.as_mut().expect("current present");
                    append_with_budget(
                        self.budget.as_deref(),
                        &mut self.accounted_bytes,
                        &mut cur.data,
                        &frag.data,
                    )
                };
                if !ok {
                    self.current = None;
                    self.reconcile_release();
                    return None;
                }
                if frag.is_last {
                    let done = self.current.take().expect("current present");
                    self.reconcile_release();
                    return Some(TunnelMessage {
                        delivery_type: done.delivery_type,
                        dest_hash: done.dest_hash,
                        dest_tunnel_id: done.dest_tunnel_id,
                        data: done.data,
                    });
                }
                if let Some(cur) = self.current.as_mut() {
                    cur.next_fragment_num = cur.next_fragment_num.wrapping_add(1);
                }
                return self.attach_current_continuations();
            }
            // Next, the fragment is tested as a continuation of an incomplete message.
            let matches_incomplete = self
                .incomplete
                .get(&msg_id)
                .map(|m| m.next_fragment_num == frag.fragment_num)
                .unwrap_or(false);
            if matches_incomplete {
                let ok = {
                    let incomplete = self
                        .incomplete
                        .get_mut(&msg_id)
                        .expect("incomplete present");
                    append_with_budget(
                        self.budget.as_deref(),
                        &mut self.accounted_bytes,
                        &mut incomplete.data,
                        &frag.data,
                    )
                };
                if !ok {
                    self.incomplete.remove(&msg_id);
                    self.reconcile_release();
                    return None;
                }
                if frag.is_last {
                    let done = self.incomplete.remove(&msg_id).expect("incomplete present");
                    self.reconcile_release();
                    return Some(TunnelMessage {
                        delivery_type: done.delivery_type,
                        dest_hash: done.dest_hash,
                        dest_tunnel_id: done.dest_tunnel_id,
                        data: done.data,
                    });
                }
                if let Some(incomplete) = self.incomplete.get_mut(&msg_id) {
                    incomplete.next_fragment_num = incomplete.next_fragment_num.wrapping_add(1);
                }
                // Buffered follow-ons for this message are drained now, the step that
                // follows the increment of `nextFragmentNum`.
                return self.attach_incomplete_continuations(&msg_id);
            }
            // The fragment has arrived out of sequence, so it is stored for later,
            // bounded both per endpoint and by the shared budget.
            if self.out_of_sequence.len() < 64 && frag.data.len() <= I2NP_MAX_MESSAGE_SIZE {
                if self
                    .out_of_sequence
                    .remove(&(msg_id, frag.fragment_num))
                    .is_some()
                {
                    self.reconcile_release();
                }
                if self.try_charge(frag.data.capacity()) {
                    self.out_of_sequence.insert(
                        (msg_id, frag.fragment_num),
                        (frag.is_last, frag.data, now_ms_crypto()),
                    );
                }
            }
            None
        }
    }

    /// After a first fragment is installed in `current` or appended to it, tries
    /// to append the stored out-of-sequence fragments, returning a completed
    /// message when the chain finishes.
    fn attach_current_continuations(&mut self) -> Option<TunnelMessage> {
        loop {
            let (msg_id, next_num) = {
                let cur = self.current.as_ref()?;
                (cur.msg_id, cur.next_fragment_num)
            };
            let entry = self.out_of_sequence.remove(&(msg_id, next_num));
            let (is_last, data, _ts) = entry?;
            self.reconcile_release();
            let ok = {
                let cur = self.current.as_mut().expect("current present");
                append_with_budget(
                    self.budget.as_deref(),
                    &mut self.accounted_bytes,
                    &mut cur.data,
                    &data,
                )
            };
            if !ok {
                self.current = None;
                self.reconcile_release();
                return None;
            }
            if is_last {
                let done = self.current.take().unwrap();
                self.reconcile_release();
                return Some(TunnelMessage {
                    delivery_type: done.delivery_type,
                    dest_hash: done.dest_hash,
                    dest_tunnel_id: done.dest_tunnel_id,
                    data: done.data,
                });
            }
            if let Some(cur) = self.current.as_mut() {
                cur.next_fragment_num = cur.next_fragment_num.wrapping_add(1);
            }
        }
    }

    /// Drains buffered follow-on fragments for an incomplete message once its
    /// `next_fragment_num` has advanced. The previous code drained only the
    /// `current` message, so an interleaved incomplete message never completed
    /// (10-01, tunnels).
    fn attach_incomplete_continuations(&mut self, msg_id: &u32) -> Option<TunnelMessage> {
        loop {
            let next_num = self.incomplete.get(msg_id)?.next_fragment_num;
            let entry = self.out_of_sequence.remove(&(*msg_id, next_num));
            let (is_last, data, _ts) = entry?;
            self.reconcile_release();
            let ok = {
                let m = self.incomplete.get_mut(msg_id).expect("incomplete present");
                append_with_budget(
                    self.budget.as_deref(),
                    &mut self.accounted_bytes,
                    &mut m.data,
                    &data,
                )
            };
            if !ok {
                self.incomplete.remove(msg_id);
                self.reconcile_release();
                return None;
            }
            if is_last {
                let done = self.incomplete.remove(msg_id).expect("incomplete present");
                self.reconcile_release();
                return Some(TunnelMessage {
                    delivery_type: done.delivery_type,
                    dest_hash: done.dest_hash,
                    dest_tunnel_id: done.dest_tunnel_id,
                    data: done.data,
                });
            }
            if let Some(m) = self.incomplete.get_mut(msg_id) {
                m.next_fragment_num = m.next_fragment_num.wrapping_add(1);
            }
        }
    }

    /// Stashes an interrupted message while keeping `incomplete` bounded.
    ///
    /// Expired entries are removed first, and if the map is still full the
    /// oldest message is dropped. Without that bound, a peer on the tunnel path
    /// could keep minting first fragments, each with a new `msg_id`, faster
    /// than the periodic `cleanup` and grow the map without end.
    fn stash_incomplete(&mut self, cur: PartialMessage) {
        if self.incomplete.len() >= self.max_incomplete {
            let now = now_ms_crypto();
            self.incomplete
                .retain(|_, m| now.saturating_sub(m.created_ms) < FRAGMENT_EXPIRY_MS);
            if self.incomplete.len() >= self.max_incomplete {
                if let Some(oldest) = self
                    .incomplete
                    .iter()
                    .min_by_key(|(_, m)| m.created_ms)
                    .map(|(id, _)| *id)
                {
                    self.incomplete.remove(&oldest);
                }
            }
        }
        self.incomplete.insert(cur.msg_id, cur);
        self.reconcile_release();
    }

    /// Drops incomplete and out-of-sequence fragments older than `max_age_ms`.
    /// The tunnel manager's prune pass calls this periodically.
    pub fn cleanup(&mut self, max_age_ms: u64) {
        let now = now_ms_crypto();
        let expired = |ts: u64| now.saturating_sub(ts) >= max_age_ms;
        let current_expired = self
            .current
            .as_ref()
            .map(|c| expired(c.created_ms))
            .unwrap_or(false);
        if current_expired {
            self.current = None;
        }
        self.incomplete.retain(|_, m| !expired(m.created_ms));
        self.out_of_sequence.retain(|_, (_, _, ts)| !expired(*ts));
        self.reconcile_release();
        debug_assert_eq!(self.accounted_bytes, self.buffered_capacity());
    }
}

#[cfg(test)]
mod tests;
