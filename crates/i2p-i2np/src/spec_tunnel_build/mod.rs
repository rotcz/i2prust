//! A deprecated placeholder for the classic tunnel-build cryptography, kept behind
//! the opt-in `legacy-spec-tunnel-build` feature so that production `spec-tunnels`
//! builds never compile it. The module lays out the cleartext shape of the 528-byte
//! build request and reply records and offers small helpers to pack and unpack them
//! as the classic tunnel creation specification describes, with the cryptographic
//! operations left as stubs.

use aes::Aes256;
use anyhow::{anyhow, Result};
use cbc::cipher::{block_padding::Pkcs7, BlockModeDecrypt, BlockModeEncrypt, KeyIvInit};
use cbc::{Decryptor, Encryptor};
use hkdf::Hkdf;
use rand::rngs::SysRng;
use rand::TryRng;
use sha2::{Digest, Sha256};
use x25519_dalek::{PublicKey, StaticSecret};

/// This struct holds the cleartext of a build request record before hashing and
/// asymmetric encryption, 222 bytes in all, laid out as the classic ElGamal build
/// specifies. Bytes 0 through 3 carry the tunnel id as a big-endian `u32`; bytes 4
/// through 35 carry the local router identity hash, a 32-byte SHA-256 digest; bytes 36
/// through 39 carry the next tunnel id, again big-endian; bytes 40 through 71 carry the
/// next router identity hash; bytes 72 through 103 carry the 32-byte tunnel layer key;
/// bytes 104 through 135 carry the 32-byte tunnel IV key; bytes 136 through 167 carry
/// the 32-byte reply key; bytes 168 through 183 carry the 16-byte reply IV; byte 184
/// carries the flags; bytes 185 through 188 carry the request time as a `u32` counting
/// hours since the epoch; bytes 189 through 192 carry the next message id; and bytes
/// 193 through 221 hold 29 random padding bytes.
#[derive(Clone, Debug)]
pub struct BuildRequestCleartext {
    pub tunnel_id: u32,
    pub local_hash: [u8; 32],
    pub next_tunnel_id: u32,
    pub next_router_hash: [u8; 32],
    pub layer_key: [u8; 32],
    pub layer_iv_key: [u8; 32],
    pub reply_key: [u8; 32],
    pub reply_iv: [u8; 16],
    pub flags: u8,
    pub request_time_hours: u32,
    pub next_msg_id: u32,
    pub padding: [u8; 29],
}

impl BuildRequestCleartext {
    pub fn random(
        tunnel_id: u32,
        local_hash: [u8; 32],
        next_tunnel_id: u32,
        next_router_hash: [u8; 32],
        flags: u8,
        request_time_hours: u32,
        next_msg_id: u32,
    ) -> Self {
        let mut layer_key = [0u8; 32];
        let mut layer_iv_key = [0u8; 32];
        let mut reply_key = [0u8; 32];
        let mut reply_iv = [0u8; 16];
        let mut padding = [0u8; 29];
        SysRng.try_fill_bytes(&mut layer_key).expect("OS CSPRNG");
        SysRng.try_fill_bytes(&mut layer_iv_key).expect("OS CSPRNG");
        SysRng.try_fill_bytes(&mut reply_key).expect("OS CSPRNG");
        SysRng.try_fill_bytes(&mut reply_iv).expect("OS CSPRNG");
        SysRng.try_fill_bytes(&mut padding).expect("OS CSPRNG");
        Self {
            tunnel_id,
            local_hash,
            next_tunnel_id,
            next_router_hash,
            layer_key,
            layer_iv_key,
            reply_key,
            reply_iv,
            flags,
            request_time_hours,
            next_msg_id,
            padding,
        }
    }
    pub fn encode(&self) -> [u8; 222] {
        let mut out = [0u8; 222];
        out[0..4].copy_from_slice(&self.tunnel_id.to_be_bytes());
        out[4..36].copy_from_slice(&self.local_hash);
        out[36..40].copy_from_slice(&self.next_tunnel_id.to_be_bytes());
        out[40..72].copy_from_slice(&self.next_router_hash);
        out[72..104].copy_from_slice(&self.layer_key);
        out[104..136].copy_from_slice(&self.layer_iv_key);
        out[136..168].copy_from_slice(&self.reply_key);
        out[168..184].copy_from_slice(&self.reply_iv);
        out[184] = self.flags;
        out[185..189].copy_from_slice(&self.request_time_hours.to_be_bytes());
        out[189..193].copy_from_slice(&self.next_msg_id.to_be_bytes());
        out[193..222].copy_from_slice(&self.padding);
        out
    }
    pub fn decode(data: &[u8]) -> Result<Self> {
        if data.len() != 222 {
            return Err(anyhow!("cleartext len"));
        }
        let mut local_hash = [0u8; 32];
        local_hash.copy_from_slice(&data[4..36]);
        let mut next_router_hash = [0u8; 32];
        next_router_hash.copy_from_slice(&data[40..72]);
        let mut layer_key = [0u8; 32];
        layer_key.copy_from_slice(&data[72..104]);
        let mut layer_iv_key = [0u8; 32];
        layer_iv_key.copy_from_slice(&data[104..136]);
        let mut reply_key = [0u8; 32];
        reply_key.copy_from_slice(&data[136..168]);
        let mut reply_iv = [0u8; 16];
        reply_iv.copy_from_slice(&data[168..184]);
        let mut padding = [0u8; 29];
        padding.copy_from_slice(&data[193..222]);
        Ok(Self {
            tunnel_id: u32::from_be_bytes(data[0..4].try_into().unwrap()),
            local_hash,
            next_tunnel_id: u32::from_be_bytes(data[36..40].try_into().unwrap()),
            next_router_hash,
            layer_key,
            layer_iv_key,
            reply_key,
            reply_iv,
            flags: data[184],
            request_time_hours: u32::from_be_bytes(data[185..189].try_into().unwrap()),
            next_msg_id: u32::from_be_bytes(data[189..193].try_into().unwrap()),
            padding,
        })
    }
}

/// This struct describes the encrypted build reply record, 528 bytes once each hop has
/// processed it; the helper here constructs the plaintext reply block of the same size
/// before the outer layers are applied. As the specification orders it, bytes 0 through
/// 31 hold `SHA256(bytes 32..527)`, bytes 32 through 526 are padding, and byte 527
/// carries the status.
pub fn build_reply_record(status: u8) -> [u8; 528] {
    let mut rec = [0u8; 528];
    let mut pad = [0u8; 495];
    SysRng.try_fill_bytes(&mut pad).expect("OS CSPRNG"); // The 495 padding bytes, one status byte, and 32-byte hash add up to 528.
    rec[32..527].copy_from_slice(&pad);
    rec[527] = status;
    let mut hasher = Sha256::new();
    hasher.update(&rec[32..528]);
    let hash = hasher.finalize();
    rec[0..32].copy_from_slice(&hash);
    rec
}

/// Packs a build-side request record into 528 bytes using a placeholder asymmetric
/// format: bytes 0 through 15 repeat the first 16 bytes of the local hash, and bytes 16
/// through 527 hold `SHA256(cleartext)` followed by the cleartext itself, truncated or
/// padded to 512 bytes. Real ElGamal formatting differs, so this stands in only to wire
/// the pipeline together; concretely it takes the ECIES-like shape, generating an
/// ephemeral X25519 key, deriving a 32-byte key through HKDF, and encrypting the hash
/// and cleartext with AES-256-CBC.
pub fn pack_request_record(
    clear: &BuildRequestCleartext,
    hop_pub: &PublicKey,
) -> ([u8; 528], [u8; 32]) {
    let ct = clear.encode();
    let mut hasher = Sha256::new();
    hasher.update(ct);
    let h = hasher.finalize();
    let mut plain = Vec::with_capacity(32 + ct.len());
    plain.extend_from_slice(&h);
    plain.extend_from_slice(&ct);
    // A fresh ephemeral key is drawn for this hop, so each record has its own shared
    // secret.
    let eph_sk = StaticSecret::random();
    let eph_pk = PublicKey::from(&eph_sk);
    let shared = eph_sk.diffie_hellman(hop_pub);
    let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut okm = [0u8; 48];
    hk.expand(b"i2p-tunnel-build-ecies", &mut okm)
        .expect("hkdf");
    let (key, iv_part) = okm.split_at(32);
    let mut iv = [0u8; 16];
    iv.copy_from_slice(&iv_part[..16]);
    // The plaintext is sealed with AES-256-CBC under PKCS7 padding.
    let cipher = Encryptor::<Aes256>::new_from_slices(key, &iv).unwrap();
    // The higher-level padding API handles the slice in one step.
    let buf = cipher.encrypt_padded_vec::<Pkcs7>(&plain);
    // As a temporary internal convention, the ciphertext length is written into the
    // last two bytes in little-endian order so the decoder can find it.
    let mut rec = [0u8; 528];
    rec[0..16].copy_from_slice(&clear.local_hash[0..16]);
    rec[16..48].copy_from_slice(eph_pk.as_bytes());
    rec[48..64].copy_from_slice(&iv);
    let max_ct = 528 - 66; // Two bytes are reserved at the end for that length tail.
    let use_len = buf.len().min(max_ct);
    rec[64..64 + use_len].copy_from_slice(&buf[..use_len]);
    let len_bytes = (use_len as u16).to_le_bytes();
    rec[526..528].copy_from_slice(&len_bytes);
    (rec, *eph_pk.as_bytes())
}

pub fn unpack_request_record(
    rec: &[u8; 528],
    our_sk: &StaticSecret,
) -> Option<BuildRequestCleartext> {
    let eph_pk_bytes = &rec[16..48];
    let mut eph_pk_arr = [0u8; 32];
    eph_pk_arr.copy_from_slice(eph_pk_bytes);
    let eph_pk = PublicKey::from(eph_pk_arr);
    let iv = &rec[48..64];
    let ct_len = u16::from_le_bytes(rec[526..528].try_into().ok()?) as usize;
    if ct_len == 0 || ct_len > (528 - 66) {
        return None;
    }
    let ct = &rec[64..64 + ct_len];
    let shared = our_sk.diffie_hellman(&eph_pk);
    let hk = Hkdf::<Sha256>::new(None, shared.as_bytes());
    let mut okm = [0u8; 48];
    hk.expand(b"i2p-tunnel-build-ecies", &mut okm).ok()?;
    let (key, _) = okm.split_at(32);
    let cipher = Decryptor::<Aes256>::new_from_slices(key, iv).ok()?;
    let buf = cipher.decrypt_padded_vec::<Pkcs7>(ct).ok()?;
    if buf.len() < 32 + 222 {
        return None;
    }
    let hash = &buf[0..32];
    let clear = &buf[32..32 + 222];
    let mut hasher = Sha256::new();
    hasher.update(clear);
    let h = hasher.finalize();
    if &h[..] != hash {
        return None;
    }
    BuildRequestCleartext::decode(clear).ok()
}

#[cfg(test)]
mod tests;
