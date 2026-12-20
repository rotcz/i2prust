//! NTCP2 frame input and output: length-prefixed framing on TCP, with an
//! optional veil of SipHash obfuscation over the two-byte length.
//!
//! The framing itself is deliberately simple:
//! - a plain frame is `[len:2][payload]`;
//! - an obfuscated frame is `[len XOR mask:2][payload]`, where the mask comes
//!   from a SipHash-2-4 stream keyed by the handshake hash.

use anyhow::{anyhow, Result};
use siphasher::sip::SipHasher24;
use std::hash::Hasher;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;

/// A stream of SipHash-derived length masks used to veil NTCP2 frame lengths.
///
/// Every call to `next_mask()` advances the internal IV through the full
/// 64-bit SipHash output, so the mask stream is deterministic from its keys,
/// much as the obfs4 construction prescribes and as the NTCP2 specification
/// requires.
pub struct SipLenMask {
    k1: u64,
    k2: u64,
    iv: u64,
}

impl SipLenMask {
    /// Creates a mask stream from the 32-byte `sipkeys` output of the NTCP2
    /// data-phase key derivation (see `i2p_crypto::noise::derive_data_phase_keys`):
    /// `k1` takes `sipkeys[0..8]`, `k2` takes `sipkeys[8..16]`, and `iv` takes
    /// `sipkeys[16..24]`, each read as a little-endian `u64`.
    ///
    /// The layout follows the NTCP2 specification and the wire convention for the
    /// sipkey pairs.
    pub fn from_sipkeys(sipkeys: &[u8; 32]) -> Self {
        Self {
            k1: u64::from_le_bytes(sipkeys[0..8].try_into().unwrap()),
            k2: u64::from_le_bytes(sipkeys[8..16].try_into().unwrap()),
            iv: u64::from_le_bytes(sipkeys[16..24].try_into().unwrap()),
        }
    }

    /// Produces the next 16-bit mask in the stream.
    ///
    /// The specification defines `IV[n] = SipHash-2-4(k1, k2, IV[n-1])`; the mask
    /// is the least significant two bytes of that output, while the full 64-bit
    /// output, read in little-endian order, becomes the IV for the next step.
    pub fn next_mask(&mut self) -> u16 {
        let mut hasher = SipHasher24::new_with_keys(self.k1, self.k2);
        hasher.write_u64(self.iv);
        let out = hasher.finish();
        self.iv = out;
        out as u16
    }
}

/// Reads a plain, unobfuscated length-prefixed frame from a TCP stream.
///
/// The frame is laid out as `[len:2 BE][payload:len]`.
pub async fn read_frame(stream: &mut TcpStream) -> Result<Vec<u8>> {
    let mut len_bytes = [0u8; 2];
    stream.read_exact(&mut len_bytes).await?;
    let len = u16::from_be_bytes(len_bytes) as usize;
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    i2p_metrics::METRICS.ntcp2_wire_in.add((2 + len) as u64);
    Ok(buf)
}

/// Writes a plain, unobfuscated length-prefixed frame to a TCP stream.
///
/// The frame is laid out as `[len:2 BE][payload:len]`.
pub async fn write_frame(stream: &mut TcpStream, payload: &[u8]) -> Result<()> {
    let len = payload.len();
    if len > u16::MAX as usize {
        return Err(anyhow!("frame too large"));
    }
    // The length and payload leave in a single write, as one frame should;
    // splitting them into two `write_all` calls once sent the 2-byte length as its
    // own small segment, which the peer's delayed ACK could hold back in the
    // classic Nagle stall. One syscall per frame spares the small write that
    // small pause.
    let mut buf = Vec::with_capacity(2 + len);
    buf.extend_from_slice(&(len as u16).to_be_bytes());
    buf.extend_from_slice(payload);
    stream.write_all(&buf).await?;
    i2p_metrics::METRICS.ntcp2_wire_out.add(buf.len() as u64);
    Ok(())
}

/// Writes raw bytes to a TCP stream without any length prefix, as the NTCP2
/// handshake requires for messages that do not use framing.
pub async fn write_raw(stream: &mut TcpStream, payload: &[u8]) -> Result<()> {
    stream.write_all(payload).await?;
    i2p_metrics::METRICS.ntcp2_wire_out.add(payload.len() as u64);
    Ok(())
}

/// Reads exactly `len` raw bytes from a TCP stream without expecting a length
/// prefix, as the NTCP2 handshake requires for messages that do not use
/// framing.
pub async fn read_raw(stream: &mut TcpStream, len: usize) -> Result<Vec<u8>> {
    let mut buf = vec![0u8; len];
    stream.read_exact(&mut buf).await?;
    i2p_metrics::METRICS.ntcp2_wire_in.add(len as u64);
    Ok(buf)
}

/// Reads an obfuscated length-prefixed frame from any asynchronous reader.
///
/// The two-byte length field is XORed with the next mask from the SipHash stream.
/// The reader is generic so the data phase can wrap the socket half in a
/// [`tokio::io::BufReader`], letting the small length prefix and the body arrive in
/// the same read, one syscall per frame instead of two.
pub async fn read_frame_obfs<R>(stream: &mut R, st: &mut SipLenMask) -> Result<Vec<u8>>
where
    R: AsyncRead + Unpin + ?Sized,
{
    let mut len_bytes = [0u8; 2];
    stream.read_exact(&mut len_bytes).await?;
    let obf = u16::from_be_bytes(len_bytes);
    let mask = st.next_mask();
    let len = obf ^ mask;
    let mut buf = vec![0u8; len as usize];
    stream.read_exact(&mut buf).await?;
    i2p_metrics::METRICS
        .ntcp2_wire_in
        .add((2 + len as usize) as u64);
    Ok(buf)
}

/// The number of bytes reserved at the front of an assembled frame buffer for
/// the obfuscated 16-bit length, as [`write_frame_obfs_in_place`] expects.
pub const FRAME_LEN_SLOT: usize = 2;

/// Writes an obfuscated frame already assembled in a caller-owned buffer.
///
/// `buf[..FRAME_LEN_SLOT]` is the reserved length slot, and the encrypted frame,
/// ciphertext followed by its MAC, begins immediately after it. Unlike
/// [`write_frame_obfs`], this neither allocates nor copies: the caller assembles,
/// pads and encrypts in place in a per-session buffer.
pub async fn write_frame_obfs_in_place<W>(
    stream: &mut W,
    buf: &mut [u8],
    st: &mut SipLenMask,
) -> Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let Some(len) = buf.len().checked_sub(FRAME_LEN_SLOT) else {
        return Err(anyhow!("frame buffer is missing the length slot"));
    };
    if len > u16::MAX as usize {
        return Err(anyhow!("frame too large"));
    }
    let obf = (len as u16) ^ st.next_mask();
    buf[..FRAME_LEN_SLOT].copy_from_slice(&obf.to_be_bytes());
    stream.write_all(buf).await?;
    // `buf` already includes the 2-byte length slot, so the byte count needs no further addition of `FRAME_LEN_SLOT`.
    i2p_metrics::METRICS.ntcp2_wire_out.add(buf.len() as u64);
    Ok(())
}

/// Writes an obfuscated length-prefixed frame to a TCP stream.
///
/// The two-byte length field is XORed with the next mask from the SipHash
/// stream before the frame leaves.
pub async fn write_frame_obfs<W>(
    stream: &mut W,
    payload: &[u8],
    st: &mut SipLenMask,
) -> Result<()>
where
    W: AsyncWrite + Unpin + ?Sized,
{
    let len = payload.len();
    if len > u16::MAX as usize {
        return Err(anyhow!("frame too large"));
    }
    let mask = st.next_mask();
    let obf = (len as u16) ^ mask;
    // Both header and payload leave in one write, for the reason given at
    // `write_frame`: the length prefix must not travel as a separate small
    // segment.
    let mut buf = Vec::with_capacity(2 + len);
    buf.extend_from_slice(&obf.to_be_bytes());
    buf.extend_from_slice(payload);
    stream.write_all(&buf).await?;
    i2p_metrics::METRICS.ntcp2_wire_out.add(buf.len() as u64);
    Ok(())
}

#[cfg(test)]
mod tests;
