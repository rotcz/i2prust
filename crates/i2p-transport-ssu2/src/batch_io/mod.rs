//! Batched UDP I/O for SSU2.
//!
//! The module reduces the per-datagram cost of syscalls and async-reactor
//! wakeups on hot tunnel-relay paths:
//! - On Linux, [`recv_batch`] uses `recvmmsg(2)` and [`send_batch`] uses
//!   `sendmmsg(2)`, up to [`UDP_BATCH_SIZE`] datagrams per syscall, with Linux
//!   `UDP_SEGMENT` GSO acceleration for equal-sized bursts to one destination and
//!   automatic fallback on `ENOSYS`, `EIO`, `EINVAL`, or `ENOPROTOOPT`.
//! - On Windows, macOS, FreeBSD, and other targets, [`recv_batch`] and
//!   [`send_batch`] drain bursts through non-blocking `try_recv_from` and
//!   `try_send_to` on each readiness wakeup (on FreeBSD `recvmmsg` and
//!   `sendmmsg` are userspace `libc` loops over `_recvmsg` and `_sendmsg`, so a
//!   direct burst drain avoids the 48 KiB buffer pre-allocation on every wakeup
//!   and clears `kqueue` readiness in one pass), while preserving exact
//!   per-datagram `EMSGSIZE` attribution.

use std::io;
use std::net::SocketAddr;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

/// The maximum number of datagrams processed in one batched receive or send
/// call.
pub(crate) const UDP_BATCH_SIZE: usize = 32;
/// The buffer size for one received UDP datagram, matching the SSU2 maximum MTU.
pub(crate) const UDP_MAX_DGRAM: usize = 1500;

/// Persistent scratch storage reused across [`try_recv_batch`] calls so that
/// Linux `recvmmsg(2)` keeps the `UDP_BATCH_SIZE - n` untouched slot buffers
/// between wakeups without zero-filling or reallocating them.
pub(crate) struct RecvBatchScratch {
    #[cfg(target_os = "linux")]
    pub(super) bufs: Vec<Vec<u8>>,
    #[cfg(not(target_os = "linux"))]
    pub(super) buf: [u8; UDP_MAX_DGRAM],
}

impl RecvBatchScratch {
    pub(crate) fn new() -> Self {
        Self {
            #[cfg(target_os = "linux")]
            bufs: Vec::with_capacity(UDP_BATCH_SIZE),
            #[cfg(not(target_os = "linux"))]
            buf: [0u8; UDP_MAX_DGRAM],
        }
    }
}

/// Pops a reusable buffer from `pool_rx`, or allocates a fresh `UDP_MAX_DGRAM`
/// buffer when the pool is empty.
#[inline]
pub(super) fn take_buf(pool_rx: &mut mpsc::Receiver<Vec<u8>>) -> Vec<u8> {
    match pool_rx.try_recv() {
        Ok(mut v) => {
            v.clear();
            if v.capacity() < UDP_MAX_DGRAM {
                v.reserve(UDP_MAX_DGRAM - v.len());
            }
            v
        }
        Err(_) => Vec::with_capacity(UDP_MAX_DGRAM),
    }
}

/// Drains up to [`UDP_BATCH_SIZE`] already-readable UDP datagrams from `sock`
/// into `out` without awaiting.
///
/// The caller must already have awaited `sock.readable().await`, or selected on
/// it. The function returns `Ok(0)` when the readiness was spurious
/// (`WouldBlock`), `Ok(n)` with `n` datagrams appended to `out`, or `Err(e)`
/// when the very first datagram fails, as with a transient ICMP
/// `ConnectionReset` or `ConnectionRefused`.
pub(crate) fn try_recv_batch(
    sock: &UdpSocket,
    out: &mut Vec<(Vec<u8>, SocketAddr)>,
    pool_rx: &mut mpsc::Receiver<Vec<u8>>,
    scratch: &mut RecvBatchScratch,
) -> io::Result<usize> {
    #[cfg(target_os = "linux")]
    {
        platform::try_recv_batch_mmsg(sock, out, pool_rx, scratch)
    }
    #[cfg(not(target_os = "linux"))]
    {
        try_recv_batch_loop(sock, out, pool_rx, &mut scratch.buf)
    }
}

/// Receives at least one and up to [`UDP_BATCH_SIZE`] datagrams from `sock`.
#[allow(dead_code)]
pub(crate) async fn recv_batch(
    sock: &UdpSocket,
    out: &mut Vec<(Vec<u8>, SocketAddr)>,
    pool_rx: &mut mpsc::Receiver<Vec<u8>>,
) -> io::Result<usize> {
    let mut scratch = RecvBatchScratch::new();
    loop {
        sock.readable().await?;
        let n = try_recv_batch(sock, out, pool_rx, &mut scratch)?;
        if n > 0 {
            return Ok(n);
        }
    }
}

pub(super) fn try_recv_batch_loop(
    sock: &UdpSocket,
    out: &mut Vec<(Vec<u8>, SocketAddr)>,
    pool_rx: &mut mpsc::Receiver<Vec<u8>>,
    scratch: &mut [u8; UDP_MAX_DGRAM],
) -> io::Result<usize> {
    let mut received = 0usize;
    while received < UDP_BATCH_SIZE {
        match sock.try_recv_from(scratch) {
            Ok((n, addr)) => {
                let mut v = take_buf(pool_rx);
                v.extend_from_slice(&scratch[..n]);
                out.push((v, addr));
                received += 1;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                break;
            }
            Err(e) => {
                if received > 0 {
                    // Return the datagrams already received first; the next read will surface any
                    // persistent error.
                    break;
                }
                return Err(e);
            }
        }
    }
    Ok(received)
}

/// Sends a batch of `(dest, payload)` datagrams on `sock`, returning one
/// `io::Result<usize>` per item in exact input order so that callers keep
/// accurate per-datagram `EMSGSIZE` attribution.
pub(crate) async fn send_batch(
    sock: &UdpSocket,
    items: &[(SocketAddr, &[u8])],
) -> Vec<io::Result<usize>> {
    if items.is_empty() {
        return Vec::new();
    }
    if items.len() == 1 {
        let (dest, bytes) = items[0];
        return vec![sock.send_to(bytes, dest).await];
    }

    #[cfg(target_os = "linux")]
    if let Some(results) = platform::try_send_batch_gso(sock, items) {
        return results;
    }

    #[cfg(target_os = "linux")]
    {
        platform::send_batch_mmsg(sock, items).await
    }

    #[cfg(not(target_os = "linux"))]
    {
        platform::send_batch_burst(sock, items).await
    }
}

#[cfg(target_os = "linux")]
#[path = "linux.rs"]
mod platform;
#[cfg(not(target_os = "linux"))]
#[path = "fallback.rs"]
mod platform;

#[cfg(test)]
mod tests;
