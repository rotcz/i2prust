use std::io;
use std::net::SocketAddr;
use tokio::net::UdpSocket;
use tokio::sync::mpsc;

use super::{take_buf, try_recv_batch_loop, RecvBatchScratch, UDP_BATCH_SIZE, UDP_MAX_DGRAM};

fn sockaddr_to_std(storage: &libc::sockaddr_storage) -> Option<SocketAddr> {
    use std::net::{Ipv4Addr, Ipv6Addr, SocketAddrV4, SocketAddrV6};
    match storage.ss_family as libc::c_int {
        libc::AF_INET => {
            // SAFETY: because `ss_family` equals `AF_INET`, the storage has the layout of
            // `sockaddr_in` and may be read through that type.
            let sin: &libc::sockaddr_in =
                unsafe { &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in) };
            let ip = Ipv4Addr::from(u32::from_be(sin.sin_addr.s_addr));
            let port = u16::from_be(sin.sin_port);
            Some(SocketAddr::V4(SocketAddrV4::new(ip, port)))
        }
        libc::AF_INET6 => {
            // SAFETY: because `ss_family` equals `AF_INET6`, the storage has the layout of
            // `sockaddr_in6` and may be read through that type.
            let sin6: &libc::sockaddr_in6 = unsafe {
                &*(storage as *const libc::sockaddr_storage as *const libc::sockaddr_in6)
            };
            let ip = Ipv6Addr::from(sin6.sin6_addr.s6_addr);
            let port = u16::from_be(sin6.sin6_port);
            Some(SocketAddr::V6(SocketAddrV6::new(
                ip,
                port,
                sin6.sin6_flowinfo,
                sin6.sin6_scope_id,
            )))
        }
        _ => None,
    }
}

fn std_to_sockaddr(addr: SocketAddr) -> (libc::sockaddr_storage, libc::socklen_t) {
    // SAFETY: a zero-initialized `sockaddr_storage` is a valid value before any
    // field is written.
    let mut storage: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
    match addr {
        SocketAddr::V4(v4) => {
            let sin = unsafe {
                &mut *(&mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr_in)
            };
            sin.sin_family = libc::AF_INET as libc::sa_family_t;
            sin.sin_port = v4.port().to_be();
            sin.sin_addr = libc::in_addr {
                s_addr: u32::from_ne_bytes(v4.ip().octets()),
            };
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in>() as libc::socklen_t,
            )
        }
        SocketAddr::V6(v6) => {
            let sin6 = unsafe {
                &mut *(&mut storage as *mut libc::sockaddr_storage as *mut libc::sockaddr_in6)
            };
            sin6.sin6_family = libc::AF_INET6 as libc::sa_family_t;
            sin6.sin6_port = v6.port().to_be();
            sin6.sin6_flowinfo = v6.flowinfo();
            sin6.sin6_addr = libc::in6_addr {
                s6_addr: v6.ip().octets(),
            };
            sin6.sin6_scope_id = v6.scope_id();
            (
                storage,
                std::mem::size_of::<libc::sockaddr_in6>() as libc::socklen_t,
            )
        }
    }
}

pub(super) fn try_recv_batch_mmsg(
    sock: &UdpSocket,
    out: &mut Vec<(Vec<u8>, SocketAddr)>,
    pool_rx: &mut mpsc::Receiver<Vec<u8>>,
    scratch: &mut RecvBatchScratch,
) -> io::Result<usize> {
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;

    // Lazily populate persistent slot buffers; untouched slots from prior calls
    // stay allocated with `len == 0` and `capacity >= UDP_MAX_DGRAM` without
    // zero-filling or reallocating on every wakeup.
    while scratch.bufs.len() < UDP_BATCH_SIZE {
        scratch.bufs.push(take_buf(pool_rx));
    }
    for buf in scratch.bufs.iter_mut() {
        buf.clear();
        if buf.capacity() < UDP_MAX_DGRAM {
            buf.reserve(UDP_MAX_DGRAM - buf.len());
        }
    }

    let mut addrs: [libc::sockaddr_storage; UDP_BATCH_SIZE] =
        // SAFETY: an array of zeroed `sockaddr_storage` values is valid.
        unsafe { std::mem::zeroed() };
    let mut iovs: [libc::iovec; UDP_BATCH_SIZE] = unsafe { std::mem::zeroed() };
    let mut msgs: [libc::mmsghdr; UDP_BATCH_SIZE] = unsafe { std::mem::zeroed() };

    for i in 0..UDP_BATCH_SIZE {
        iovs[i] = libc::iovec {
            iov_base: scratch.bufs[i].spare_capacity_mut().as_mut_ptr() as *mut libc::c_void,
            iov_len: UDP_MAX_DGRAM,
        };
        msgs[i].msg_hdr.msg_name =
            (&mut addrs[i] as *mut libc::sockaddr_storage) as *mut libc::c_void;
        msgs[i].msg_hdr.msg_namelen =
            std::mem::size_of::<libc::sockaddr_storage>() as libc::socklen_t;
        msgs[i].msg_hdr.msg_iov = &mut iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1 as _;
    }

    let fd = sock.as_raw_fd();
    let res = sock.try_io(Interest::READABLE, || {
        // SAFETY: `msgs`, `iovs`, `scratch.bufs`, and `addrs` all stay alive for
        // the duration of the non-blocking `recvmmsg` call, and every `iov_base`
        // points to at least `UDP_MAX_DGRAM` writable bytes.
        let n = unsafe {
            libc::recvmmsg(
                fd,
                msgs.as_mut_ptr(),
                UDP_BATCH_SIZE as _,
                libc::MSG_DONTWAIT as _,
                std::ptr::null_mut(),
            )
        };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    });

    match res {
        Ok(n) => {
            let mut pushed = 0usize;
            for i in 0..n.min(UDP_BATCH_SIZE) {
                let len = (msgs[i].msg_len as usize).min(UDP_MAX_DGRAM);
                if let Some(addr) = sockaddr_to_std(&addrs[i]) {
                    let mut buf = std::mem::replace(&mut scratch.bufs[i], take_buf(pool_rx));
                    // SAFETY: `recvmmsg` initialized the first `len` bytes of
                    // `buf`'s spare capacity (`len <= UDP_MAX_DGRAM <= buf.capacity()`).
                    unsafe {
                        buf.set_len(len);
                    }
                    out.push((buf, addr));
                    pushed += 1;
                }
            }
            Ok(pushed)
        }
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(0),
        Err(e) if e.raw_os_error() == Some(libc::ENOSYS) => {
            let mut tmp = [0u8; UDP_MAX_DGRAM];
            try_recv_batch_loop(sock, out, pool_rx, &mut tmp)
        }
        Err(e) => Err(e),
    }
}

/// A synchronous `sendmmsg(2)` helper for one chunk of at most `UDP_BATCH_SIZE`
/// datagrams, keeping the `!Send` `iovec` and `mmsghdr` arrays on the stack and
/// strictly off the async state machine across `.await`.
fn try_send_chunk_mmsg(
    sock: &UdpSocket,
    chunk: &[(SocketAddr, &[u8])],
) -> io::Result<([usize; UDP_BATCH_SIZE], usize)> {
    use std::os::fd::AsRawFd;
    use tokio::io::Interest;

    let count = chunk.len().min(UDP_BATCH_SIZE);
    let mut addrs: [(libc::sockaddr_storage, libc::socklen_t); UDP_BATCH_SIZE] =
        unsafe { std::mem::zeroed() };
    let mut iovs: [libc::iovec; UDP_BATCH_SIZE] = unsafe { std::mem::zeroed() };
    let mut msgs: [libc::mmsghdr; UDP_BATCH_SIZE] = unsafe { std::mem::zeroed() };

    for (i, &(dest, payload)) in chunk.iter().take(count).enumerate() {
        addrs[i] = std_to_sockaddr(dest);
        iovs[i] = libc::iovec {
            iov_base: payload.as_ptr() as *mut libc::c_void,
            iov_len: payload.len(),
        };
    }
    for i in 0..count {
        msgs[i].msg_hdr.msg_name =
            (&mut addrs[i].0 as *mut libc::sockaddr_storage) as *mut libc::c_void;
        msgs[i].msg_hdr.msg_namelen = addrs[i].1;
        msgs[i].msg_hdr.msg_iov = &mut iovs[i];
        msgs[i].msg_hdr.msg_iovlen = 1 as _;
    }

    let fd = sock.as_raw_fd();
    let sent = sock.try_io(Interest::WRITABLE, || {
        // SAFETY: every stack array (`msgs`, `iovs`, `addrs`) and `chunk` remain
        // alive for the duration of `sendmmsg`.
        let sent = unsafe {
            libc::sendmmsg(
                fd,
                msgs.as_mut_ptr(),
                count as _,
                libc::MSG_DONTWAIT as _,
            )
        };
        if sent < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(sent as usize)
        }
    })?;

    let mut lens = [0usize; UDP_BATCH_SIZE];
    for (dst, m) in lens.iter_mut().zip(msgs.iter()).take(sent) {
        *dst = m.msg_len as usize;
    }
    Ok((lens, sent))
}

pub(super) async fn send_batch_mmsg(
    sock: &UdpSocket,
    items: &[(SocketAddr, &[u8])],
) -> Vec<io::Result<usize>> {
    let mut results = Vec::with_capacity(items.len());
    let mut offset = 0usize;

    while offset < items.len() {
        let chunk = &items[offset..(offset + UDP_BATCH_SIZE).min(items.len())];
        match try_send_chunk_mmsg(sock, chunk) {
            Ok((sent_lens, sent_count)) if sent_count > 0 => {
                offset += sent_count;
                for &len in &sent_lens[..sent_count] {
                    results.push(Ok(len));
                }
            }
            Ok(_) => {
                // A non-empty chunk should not report an empty send; should it happen, fall
                // back to `send_to` for this datagram.
                let (dest, bytes) = items[offset];
                results.push(sock.send_to(bytes, dest).await);
                offset += 1;
            }
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                // Wait until the socket is writable again before continuing the batch.
                if let Err(wait_err) = sock.writable().await {
                    results.push(Err(wait_err));
                    offset += 1;
                }
            }
            Err(_) => {
                // An error such as `EMSGSIZE`, `ENOSYS`, or `ENETUNREACH` belongs to the first
                // unsent datagram; reporting it through `send_to` attributes the failure to
                // that exact item without dropping the items that follow.
                let (dest, bytes) = items[offset];
                results.push(sock.send_to(bytes, dest).await);
                offset += 1;
            }
        }
    }
    results
}

/// The Linux UDP GSO (`UDP_SEGMENT`) fast path for a burst of `>= 2` datagrams
/// addressed to one destination, where every segment `0..n-1` has the identical
/// size `seg_len` and the final segment is no longer than `seg_len`.
///
/// It disables itself automatically on `EIO`, `EINVAL`, `ENOPROTOOPT`, or
/// `ENOSYS`, so kernels or NIC drivers without GSO fall back seamlessly to
/// `sendmmsg`.
pub(super) fn try_send_batch_gso(
    sock: &UdpSocket,
    items: &[(SocketAddr, &[u8])],
) -> Option<Vec<io::Result<usize>>> {
    use std::os::fd::AsRawFd;
    use std::sync::atomic::{AtomicBool, Ordering};
    use tokio::io::Interest;

    static GSO_SUPPORTED: AtomicBool = AtomicBool::new(true);
    if !GSO_SUPPORTED.load(Ordering::Relaxed) || items.len() < 2 || items.len() > UDP_BATCH_SIZE {
        return None;
    }
    let dest = items[0].0;
    let seg_len = items[0].1.len();
    if seg_len == 0 || seg_len > u16::MAX as usize {
        return None;
    }
    let last_idx = items.len() - 1;
    let mut total_len = 0usize;
    for (i, &(addr, payload)) in items.iter().enumerate() {
        if addr != dest {
            return None;
        }
        if i < last_idx && payload.len() != seg_len {
            return None;
        }
        if i == last_idx && (payload.is_empty() || payload.len() > seg_len) {
            return None;
        }
        total_len += payload.len();
    }
    // Keep the coalesced GSO datagram comfortably below the 64 KiB IP datagram
    // limit.
    if total_len > 60 * 1024 {
        return None;
    }

    let mut coalesced = Vec::with_capacity(total_len);
    for &(_, payload) in items {
        coalesced.extend_from_slice(payload);
    }

    let (mut storage, addr_len) = std_to_sockaddr(dest);
    let mut iov = libc::iovec {
        iov_base: coalesced.as_mut_ptr() as *mut libc::c_void,
        iov_len: coalesced.len(),
    };
    const UDP_SEGMENT: libc::c_int = 103;
    let seg_size = seg_len as u16;
    // The control-message buffer is sized for one `u16` `UDP_SEGMENT` option.
    let cmsg_space = unsafe { libc::CMSG_SPACE(std::mem::size_of::<u16>() as u32) as usize };
    let mut cmsg_buf = vec![0u8; cmsg_space];

    let mut hdr: libc::msghdr = unsafe { std::mem::zeroed() };
    hdr.msg_name = (&mut storage as *mut libc::sockaddr_storage) as *mut libc::c_void;
    hdr.msg_namelen = addr_len;
    hdr.msg_iov = &mut iov;
    hdr.msg_iovlen = 1 as _;
    hdr.msg_control = cmsg_buf.as_mut_ptr() as *mut libc::c_void;
    hdr.msg_controllen = cmsg_buf.len() as _;

    unsafe {
        let cmsg = libc::CMSG_FIRSTHDR(&hdr);
        if cmsg.is_null() {
            return None;
        }
        (*cmsg).cmsg_level = libc::SOL_UDP;
        (*cmsg).cmsg_type = UDP_SEGMENT;
        (*cmsg).cmsg_len = libc::CMSG_LEN(std::mem::size_of::<u16>() as u32) as _;
        std::ptr::copy_nonoverlapping(
            &seg_size as *const u16 as *const u8,
            libc::CMSG_DATA(cmsg),
            std::mem::size_of::<u16>(),
        );
    }

    let fd = sock.as_raw_fd();
    let res = sock.try_io(Interest::WRITABLE, || {
        let n = unsafe { libc::sendmsg(fd, &hdr, libc::MSG_DONTWAIT) };
        if n < 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(n as usize)
        }
    });

    match res {
        Ok(sent) if sent == total_len => Some(items.iter().map(|&(_, p)| Ok(p.len())).collect()),
        Err(e)
            if matches!(
                e.raw_os_error(),
                Some(libc::EIO | libc::EINVAL | libc::ENOPROTOOPT | libc::ENOSYS)
            ) =>
        {
            GSO_SUPPORTED.store(false, Ordering::Relaxed);
            None
        }
        _ => None,
    }
}

