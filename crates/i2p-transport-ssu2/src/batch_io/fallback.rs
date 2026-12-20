use std::io;
use std::net::SocketAddr;
use tokio::net::UdpSocket;

pub(super) async fn send_batch_burst(
    sock: &UdpSocket,
    items: &[(SocketAddr, &[u8])],
) -> Vec<io::Result<usize>> {
    let mut out = Vec::with_capacity(items.len());
    for &(dest, bytes) in items {
        match sock.try_send_to(bytes, dest) {
            Ok(n) => out.push(Ok(n)),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {
                out.push(sock.send_to(bytes, dest).await);
            }
            Err(e) => out.push(Err(e)),
        }
    }
    out
}

