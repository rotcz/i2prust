use super::*;
use std::time::Duration;

#[tokio::test]
async fn perf07_batch_send_and_recv_roundtrip() {
    let rx_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let tx_sock = UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let dest = rx_sock.local_addr().unwrap();

    let payloads: Vec<Vec<u8>> = (0..16u8)
        .map(|i| vec![i.wrapping_add(1); 128])
        .collect();
    let items: Vec<(SocketAddr, &[u8])> = payloads
        .iter()
        .map(|p| (dest, p.as_slice()))
        .collect();

    let results = send_batch(&tx_sock, &items).await;
    assert_eq!(results.len(), 16);
    for r in &results {
        assert_eq!(r.as_ref().copied().unwrap(), 128);
    }

    let (_pool_tx, mut pool_rx) = mpsc::channel::<Vec<u8>>(32);
    let mut received: Vec<(Vec<u8>, SocketAddr)> = Vec::new();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(2);
    while received.len() < 16 {
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        assert!(!rem.is_zero(), "timed out waiting for batched UDP packets");
        let n = tokio::time::timeout(rem, recv_batch(&rx_sock, &mut received, &mut pool_rx))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
    }

    assert_eq!(received.len(), 16);
    let tx_addr = tx_sock.local_addr().unwrap();
    for (idx, (data, from)) in received.iter().enumerate() {
        assert_eq!(*from, tx_addr);
        assert_eq!(data.len(), 128);
        assert_eq!(data[0], (idx as u8).wrapping_add(1));
    }
}
