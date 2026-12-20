use i2p_transport_ssu2::Ssu2Transport;
use rand::Rng;
use std::sync::Arc;
use tokio::net::UdpSocket;

fn gen_key() -> ([u8; 32], [u8; 32]) {
    let mut sk = [0u8; 32];
    rand::rng().fill_bytes(&mut sk);
    (sk, sk)
}

#[tokio::test]
async fn handshake_smoke() {
    let sock_a = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let sock_b = Arc::new(UdpSocket::bind("127.0.0.1:0").await.unwrap());
    let addr_a = sock_a.local_addr().unwrap();
    let addr_b = sock_b.local_addr().unwrap();
    let (a_sk, a_pk) = gen_key();
    let (b_sk, b_pk) = gen_key();
    let _a = Ssu2Transport::new_for_tests(a_sk, a_pk, sock_a.clone());
    let _b = Ssu2Transport::new_for_tests(b_sk, b_pk, sock_b.clone());
    // This modest check merely confirms that both sockets have bound a port and that
    // the constructor completes without complaint.
    assert!(addr_a.port() > 0 && addr_b.port() > 0);
}
