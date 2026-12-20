//! Integration tests for PQ hybrid NTCP2 (`XKhfs`).
//!
//! The interoperability surface published for `ntcp2-hybrid` and for
//! `ntcp2.version = 3|4|5` shows three visible marks:
//! - Alice sets the MSB of the plaintext X (byte 31, `|= 0x80`) before the
//!   AES-CBC obfuscation; the Noise hash and the `es` Diffie-Hellman exchange
//!   still use the unmarked X.
//! - Bob notices the marker after de-obfuscation, clears the bit, and adopts
//!   the XKhfs protocol name for the chosen variant; the `e1` section (Alice's
//!   encapsulation key, variant size plus 16 bytes of MAC, `n = 0`) follows X
//!   and is itself followed by the options section (`n = 1`).
//! - Message 2 carries `ekem1` (Bob's ciphertext, variant size plus 16 bytes of
//!   MAC, `n = 0`) and then the options section, which starts at `n = 0` again
//!   after the `ekem1` MixKey.
//!
//! These tests exercise the full in-process handshake in both roles for the
//! ML-KEM-512, ML-KEM-768 and ML-KEM-1024 variants, the classic fallback, and a
//! wire-level check of the marker bit.

use i2p_core::{IdentityEx, RouterInfo};
use i2p_crypto::keys::RouterKeys;
use i2p_crypto::noise::aes_cbc_decrypt_ephemeral;
use i2p_crypto::sign;
use i2p_i2np::msg::{DatabaseLookup, I2npMessage, I2npMessageType};
use i2p_transport_ntcp2::{
    handle_incoming, open_session, open_session_with_incoming, I2npOutbound, PqVariant,
    TransportHooks,
};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncReadExt;
use tokio::sync::mpsc;

fn make_local_ri(keys: &RouterKeys) -> Vec<u8> {
    let identity = IdentityEx::from_router_keys(keys);
    let mut ri = RouterInfo::with_ntcp2(
        identity,
        "127.0.0.1".into(),
        0,
        i2p_core::i2p_base64::encode(keys.x25519_public.to_bytes()),
        i2p_core::i2p_base64::encode(keys.ntcp2_iv),
        false,
    );
    let canon = ri.canonical_bytes_without_sig();
    ri.signature = sign::sign_bytes(&keys.ed25519_signing, &canon);
    ri.serialize()
}

struct TestHooks {
    got_tx: mpsc::Sender<I2npMessage>,
}

impl TransportHooks for TestHooks {
    fn on_new_session(&self, _peer_key: [u8; 32], _tx: mpsc::Sender<I2npOutbound>) {}
    fn on_inbound(&self, _peer_key: [u8; 32], msg: I2npMessage, _id: u32, _exp: u64) {
        let _ = self.got_tx.try_send(msg);
    }
}

async fn run_server(
    server_keys: RouterKeys,
    variant: PqVariant,
) -> (std::net::SocketAddr, mpsc::Receiver<I2npMessage>) {
    let (got_tx, got_rx) = mpsc::channel(4);
    let hooks = Arc::new(TestHooks { got_tx });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = match listener.accept().await {
                Ok(v) => v,
                Err(_) => break,
            };
            let keys = server_keys.clone();
            let hooks = hooks.clone();
            tokio::spawn(async move {
                let _ =
                    handle_incoming(sock, Some(keys), Some(hooks), format!("{}", peer), variant)
                        .await;
            });
        }
    });
    (addr, got_rx)
}

/// Runs one complete hybrid handshake and one I2NP message between a server
/// configured with `server_variant` and a client dialing `client_variant`.
async fn pq_roundtrip(server_variant: PqVariant, client_variant: PqVariant) {
    let server_keys = RouterKeys::generate();
    let (addr, mut got_rx) = run_server(server_keys.clone(), server_variant).await;

    let initiator = RouterKeys::generate();
    let local_ri = make_local_ri(&initiator);

    let tx = open_session(
        &format!("{}:{}", addr.ip(), addr.port()),
        &initiator,
        &server_keys.x25519_public,
        &server_keys.ident_hash(),
        &server_keys.ntcp2_iv,
        &local_ri,
        client_variant,
    )
    .await
    .unwrap();

    let dl = DatabaseLookup {
        key: [7u8; 32],
        reply_ident: [8u8; 32],
        flags: 1,
        ..Default::default()
    };
    let msg = I2npMessage {
        msg_type: I2npMessageType::DatabaseLookup,
        payload: dl.encode(),
    };
    tx.send(I2npOutbound::Auto(msg)).await.unwrap();

    let recv = tokio::time::timeout(Duration::from_secs(5), got_rx.recv())
        .await
        .expect("PQ handshake or data phase timed out")
        .unwrap();
    assert!(matches!(recv.msg_type, I2npMessageType::DatabaseLookup));
}

/// A full PQ hybrid (ML-KEM-768) handshake followed by a single I2NP message;
/// both sides can succeed only if the marker, the `e1` and `ekem1` sections, the
/// hybrid protocol name, and the key schedule all agree.
#[tokio::test]
async fn pq_hybrid_loopback_dblookup() {
    pq_roundtrip(PqVariant::K768, PqVariant::K768).await;
}

/// The ML-KEM-512 (`ntcp2.version = 3`) and ML-KEM-1024 (`5`) counterparts: the
/// variant-specific protocol names, the `e1` encapsulation key sizes (800 and
/// 1568 bytes) and the `ekem1` ciphertext sizes (768 and 1568 bytes) must line up
/// on both sides.
#[tokio::test]
async fn pq_hybrid_variants_512_1024_loopback() {
    pq_roundtrip(PqVariant::K512, PqVariant::K512).await;
    pq_roundtrip(PqVariant::K1024, PqVariant::K1024).await;
}

/// A PQ-configured server must still accept classic, unmarked peers, since the
/// protocol rule treats a plain X as a request for the classic version.
#[tokio::test]
async fn pq_server_accepts_classic_client() {
    pq_roundtrip(PqVariant::K768, PqVariant::Classic).await;
    pq_roundtrip(PqVariant::K512, PqVariant::Classic).await;
}

/// A hybrid server must not insist on its *configured* ML-KEM size.
///
/// Peers pick a member of the advertised `pq` family for themselves, and
/// expecting one fixed size used to stall the `e1` read for the full 10 s
/// handshake timeout (live77: 241 distinct peers marked X as hybrid and then
/// ended in `handshake read timeout (1200 bytes)`, which was 64 % of all inbound
/// errors). The responder now identifies the variant from the `e1` AEAD tag, so
/// every combination of sizes must establish in both directions.
#[tokio::test]
async fn pq_server_accepts_other_family_members() {
    pq_roundtrip(PqVariant::K768, PqVariant::K512).await;
    pq_roundtrip(PqVariant::K768, PqVariant::K1024).await;
    pq_roundtrip(PqVariant::K512, PqVariant::K768).await;
    pq_roundtrip(PqVariant::K1024, PqVariant::K512).await;
}

/// A hybrid-marked request against a classic-only server is rejected quietly:
/// the server cannot honor ML-KEM, and the close is shaped to tell a prober
/// nothing.
#[tokio::test]
async fn pq_request_to_classic_server_rejected() {
    let server_keys = RouterKeys::generate();
    let (addr, _got_rx) = run_server(server_keys.clone(), PqVariant::Classic).await;
    let initiator = RouterKeys::generate();
    let local_ri = make_local_ri(&initiator);
    let res = open_session_with_incoming(
        &format!("{}:{}", addr.ip(), addr.port()),
        &initiator,
        &server_keys.x25519_public,
        &server_keys.ident_hash(),
        &server_keys.ntcp2_iv,
        &local_ri,
        PqVariant::K768,
        None,
    )
    .await;
    assert!(
        res.is_err(),
        "hybrid handshake against a classic-only server must fail"
    );
}

/// A wire-level check: PQ message 1 carries the MSB marker on the decrypted X
/// while classical message 1 does not, since canonical X25519 u-coordinates
/// always lie below 2^255 and the bit can never be set naturally.
#[tokio::test]
async fn pq_marker_on_wire() {
    for pq in [true, false] {
        let server_keys = RouterKeys::generate();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        // A bare listener reads the first 32 bytes of message 1 and then closes the
        // connection.
        let sniffer = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 32];
            sock.read_exact(&mut buf).await.unwrap();
            buf
        });

        let alice_keys = RouterKeys::generate();
        let local_ri = make_local_ri(&alice_keys);
        let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        // `alice_handshake` writes message 1 and waits for message 2; because the
        // sniffer closes the connection, the handshake must end in error.
        let hs = i2p_transport_ntcp2::alice_handshake(
            &mut stream,
            &alice_keys,
            &server_keys.x25519_public,
            &server_keys.ident_hash(),
            &server_keys.ntcp2_iv,
            &local_ri,
            if pq {
                PqVariant::K768
            } else {
                PqVariant::Classic
            },
        )
        .await;
        assert!(hs.is_err(), "handshake cannot complete against a sniffer");

        let enc_x = sniffer.await.unwrap();
        let mut iv = server_keys.ntcp2_iv;
        let x = aes_cbc_decrypt_ephemeral(&server_keys.ident_hash(), &mut iv, &enc_x);
        assert_eq!(
            x[31] & 0x80 != 0,
            pq,
            "PQ marker mismatch on the wire (pq={})",
            pq
        );
    }
}
