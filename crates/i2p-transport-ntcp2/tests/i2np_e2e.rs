use i2p_transport_ntcp2::open_session_with_incoming;
use i2p_transport_ntcp2::{handle_incoming, open_session, I2npOutbound, PqVariant, TransportHooks};
use std::sync::{Arc, Mutex};
use tokio::sync::mpsc;
// These two types now arrive through the single import above.
use i2p_core::{IdentityEx, RouterInfo};
use i2p_crypto::keys::RouterKeys;
use i2p_crypto::sign;
use i2p_i2np::msg::{DatabaseLookup, I2npMessage, I2npMessageType};
use x25519_dalek as x25519;

/// Builds a signed local RouterInfo, the one sent to the peer in
/// SessionConfirmed.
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

fn init_tracing() {
    let _ = tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::builder()
                .parse_lossy("i2p_transport_ntcp2=debug")
        )
        .try_init();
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

#[tokio::test]
async fn i2np_loopback_dblookup() {
    init_tracing();

    // The server's long-term keys are generated first.
    let server_keys = RouterKeys::generate();

    // A small channel receives whatever the server hooks deliver inbound.
    let (got_tx, mut got_rx) = mpsc::channel(4);
    let hooks = Arc::new(TestHooks { got_tx });

    // The server begins listening on an ephemeral loopback port.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let keys = server_keys.clone();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = listener.accept().await.unwrap();
            let keys = keys.clone();
            let hooks = hooks.clone();
            tokio::spawn(async move {
                let _ = handle_incoming(sock, Some(keys), Some(hooks), format!("{}", peer), PqVariant::Classic).await;
            });
        }
    });

    // The client now dials the server and completes the handshake.
    let addr_str = format!("{}:{}", addr.ip(), addr.port());
    let initiator = RouterKeys::generate();
    let local_ri = make_local_ri(&initiator);
    let responder_pub: x25519::PublicKey = server_keys.x25519_public;
    let responder_ident_hash = server_keys.ident_hash();
    let responder_iv = server_keys.ntcp2_iv;
    let tx = open_session(
        &addr_str,
        &initiator,
        &responder_pub,
        &responder_ident_hash,
        &responder_iv,
        &local_ri,
        PqVariant::Classic,
    )
    .await
    .unwrap();

    // The client sends one DatabaseLookup message.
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

    // The same message must surface at the server hooks.
    let recv = tokio::time::timeout(std::time::Duration::from_secs(5), got_rx.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(recv.msg_type, I2npMessageType::DatabaseLookup));
}

#[tokio::test]
async fn i2np_loopback_dbstore_reply_when_present() {
    init_tracing();
    // A fresh server listener is prepared for the reply scenario.
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_keys = RouterKeys::generate();

    // These hooks keep the session sender and answer a matching DatabaseLookup
    // with a DatabaseStore.
    struct ReplyHooks {
        tx: Arc<Mutex<Option<mpsc::Sender<I2npOutbound>>>>,
    }
    impl TransportHooks for ReplyHooks {
        fn on_new_session(&self, _peer_key: [u8; 32], tx: mpsc::Sender<I2npOutbound>) {
            *self.tx.lock().unwrap() = Some(tx);
        }
        fn on_inbound(&self, _peer_key: [u8; 32], msg: I2npMessage, _id: u32, _exp: u64) {
            if let I2npMessageType::DatabaseLookup = msg.msg_type {
                if let Ok(dl) = DatabaseLookup::decode(&msg.payload) {
                    if dl.key == [9u8; 32] {
                        let store = i2p_i2np::msg::DatabaseStore {
                            key: dl.key,
                            store_type: i2p_i2np::msg::STORE_TYPE_ROUTER_INFO,
                            value: b"v".to_vec(),
                            ..Default::default()
                        };
                        let reply = I2npMessage {
                            msg_type: I2npMessageType::DatabaseStore,
                            payload: store.encode(),
                        };
                        if let Some(tx) = self.tx.lock().unwrap().as_ref() {
                            let _ = tx.try_send(I2npOutbound::Auto(reply));
                        }
                    }
                }
            }
        }
    }

    let hooks = Arc::new(ReplyHooks {
        tx: Arc::new(Mutex::new(None)),
    });
    let keys = server_keys.clone();
    let hooks_clone = hooks.clone();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = listener.accept().await.unwrap();
            let keys = keys.clone();
            let hooks = hooks_clone.clone();
            tokio::spawn(async move {
                let _ = handle_incoming(sock, Some(keys), Some(hooks), format!("{}", peer), PqVariant::Classic).await;
            });
        }
    });

    // The client is opened with an inbound receiver as well as its sender.
    let addr_str = format!("{}:{}", addr.ip(), addr.port());
    let client_keys = RouterKeys::generate();
    let local_ri = make_local_ri(&client_keys);
    let responder_pub = server_keys.x25519_public;
    let responder_ident_hash = server_keys.ident_hash();
    let responder_iv = server_keys.ntcp2_iv;
    let (tx, mut rx_in) = open_session_with_incoming(
        &addr_str,
        &client_keys,
        &responder_pub,
        &responder_ident_hash,
        &responder_iv,
        &local_ri,
        PqVariant::Classic,
        None,
    )
    .await
    .unwrap();

    // A DatabaseLookup for the key the server holds is sent to it.
    let lookup = DatabaseLookup {
        key: [9u8; 32],
        reply_ident: [10u8; 32],
        flags: 0,
        ..Default::default()
    };
    let msg = I2npMessage {
        msg_type: I2npMessageType::DatabaseLookup,
        payload: lookup.encode(),
    };
    tx.send(I2npOutbound::Auto(msg)).await.unwrap();

    // The answer must be a DatabaseStore carrying that key.
    let reply = tokio::time::timeout(std::time::Duration::from_secs(2), rx_in.recv())
        .await
        .unwrap()
        .unwrap();
    assert!(matches!(reply.msg.msg_type, I2npMessageType::DatabaseStore));
}

/// Remembers the inbound header metadata and keeps the session sender, so the
/// test may answer with a header of its own `Forced` kind.
struct MetaHooks {
    got_tx: mpsc::Sender<(u32, u64, I2npMessage)>,
    session_tx: Arc<Mutex<Option<mpsc::Sender<I2npOutbound>>>>,
}

impl TransportHooks for MetaHooks {
    fn on_new_session(&self, _peer_key: [u8; 32], tx: mpsc::Sender<I2npOutbound>) {
        *self.session_tx.lock().unwrap() = Some(tx);
    }
    fn on_inbound(&self, _peer_key: [u8; 32], msg: I2npMessage, msg_id: u32, exp: u64) {
        let _ = self.got_tx.try_send((msg_id, exp, msg));
    }
}

/// The I2NP header (`msg_id` and expiration) must survive both NTCP2 boundaries,
/// the accepted responder side and the outgoing initiator side, rather than being
/// replaced by a fresh id and a default expiration.
#[tokio::test]
async fn i2np_header_metadata_survives_both_ends() {
    init_tracing();

    let server_keys = RouterKeys::generate();
    let (got_tx, mut got_rx) = mpsc::channel(4);
    let session_tx: Arc<Mutex<Option<mpsc::Sender<I2npOutbound>>>> = Arc::new(Mutex::new(None));
    let hooks = Arc::new(MetaHooks {
        got_tx,
        session_tx: session_tx.clone(),
    });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let keys = server_keys.clone();
    tokio::spawn(async move {
        let (sock, peer) = listener.accept().await.unwrap();
        let _ = handle_incoming(
            sock,
            Some(keys),
            Some(hooks),
            format!("{}", peer),
            PqVariant::Classic,
        )
        .await;
    });

    let client_keys = RouterKeys::generate();
    let local_ri = make_local_ri(&client_keys);
    let (tx, mut rx_in) = open_session_with_incoming(
        &format!("{}:{}", addr.ip(), addr.port()),
        &client_keys,
        &server_keys.x25519_public,
        &server_keys.ident_hash(),
        &server_keys.ntcp2_iv,
        &local_ri,
        PqVariant::Classic,
        None,
    )
    .await
    .unwrap();

    // Initiator to responder: the exact id and expiration reach `on_inbound` (the
    // wire carries seconds, so the millisecond value is truncated).
    let exp_ms = i2p_i2np::msg::now_ms() + 60_000;
    let lookup = DatabaseLookup {
        key: [1u8; 32],
        reply_ident: [2u8; 32],
        flags: 0,
        ..Default::default()
    };
    let msg = I2npMessage {
        msg_type: I2npMessageType::DatabaseLookup,
        payload: lookup.encode(),
    };
    tx.send(I2npOutbound::Forced {
        msg,
        msg_id: 0x1234_5678,
        exp: exp_ms,
    })
    .await
    .unwrap();

    let (id, exp, msg) = tokio::time::timeout(std::time::Duration::from_secs(5), got_rx.recv())
        .await
        .expect("timed out waiting for the inbound message")
        .unwrap();
    assert_eq!(id, 0x1234_5678);
    assert_eq!(exp, (exp_ms / 1000) * 1000);
    assert!(matches!(msg.msg_type, I2npMessageType::DatabaseLookup));

    // Responder to initiator through the accepted session: the forwarded header
    // arrives unchanged at the `open_session_with_incoming` end.
    let reply_exp_ms = i2p_i2np::msg::now_ms() + 30_000;
    let reply_tx = session_tx
        .lock()
        .unwrap()
        .clone()
        .expect("server session registered");
    reply_tx
        .send(I2npOutbound::Forced {
            msg: I2npMessage {
                msg_type: I2npMessageType::DatabaseStore,
                payload: vec![9, 9, 9],
            },
            msg_id: 0x0BAD_F00D,
            exp: reply_exp_ms,
        })
        .await
        .unwrap();

    let got = tokio::time::timeout(std::time::Duration::from_secs(5), rx_in.recv())
        .await
        .expect("timed out waiting for the reply")
        .unwrap();
    assert_eq!(got.msg_id, 0x0BAD_F00D);
    assert_eq!(got.exp_ms, (reply_exp_ms / 1000) * 1000);
    assert!(matches!(got.msg.msg_type, I2npMessageType::DatabaseStore));
}

/// When one queued batch has blocks that cannot fit into a single NTCP2 frame, it
/// is split across several frames assembled in the session's reused buffer, yet
/// every message must still arrive intact and in order.
#[tokio::test]
async fn batched_large_messages_arrive_intact_and_in_order() {
    init_tracing();

    let server_keys = RouterKeys::generate();
    let (got_tx, mut got_rx) = mpsc::channel(16);
    let hooks = Arc::new(TestHooks { got_tx });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let keys = server_keys.clone();
    tokio::spawn(async move {
        let (sock, peer) = listener.accept().await.unwrap();
        let _ = handle_incoming(
            sock,
            Some(keys),
            Some(hooks),
            format!("{}", peer),
            PqVariant::Classic,
        )
        .await;
    });

    let client_keys = RouterKeys::generate();
    let local_ri = make_local_ri(&client_keys);
    let (tx, _rx_in) = open_session_with_incoming(
        &format!("{}:{}", addr.ip(), addr.port()),
        &client_keys,
        &server_keys.x25519_public,
        &server_keys.ident_hash(),
        &server_keys.ntcp2_iv,
        &local_ri,
        PqVariant::Classic,
        None,
    )
    .await
    .unwrap();

    // Eight 20 KiB bodies: at most three fit into a 65519-byte frame, so the batch
    // spans several frames and the same buffer is reused frame after frame.
    let mut expected = Vec::new();
    for i in 0..8u8 {
        let payload = vec![i.wrapping_mul(37); 20_000];
        expected.push(payload.clone());
        tx.send(I2npOutbound::Auto(I2npMessage {
            msg_type: I2npMessageType::DataMessage,
            payload,
        }))
        .await
        .unwrap();
    }

    for (i, want) in expected.iter().enumerate() {
        let got = tokio::time::timeout(std::time::Duration::from_secs(10), got_rx.recv())
            .await
            .unwrap_or_else(|_| panic!("timed out waiting for message {i}"))
            .expect("hooks channel closed");
        assert_eq!(got.payload, *want, "message {i} corrupted");
    }
}
