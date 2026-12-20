//! Wire accounting for NTCP2.
//!
//! The counters belong to the whole process, so these two tests live in their
//! own test binary and serialize against each other: the frame round-trip
//! asserts *exact* deltas, and any concurrent socket I/O in the same process
//! would disturb them.

use i2p_core::{IdentityEx, RouterInfo};
use i2p_crypto::keys::RouterKeys;
use i2p_crypto::sign;
use i2p_i2np::msg::{DatabaseLookup, I2npMessage, I2npMessageType};
use i2p_transport_ntcp2::frame::{
    read_frame_obfs, write_frame_obfs_in_place, SipLenMask, FRAME_LEN_SLOT,
};
use i2p_transport_ntcp2::{open_session, handle_incoming, I2npOutbound, PqVariant, TransportHooks};
use std::sync::Arc;
use tokio::io::duplex;
use tokio::sync::mpsc;
use x25519_dalek as x25519;

/// Serializes the tests in this binary, because the global `METRICS` wire
/// counters are shared by every socket in the process.
static WIRE_SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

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

#[tokio::test]
async fn obfs_frame_roundtrip_counts_exact_wire_bytes() {
    let _guard = WIRE_SERIAL.lock().await;
    let before_in = i2p_metrics::METRICS.ntcp2_wire_in.snapshot();
    let before_out = i2p_metrics::METRICS.ntcp2_wire_out.snapshot();

    let (mut writer, mut reader) = duplex(64 * 1024);
    let mut send_mask = SipLenMask::from_sipkeys(&[0x11; 32]);
    let mut recv_mask = SipLenMask::from_sipkeys(&[0x11; 32]);
    let payload = [0x5Au8; 300];
    let mut buf = vec![0u8; FRAME_LEN_SLOT + payload.len()];
    buf[FRAME_LEN_SLOT..].copy_from_slice(&payload);

    write_frame_obfs_in_place(&mut writer, &mut buf, &mut send_mask)
        .await
        .unwrap();
    let got = read_frame_obfs(&mut reader, &mut recv_mask).await.unwrap();
    assert_eq!(got, payload);

    let after_in = i2p_metrics::METRICS.ntcp2_wire_in.snapshot();
    let after_out = i2p_metrics::METRICS.ntcp2_wire_out.snapshot();
    let expected = (FRAME_LEN_SLOT + payload.len()) as u64;
    assert_eq!(
        after_out.0 - before_out.0,
        expected,
        "one obfuscated frame on the wire"
    );
    assert_eq!(after_out.1 - before_out.1, 1);
    assert_eq!(after_in.0 - before_in.0, expected);
    assert_eq!(after_in.1 - before_in.1, 1);
}

/// A real loopback handshake plus one data frame must report far more wire
/// bytes than the I2NP payload alone: the count embraces the classic handshake,
/// the `SessionConfirmed` RouterInfo, the 2-byte masked length and the 16-byte
/// Poly1305 MAC.
#[tokio::test]
async fn loopback_handshake_and_data_count_full_wire_traffic() {
    let _guard = WIRE_SERIAL.lock().await;
    let before_in = i2p_metrics::METRICS.ntcp2_wire_in.snapshot();
    let before_out = i2p_metrics::METRICS.ntcp2_wire_out.snapshot();

    let server_keys = RouterKeys::generate();
    let (got_tx, mut got_rx) = mpsc::channel(4);
    let hooks = Arc::new(TestHooks { got_tx });

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let keys = server_keys.clone();
    tokio::spawn(async move {
        loop {
            let (sock, peer) = listener.accept().await.unwrap();
            let keys = keys.clone();
            let hooks = hooks.clone();
            tokio::spawn(async move {
                let _ = handle_incoming(
                    sock,
                    Some(keys),
                    Some(hooks),
                    format!("{}", peer),
                    PqVariant::Classic,
                )
                .await;
            });
        }
    });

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
    let payload_len = msg.payload.len() as u64;
    tx.send(I2npOutbound::Auto(msg)).await.unwrap();

    let _ = tokio::time::timeout(std::time::Duration::from_secs(5), got_rx.recv())
        .await
        .expect("inbound message must arrive")
        .expect("inbound channel open");

    let after_in = i2p_metrics::METRICS.ntcp2_wire_in.snapshot();
    let after_out = i2p_metrics::METRICS.ntcp2_wire_out.snapshot();
    let in_bytes = after_in.0 - before_in.0;
    let out_bytes = after_out.0 - before_out.0;
    assert!(
        in_bytes > payload_len,
        "inbound wire bytes must include handshake/RouterInfo, got {in_bytes} for a {payload_len}-byte payload"
    );
    assert!(
        out_bytes > payload_len,
        "outbound wire bytes must include handshake/RouterInfo, got {out_bytes} for a {payload_len}-byte payload"
    );
    assert!(after_in.1 > before_in.1, "inbound frames must be counted");
    assert!(after_out.1 > before_out.1, "outbound frames must be counted");
}
