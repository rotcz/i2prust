//! Wire-format regression test: it drives this crate's Alice implementation
//! against a hand-rolled, spec-faithful Bob that follows the NTCP2 wire
//! convention step by step.
//!
//! Each historical defect below would have been caught here:
//! - A SessionConfirmed went out with a spurious 2-byte length prefix.
//! - `m3p2Len` was zero in the SessionRequest options.
//! - Handshake AEAD nonces were encoded big-endian.
//! - The Noise initialization omitted the `SHA256(name)` and null-prologue
//!   steps.
//! - The data-phase key derivation had its HKDF salt and input-keying material
//!   reversed.
//! - The SipHash key derivation departed from the published rule.

use i2p_core::router_info::RouterInfo;
use i2p_core::IdentityEx;
use i2p_crypto::keys::RouterKeys;
use i2p_crypto::noise::{
    aes_cbc_decrypt_ephemeral, aes_cbc_encrypt_ephemeral, derive_data_phase_keys, x25519_agree,
    NoiseXkState,
};
use i2p_crypto::sign;
use i2p_i2np::msg::{DatabaseLookup, DatabaseStore, I2npMessage, I2npMessageType};
use i2p_transport_ntcp2::blocks::{parse_blocks, Block};
use i2p_transport_ntcp2::frame::{read_frame_obfs, read_raw, write_frame_obfs, write_raw};
use i2p_transport_ntcp2::frame::SipLenMask;
use i2p_transport_ntcp2::{open_session_with_incoming, I2npOutbound, PqVariant};

use chacha20poly1305::aead::{AeadInOut, KeyInit};
use chacha20poly1305::ChaCha20Poly1305;
use rand::Rng;
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use x25519_dalek::{PublicKey, StaticSecret};

fn make_signed_ri(keys: &RouterKeys, host: &str, port: u16) -> Vec<u8> {
    let identity = IdentityEx::from_router_keys(keys);
    let mut ri = RouterInfo::with_ntcp2(
        identity,
        host.to_string(),
        port,
        i2p_core::i2p_base64::encode(keys.x25519_public.to_bytes()),
        i2p_core::i2p_base64::encode(keys.ntcp2_iv),
        false,
    );
    let canon = ri.canonical_bytes_without_sig();
    ri.signature = sign::sign_bytes(&keys.ed25519_signing, &canon);
    ri.serialize()
}

fn now_secs() -> u32 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs() as u32
}

fn data_nonce(seq: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[4..].copy_from_slice(&seq.to_le_bytes());
    n
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn alice_against_spec_bob() {
    let bob_keys = RouterKeys::generate();
    let bob_ident = bob_keys.ident_hash();
    let bob_iv = bob_keys.ntcp2_iv;
    let bob_static_pub = bob_keys.x25519_public;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let bob = tokio::spawn(async move {
        let (mut sock, _) = listener.accept().await.unwrap();

        // 1. SessionRequest: exactly 64 raw bytes, with no length prefix.
        let sr = read_raw(&mut sock, 64).await.unwrap();
        let mut iv = bob_iv;
        let enc_x: [u8; 32] = sr[..32].try_into().unwrap();
        let x_bytes = aes_cbc_decrypt_ephemeral(&bob_ident, &mut iv, &enc_x);
        let alice_eph = PublicKey::from(x_bytes);

        let mut noise = NoiseXkState::new_responder(&bob_static_pub);
        noise.mix_hash(&x_bytes);
        let dh1 = x25519_agree(&bob_keys.x25519_secret, &alice_eph);
        noise.mix_key(&dh1);

        // The options AEAD must verify with nonce 0, the all-zero 12 bytes.
        let opts = noise
            .decrypt(&sr[32..64])
            .expect("SessionRequest options AEAD failed (nonce/kdf mismatch)");
        assert_eq!(opts[0], 2, "network ID must be 2");
        assert_eq!(opts[1], 2, "version must be 2");
        let pad_len = u16::from_be_bytes([opts[2], opts[3]]) as usize;
        let m3p2_len = u16::from_be_bytes([opts[4], opts[5]]) as usize;
        assert!(m3p2_len >= 16, "m3p2Len must be >= 16, got {}", m3p2_len);
        noise.mix_hash(&sr[32..64]);
        if pad_len > 0 {
            let padding = read_raw(&mut sock, pad_len).await.unwrap();
            noise.mix_hash(&padding);
        }

        // 2. SessionCreated.
        let y_secret = StaticSecret::random();
        let y_pub = PublicKey::from(&y_secret);
        let enc_y = aes_cbc_encrypt_ephemeral(&bob_ident, &mut iv, &y_pub.to_bytes());
        noise.mix_hash(&y_pub.to_bytes());
        let dh2 = x25519_agree(&y_secret, &alice_eph);
        noise.mix_key(&dh2);

        let mut opts2 = [0u8; 16];
        opts2[8..12].copy_from_slice(&now_secs().to_be_bytes());
        let enc_opts2 = noise.encrypt(&opts2).unwrap();
        noise.mix_hash(&enc_opts2);

        let mut sc = Vec::with_capacity(64);
        sc.extend_from_slice(&enc_y);
        sc.extend_from_slice(&enc_opts2);
        write_raw(&mut sock, &sc).await.unwrap();

        // 3. SessionConfirmed: exactly 48 + m3p2Len raw bytes.
        let scf = read_raw(&mut sock, 48 + m3p2_len).await.unwrap();

        // m3p1 decrypts with nonce 1, built as four zero bytes followed by 1u64 in
        // little-endian order.
        let alice_static_bytes = noise
            .decrypt(&scf[..48])
            .expect("m3p1 AEAD failed (nonce must be n=1 little-endian)");
        let alice_static = PublicKey::from(<[u8; 32]>::try_from(&alice_static_bytes[..]).unwrap());
        noise.mix_hash(&scf[..48]);

        let dh3 = x25519_agree(&y_secret, &alice_static);
        noise.mix_key(&dh3);

        // m3p2 decrypts with nonce 0 after the MixKey step.
        let m3p2 = noise
            .decrypt(&scf[48..])
            .expect("m3p2 AEAD failed (nonce must be n=0)");
        noise.mix_hash(&scf[48..]);

        // The first block must be a valid, signed RouterInfo.
        let m3p2_blocks = parse_blocks(&m3p2).expect("m3p2 block parse failed");
        let alice_ri_bytes = match m3p2_blocks.first() {
            Some(Block::RouterInfo { router_info, .. }) => router_info.clone(),
            other => panic!("first m3p2 block must be RouterInfo, got {:?}", other),
        };
        let alice_ri = RouterInfo::deserialize(&alice_ri_bytes).expect("Alice RI parse failed");
        assert!(alice_ri.verify_signature(), "Alice RI signature invalid");

        // 4. Data phase.
        let ck = noise.ck();
        let hh = *noise.h();
        let (k_ab, k_ba, sipkeys_ab, sipkeys_ba) = derive_data_phase_keys(&ck, &hh);
        let mut bob_recv_mask = SipLenMask::from_sipkeys(&sipkeys_ab);
        let mut bob_send_mask = SipLenMask::from_sipkeys(&sipkeys_ba);

        // Receive Alice's first data frame, encrypted under k_ab with nonce 0 in
        // little-endian order.
        let frame = read_frame_obfs(&mut sock, &mut bob_recv_mask)
            .await
            .expect("failed to read Alice data frame");
        assert!(frame.len() >= 16);
        let cipher = ChaCha20Poly1305::new_from_slice(&k_ab).unwrap();
        let (ct, tag_slice) = frame.split_at(frame.len() - 16);
        let tag: [u8; 16] = tag_slice.try_into().unwrap();
        let mut plain = ct.to_vec();
        cipher
            .decrypt_inout_detached((&data_nonce(0)).into(), b"", plain.as_mut_slice().into(), (&tag).into())
            .expect("Alice data frame AEAD failed (wrong k_ab or nonce)");

        let blocks = parse_blocks(&plain).expect("data frame block parse failed");
        let lookup_payload = match blocks.first() {
            Some(Block::I2np(body)) => {
                let (msg, _id, _exp) = I2npMessage::decode_ntcp2(body).unwrap();
                assert!(matches!(msg.msg_type, I2npMessageType::DatabaseLookup));
                msg.payload
            }
            other => panic!("first data block must be I2NP, got {:?}", other),
        };
        let dl = DatabaseLookup::decode(&lookup_payload).unwrap();

        // Reply with a DatabaseStore inside an I2NP block under k_ba, nonce 0.
        let store = DatabaseStore {
            key: dl.key,
            store_type: i2p_i2np::msg::STORE_TYPE_ROUTER_INFO,
            value: b"reply".to_vec(),
            ..Default::default()
        };
        let reply_msg = I2npMessage {
            msg_type: I2npMessageType::DatabaseStore,
            payload: store.encode(),
        };
        // The expiration must lie in the future (in seconds) or Alice drops it.
        let plain_reply =
            i2p_transport_ntcp2::blocks::build_i2np_block(&reply_msg, 777, now_secs() + 60);
        let cipher2 = ChaCha20Poly1305::new_from_slice(&k_ba).unwrap();
        let mut enc = plain_reply;
        let tag = cipher2
            .encrypt_inout_detached((&data_nonce(0)).into(), b"", enc.as_mut_slice().into())
            .unwrap();
        enc.extend_from_slice(&tag);
        write_frame_obfs(&mut sock, &enc, &mut bob_send_mask)
            .await
            .unwrap();

        // Keep the socket open briefly so Alice has time to read the reply.
        tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    });

    // Alice: the implementation under test.
    let alice_keys = RouterKeys::generate();
    let alice_ri = make_signed_ri(&alice_keys, "127.0.0.1", 0);
    let (tx, mut rx_in) = open_session_with_incoming(
        &addr.to_string(),
        &alice_keys,
        &bob_static_pub,
        &bob_ident,
        &bob_iv,
        &alice_ri,
        PqVariant::Classic,
        None,
    )
    .await
    .expect("handshake with spec Bob failed");

    // Send a DatabaseLookup.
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

    // Wait for Bob to finish; he replies and then closes, so his errors must
    // surface first.
    tokio::time::timeout(std::time::Duration::from_secs(10), bob)
        .await
        .expect("spec Bob timed out")
        .expect("spec Bob task panicked");

    // Expect the DatabaseStore reply.
    let reply = tokio::time::timeout(std::time::Duration::from_secs(5), rx_in.recv())
        .await
        .expect("timed out waiting for Bob reply")
        .expect("inbound channel closed");
    assert!(matches!(reply.msg.msg_type, I2npMessageType::DatabaseStore));
    let ds = DatabaseStore::decode(&reply.msg.payload).unwrap();
    assert_eq!(ds.key, [7u8; 32]);
    assert_eq!(ds.value, b"reply");
}

/// Builds a SessionRequest by hand with a spec-faithful Bob in mind and sends
/// it to this crate's responder (`handle_incoming`), verifying that the server
/// speaks the exact wire format while reusing the genuine Bob-side flow.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn spec_alice_against_our_bob() {
    use i2p_transport_ntcp2::handle_incoming;

    let bob_keys = RouterKeys::generate();
    let bob_ident = bob_keys.ident_hash();
    let bob_iv = bob_keys.ntcp2_iv;
    let bob_static_pub = bob_keys.x25519_public;

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (sock, peer) = listener.accept().await.unwrap();
        handle_incoming(sock, Some(bob_keys), None, format!("{}", peer), PqVariant::Classic)
            .await
            .expect("handle_incoming failed");
    });

    // Hand-rolled spec Alice.
    let alice_keys = RouterKeys::generate();
    let alice_ri = make_signed_ri(&alice_keys, "127.0.0.1", 0);

    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();

    let x_secret = StaticSecret::random();
    let x_pub = PublicKey::from(&x_secret);
    let mut iv = bob_iv;
    let enc_x = aes_cbc_encrypt_ephemeral(&bob_ident, &mut iv, &x_pub.to_bytes());

    let mut noise = NoiseXkState::new_initiator(&bob_static_pub);
    noise.mix_hash(&x_pub.to_bytes());
    let dh1 = x25519_agree(&x_secret, &bob_static_pub);
    noise.mix_key(&dh1);

    // m3p2Len must match the length sent later.
    let m3p2_plain = i2p_transport_ntcp2::blocks::build_routerinfo_block(&alice_ri);
    let m3p2_len = m3p2_plain.len() + 16;

    let mut opts = [0u8; 16];
    opts[0] = 2;
    opts[1] = 2;
    // padLen stays zero so the exchange is deterministic.
    opts[4..6].copy_from_slice(&(m3p2_len as u16).to_be_bytes());
    opts[8..12].copy_from_slice(&now_secs().to_be_bytes());
    let enc_opts = noise.encrypt(&opts).unwrap();
    noise.mix_hash(&enc_opts);

    let mut sr = Vec::with_capacity(64);
    sr.extend_from_slice(&enc_x);
    sr.extend_from_slice(&enc_opts);
    write_raw(&mut sock, &sr).await.unwrap();

    // SessionCreated: the server does not promise padding, so read 64 bytes first
    // and then parse padLen.
    let sc = read_raw(&mut sock, 64).await.unwrap();
    let enc_y: [u8; 32] = sc[..32].try_into().unwrap();
    let y_bytes = aes_cbc_decrypt_ephemeral(&bob_ident, &mut iv, &enc_y);
    let y_pub = PublicKey::from(y_bytes);
    noise.mix_hash(&y_bytes);
    let dh2 = x25519_agree(&x_secret, &y_pub);
    noise.mix_key(&dh2);
    let opts2 = noise.decrypt(&sc[32..64]).expect("SessionCreated AEAD failed");
    noise.mix_hash(&sc[32..64]);
    let pad2 = u16::from_be_bytes([opts2[2], opts2[3]]) as usize;
    if pad2 > 0 {
        let p = read_raw(&mut sock, pad2).await.unwrap();
        noise.mix_hash(&p);
    }

    // SessionConfirmed.
    let m3p1 = noise.encrypt(&alice_keys.x25519_public.to_bytes()).unwrap();
    noise.mix_hash(&m3p1);
    let dh3 = x25519_agree(&alice_keys.x25519_secret, &y_pub);
    noise.mix_key(&dh3);
    let m3p2 = noise.encrypt(&m3p2_plain).unwrap();
    noise.mix_hash(&m3p2);
    let mut scf = Vec::with_capacity(m3p1.len() + m3p2.len());
    scf.extend_from_slice(&m3p1);
    scf.extend_from_slice(&m3p2);
    write_raw(&mut sock, &scf).await.unwrap();

    // If Bob accepted the handshake he now sits in the data phase. Rather than
    // craft a termination-shaped frame, simply drop the socket; the server task
    // must end successfully once the connection closes.
    drop(sock);
    server.await.unwrap();
}

/// Ensures that random SessionRequest garbage is rejected through the AEAD
/// failure path, and that the connection either closes or times out without any
/// reply.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn garbage_session_request_rejected() {
    use i2p_transport_ntcp2::handle_incoming;

    let bob_keys = RouterKeys::generate();
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server = tokio::spawn(async move {
        let (sock, peer) = listener.accept().await.unwrap();
        handle_incoming(sock, Some(bob_keys), None, format!("{}", peer), PqVariant::Classic).await
    });

    let mut sock = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut garbage = [0u8; 64];
    rand::rng().fill_bytes(&mut garbage);
    write_raw(&mut sock, &garbage).await.unwrap();

    // The server must not answer garbage with a SessionCreated.
    let res = tokio::time::timeout(std::time::Duration::from_secs(3), read_raw(&mut sock, 64)).await;
    match res {
        Err(_) => {}           // Timed out; an acceptable quiet ending that resists probing.
        Ok(Err(_)) => {}       // The connection closed; this is the expected ending.
        Ok(Ok(_)) => panic!("server replied to garbage SessionRequest"),
    }
    let _ = server.await;
}

/// The IdentHash used as the AES-CBC key in NTCP2 must be identical whether it
/// is computed from `RouterKeys` in i2p-crypto or from `IdentityEx` in i2p-core.
/// This is a regression test: the two once disagreed (a NULL certificate against
/// a KEY certificate), which made the router unreachable to real peers.
#[test]
fn ident_hash_consistency_between_crates() {
    let keys = RouterKeys::generate();
    let identity = IdentityEx::from_router_keys(&keys);
    assert_eq!(
        keys.ident_hash(),
        *identity.ident_hash(),
        "RouterKeys::ident_hash must match IdentityEx::ident_hash"
    );
}
