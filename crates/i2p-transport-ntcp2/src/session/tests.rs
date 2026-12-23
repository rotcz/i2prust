use super::*;
use crate::frame::write_frame_obfs;
use i2p_crypto::keys::RouterKeys;

/// Consecutive frames share one assembly buffer, yet the reused length slot and the
/// per-frame sequence and mask stream still put well-formed frames on the wire,
/// each decoding under the peer's key and mask and in the order sent.
#[tokio::test]
async fn buffered_frames_reuse_one_buffer_and_roundtrip() {
    use chacha20poly1305::aead::{AeadInOut, KeyInit};
    use chacha20poly1305::ChaCha20Poly1305;

    let cipher = ChaCha20Poly1305::new_from_slice(&[3u8; 32]).unwrap();
    let sipkeys = [4u8; 32];
    let mut send_mask = SipLenMask::from_sipkeys(&sipkeys);
    let mut seq = 0u64;
    let mut padding = blocks::PaddingSizes::new();
    let mut buf =
        Vec::with_capacity(FRAME_LEN_SLOT + blocks::MAX_UNENCRYPTED_FRAME + AEAD_TAG_BYTES);
    buf.extend_from_slice(&[0u8; FRAME_LEN_SLOT]);
    let mut wire = Vec::new();

    for ts in [1u32, 2] {
        let block = blocks::build_datetime_block(ts);
        let room = blocks::MAX_UNENCRYPTED_FRAME - block.len();
        buf.extend_from_slice(&block);
        send_buffered_frame(
            &mut wire,
            &cipher,
            &mut seq,
            &mut send_mask,
            &mut buf,
            &mut padding,
            room,
        )
        .await
        .unwrap();
        assert_eq!(
            buf.len(),
            FRAME_LEN_SLOT,
            "the buffer must be reset to the length slot for the next frame"
        );
    }

    let mut recv_mask = SipLenMask::from_sipkeys(&sipkeys);
    let mut rd: &[u8] = &wire;
    for (i, ts) in [1u32, 2].into_iter().enumerate() {
        let mut frame = read_frame_obfs(&mut rd, &mut recv_mask).await.unwrap();
        let split = frame.len() - AEAD_TAG_BYTES;
        let (plain, tag_slice) = frame.split_at_mut(split);
        let tag: [u8; 16] = tag_slice.try_into().unwrap();
        cipher
            .decrypt_inout_detached(
                (&make_data_nonce(i as u64)).into(),
                b"",
                plain.into(),
                (&tag).into(),
            )
            .expect("frame must decrypt with the peer key and nonce");
        let (parsed, err) = blocks::parse_blocks_lenient(plain);
        assert!(err.is_none());
        assert!(
            matches!(parsed.first(), Some(Block::DateTime(got)) if *got == ts),
            "frame {i} decoded as {parsed:?}"
        );
    }
    assert!(rd.is_empty(), "no trailing bytes on the wire");
    assert_eq!(seq, 2, "one sequence number per frame");
}

/// The session buffer begins at [`SEND_BUF_INITIAL_CAPACITY`], grows on demand for
/// a large frame, and is released back to [`SEND_BUF_SHRINK_LIMIT`] afterwards,
/// while the frame itself still round-trips byte for byte.
#[tokio::test]
async fn large_frame_grows_then_shrinks_the_session_buffer() {
    use chacha20poly1305::aead::{AeadInOut, KeyInit};
    use chacha20poly1305::ChaCha20Poly1305;

    let cipher = ChaCha20Poly1305::new_from_slice(&[9u8; 32]).unwrap();
    let sipkeys = [10u8; 32];
    let mut send_mask = SipLenMask::from_sipkeys(&sipkeys);
    let mut seq = 0u64;
    let mut padding = blocks::PaddingSizes::new();
    let mut buf = Vec::with_capacity(SEND_BUF_INITIAL_CAPACITY);
    buf.extend_from_slice(&[0u8; FRAME_LEN_SLOT]);
    let mut wire = Vec::new();

    // One 40 KiB payload lies above both the initial capacity and the shrink limit,
    // so the buffer must grow for its frame and shrink once more afterwards.
    let payload = vec![0x5Au8; 40_000];
    let room = blocks::MAX_UNENCRYPTED_FRAME - payload.len();
    buf.extend_from_slice(&payload);
    send_buffered_frame(
        &mut wire,
        &cipher,
        &mut seq,
        &mut send_mask,
        &mut buf,
        &mut padding,
        room,
    )
    .await
    .unwrap();

    assert_eq!(buf.len(), FRAME_LEN_SLOT, "buffer reset for the next frame");
    assert!(
        buf.capacity() <= SEND_BUF_SHRINK_LIMIT,
        "a large frame must not pin the 64 KiB allocation: capacity {}",
        buf.capacity()
    );

    let mut recv_mask = SipLenMask::from_sipkeys(&sipkeys);
    let mut rd: &[u8] = &wire;
    let mut frame = read_frame_obfs(&mut rd, &mut recv_mask).await.unwrap();
    let split = frame.len() - AEAD_TAG_BYTES;
    let (plain, tag_slice) = frame.split_at_mut(split);
    let tag: [u8; 16] = tag_slice.try_into().unwrap();
    cipher
        .decrypt_inout_detached(
            (&make_data_nonce(0)).into(),
            b"",
            plain.into(),
            (&tag).into(),
        )
        .expect("the large frame must decrypt with the peer key");
    assert_eq!(&plain[..payload.len()], &payload[..]);
    assert!(rd.is_empty(), "no trailing bytes on the wire");
}

/// Encrypts one data-phase frame in the same manner as `send_buffered_frame`:
/// blocks first, then the AEAD under `seq`, then the tag, all with the server's
/// receive key.
fn seal_data_frame(recv_key: &[u8; 32], block: &[u8], seq: u64) -> Vec<u8> {
    use chacha20poly1305::aead::{AeadInOut, KeyInit};
    use chacha20poly1305::ChaCha20Poly1305;

    let cipher = ChaCha20Poly1305::new_from_slice(recv_key).unwrap();
    let mut frame = block.to_vec();
    let tag = cipher
        .encrypt_inout_detached((&make_data_nonce(seq)).into(), b"", frame.as_mut_slice().into())
        .unwrap();
    frame.extend_from_slice(&tag);
    frame
}

/// A data-phase frame shorter than the AEAD tag is a framing failure in the
/// protocol's terms and must be counted as one.
#[tokio::test]
async fn short_data_frame_is_counted_as_framing_error() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sipkeys = [0x7Au8; 32];
    let send_key = [0x11u8; 32];
    let recv_key = [0x22u8; 32];

    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut send_mask = SipLenMask::from_sipkeys(&sipkeys);
        let recv_mask = SipLenMask::from_sipkeys(&sipkeys);
        let (_tx, mut rx) = mpsc::channel::<I2npOutbound>(1);
        let backlog = SessionBacklog::new();
        run_session_io(
            stream,
            &send_key,
            &recv_key,
            &mut send_mask,
            recv_mask,
            &mut rx,
            None,
            None,
            None,
            false,
            &backlog,
        )
        .await
    });

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut mask = SipLenMask::from_sipkeys(&sipkeys);
    let before = NTCP2_FRAMING_ERRORS.load(Ordering::Relaxed);
    // Five bytes fall below the 16-byte Poly1305 tag.
    write_frame_obfs(&mut client, &[0u8; 5], &mut mask)
        .await
        .unwrap();

    let err = server
        .await
        .unwrap()
        .expect_err("a frame below the AEAD tag size must kill the session");
    assert!(format!("{err}").contains("too short"), "{err}");
    assert!(
        NTCP2_FRAMING_ERRORS.load(Ordering::Relaxed) > before,
        "the short frame must be counted as a framing error"
    );
}

/// An inbound I2NP block whose expiration has already passed is dropped before it
/// can reach the router, counted as dropped and never forwarded.
#[tokio::test]
async fn expired_inbound_i2np_is_counted_dropped() {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let sipkeys = [0x3Cu8; 32];
    let send_key = [0x44u8; 32];
    let recv_key = [0x55u8; 32];

    let (inbound_tx, mut inbound_rx) = mpsc::channel::<InboundI2np>(4);
    let server = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut send_mask = SipLenMask::from_sipkeys(&sipkeys);
        let recv_mask = SipLenMask::from_sipkeys(&sipkeys);
        let (_tx, mut rx) = mpsc::channel::<I2npOutbound>(1);
        let backlog = SessionBacklog::new();
        run_session_io(
            stream,
            &send_key,
            &recv_key,
            &mut send_mask,
            recv_mask,
            &mut rx,
            Some(InboundSender::Raw(inbound_tx)),
            None,
            None,
            false,
            &backlog,
        )
        .await
    });

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();
    let mut mask = SipLenMask::from_sipkeys(&sipkeys);
    let before = NTCP2_INBOUND_DROPPED.load(Ordering::Relaxed);
    let msg = I2npMessage {
        msg_type: i2p_i2np::msg::I2npMessageType::DeliveryStatus,
        payload: vec![0u8; 4],
    };
    // The expiration lies one second after the epoch, already in the past.
    let block = blocks::build_i2np_block(&msg, 7, 1);
    let frame = seal_data_frame(&recv_key, &block, 0);
    write_frame_obfs(&mut client, &frame, &mut mask)
        .await
        .unwrap();
    // End of file ends the session as soon as that frame has been processed.
    drop(client);

    server
        .await
        .unwrap()
        .expect("a clean close after the frame ends the session");
    assert!(
        NTCP2_INBOUND_DROPPED.load(Ordering::Relaxed) > before,
        "the expired message must be counted as an inbound drop"
    );
    assert!(
        inbound_rx.try_recv().is_err(),
        "an expired message must never reach the router"
    );
}

/// A responder handshake that never reaches the data phase is counted. Garbage `X`
/// together with garbage options makes the AEAD check fail.
#[tokio::test]
async fn failed_responder_handshake_is_counted() {
    use tokio::io::AsyncWriteExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let writer = tokio::spawn(async move {
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut junk = [0u8; 64];
        rand::RngExt::fill(&mut rand::rng(), &mut junk);
        // Keep the hybrid marker clear so the request reaches the classic options
        // check instead of the PQ-disabled rejection.
        junk[31] &= 0x7f;
        c.write_all(&junk).await.unwrap();
        c
    });

    let (stream, _) = listener.accept().await.unwrap();
    let before = NTCP2_HANDSHAKE_ERRORS.load(Ordering::Relaxed);
    let err = handle_incoming(stream, None, None, "peer".to_string(), PqVariant::Classic)
        .await
        .expect_err("garbage must not establish a session");
    assert!(!format!("{err}").is_empty());
    assert!(
        NTCP2_HANDSHAKE_ERRORS.load(Ordering::Relaxed) > before,
        "a failed handshake must be counted"
    );
    drop(writer.await.unwrap());
}

/// The `X` replay cache accepts a fresh block once and reports an exact repeat
/// thereafter.
#[test]
fn x_replay_cache_detects_repeat() {
    let mut x = [0u8; 32];
    rand::RngExt::fill(&mut rand::rng(), &mut x);
    assert!(!x_seen_before(&x), "first sighting is not a replay");
    assert!(x_seen_before(&x), "the same X must be recognised");
    let mut other = x;
    other[0] ^= 0xff;
    assert!(!x_seen_before(&other), "a different X is not a replay");
}

/// Builds Alice's hybrid `e1` token for one ML-KEM variant exactly as
/// `alice_handshake` sends it: the Noise state under the variant protocol name,
/// MixHash(X), MixKey(DH), and EncryptAndHash of the encapsulation key.
fn alice_e1_for(
    variant: PqVariant,
    bob_static_pub: &x25519::PublicKey,
    x_bytes: &[u8; 32],
    dh1: &[u8; 32],
) -> Vec<u8> {
    let ek: Vec<u8> = match variant {
        PqVariant::K512 => i2p_crypto::pqc::MlKem512Ephemeral::generate()
            .unwrap()
            .ek()
            .to_vec(),
        PqVariant::K1024 => i2p_crypto::pqc::MlKem1024Ephemeral::generate()
            .unwrap()
            .ek()
            .to_vec(),
        _ => i2p_crypto::pqc::MlKem768Ephemeral::generate()
            .unwrap()
            .ek()
            .to_vec(),
    };
    let mut st = NoiseXkState::new_with_protocol(bob_static_pub, variant.protocol_name());
    st.mix_hash(x_bytes);
    st.mix_key(dh1);
    st.encrypt(&ek).unwrap()
}

/// The responder detects the peer's ML-KEM size from the `e1` AEAD tag, so every
/// member of the advertised `pq` family must be accepted, not merely the size
/// this router happens to be configured with (live77: peers chose another size
/// and the read stalled until the 10 s timeout).
#[tokio::test]
async fn hybrid_e1_variant_is_detected_from_the_tag() {
    use tokio::io::AsyncWriteExt;

    let bob_keys = RouterKeys::generate();
    let bob_pub = bob_keys.x25519_public;
    let x_bytes = [0x11u8; 32];
    let dh1 = [0x22u8; 32];

    for expected in [PqVariant::K512, PqVariant::K768, PqVariant::K1024] {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let token = alice_e1_for(expected, &bob_pub, &x_bytes, &dh1);
        assert_eq!(token.len(), expected.ek_size() + 16);
        let writer = tokio::spawn(async move {
            let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
            c.write_all(&token).await.unwrap();
            // Keep the socket open until the reader has finished.
            c
        });

        let (mut server, _) = listener.accept().await.unwrap();
        let outcome = read_e1_adaptive(&mut server, &bob_pub, &x_bytes, &dh1)
            .await
            .expect("every family member must be accepted");
        let E1Outcome::Hybrid {
            variant: detected,
            ek,
            ..
        } = outcome
        else {
            panic!("an ML-KEM ciphertext must not be taken for a classic options block");
        };
        assert_eq!(detected, expected);
        assert_eq!(ek.len(), expected.ek_size());
        drop(writer.await.unwrap());
    }
}

/// A peer that marks X as hybrid and then never sends `e1` must not hold the
/// responder for the full 10 s handshake deadline: the `e1` stage keeps its own
/// 3 s budget (live80: 181 such peers in 2.5 minutes, about 50 % of all hybrid
/// attempts).
#[tokio::test]
async fn hybrid_e1_stall_is_bounded_by_its_own_deadline() {
    let bob_keys = RouterKeys::generate();
    let bob_pub = bob_keys.x25519_public;
    let x_bytes = [0x55u8; 32];
    let dh1 = [0x66u8; 32];

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    // The peer connects and then sends nothing beyond X, which the caller in the
    // real flow has already consumed.
    let writer = tokio::spawn(async move {
        let c = tokio::net::TcpStream::connect(addr).await.unwrap();
        c
    });

    let (mut server, _) = listener.accept().await.unwrap();
    let started = Instant::now();
    let err = match read_e1_adaptive(&mut server, &bob_pub, &x_bytes, &dh1).await {
        Ok(_) => panic!("a stalled peer must not be accepted"),
        Err(e) => e,
    };
    let elapsed = started.elapsed();
    let msg = format!("{err}");
    assert!(msg.contains("hybrid e1 idle timeout"), "{msg}");
    // The message proves that the inactivity path fired; the wall-clock bound is
    // deliberately loose, because timers run late when the whole workspace suite
    // runs in parallel on a loaded machine.
    assert!(
        elapsed < Duration::from_secs(5),
        "the stall must be bounded: {elapsed:?}"
    );
    drop(writer.await.unwrap());
}

/// The live class that was measured: a peer sends 32 to 95 bytes after `X`,
/// bytes that do not form a classic options block (the tag fails) and fall far
/// short of any ML-KEM ciphertext, and then goes silent. It must be dropped after
/// the inactivity window rather than held for the full 3 s token budget.
#[tokio::test]
async fn hybrid_e1_partial_burst_then_silence_is_dropped_after_the_idle_window() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Transport,
    );
    use tokio::io::AsyncWriteExt;

    let bob_keys = RouterKeys::generate();
    let bob_pub = bob_keys.x25519_public;
    let x_bytes = [0x99u8; 32];
    let dh1 = [0xAAu8; 32];

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let writer = tokio::spawn(async move {
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        c.write_all(&[0x5Au8; 40]).await.unwrap();
        c // Keep the socket open and say nothing further.
    });

    let before = NTCP2_HYBRID_NO_HYPOTHESIS.load(Ordering::Relaxed);
    let (mut server, _) = listener.accept().await.unwrap();
    let started = Instant::now();
    let err = match read_e1_adaptive(&mut server, &bob_pub, &x_bytes, &dh1).await {
        Ok(_) => panic!("40 random bytes must not be accepted"),
        Err(e) => e,
    };
    let elapsed = started.elapsed();
    let msg = format!("{err}");
    assert!(msg.contains("hybrid e1 idle timeout"), "{msg}");
    assert!(
        msg.contains("40 of 816"),
        "the peer's byte count must be reported: {msg}"
    );
    assert!(
        elapsed < Duration::from_secs(5),
        "a stalled burst must stay bounded: {elapsed:?}"
    );
    assert!(
        NTCP2_HYBRID_NO_HYPOTHESIS.load(Ordering::Relaxed) > before,
        "the unresolved class must be counted"
    );
    drop(writer.await.unwrap());
}

/// A peer that marks `X` as hybrid and then sends a **classic** options block,
/// but only after the caller's 700 ms probe window has closed: this is the live
/// class the probe misses (`hybrid e1 read timeout (got 32-95 of 816 bytes)`).
/// The bytes are data, not a timing signal, so the reader must verify them as a
/// classic options block and hand the caller the payload; the counter
/// `NTCP2_CLASSIC_AFTER_MARKER` records that the rescue happened.
#[tokio::test]
async fn late_classic_options_after_hybrid_marker_are_accepted() {
    let _diag = i2p_metrics::diag::test_support::DiagScopeGuard::enable_group(
        i2p_metrics::DiagGroup::Transport,
    );
    use tokio::io::AsyncWriteExt;

    let bob_keys = RouterKeys::generate();
    let bob_pub = bob_keys.x25519_public;
    let x_bytes = [0x77u8; 32];
    let dh1 = [0x88u8; 32];

    // A classic options block: XK at n = 0, 16 bytes of plaintext plus a 16-byte
    // tag, followed by 8 bytes of padding sent in the same burst.
    let mut classic = NoiseXkState::new_responder(&bob_pub);
    classic.mix_hash(&x_bytes);
    classic.mix_key(&dh1);
    let mut plain = [0u8; 16];
    plain[0] = 2; // The network identifier, 2 for the public network.
    plain[1] = 2; // The NTCP2 protocol version.
    let options = classic.encrypt(&plain).unwrap();

    let mut burst = options.clone();
    burst.extend_from_slice(&[0xABu8; 8]); // Filler bytes standing in for the padding.

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let writer = tokio::spawn(async move {
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        // Deliberately not on the first read: the classification must not depend on
        // when the bytes arrive, since the caller's probe window is 700 ms and the
        // reader's inactivity window is 1 s.
        tokio::time::sleep(Duration::from_millis(300)).await;
        c.write_all(&burst).await.unwrap();
        c
    });

    let before = NTCP2_CLASSIC_AFTER_MARKER.load(Ordering::Relaxed);
    let (mut server, _) = listener.accept().await.unwrap();
    let outcome = read_e1_adaptive(&mut server, &bob_pub, &x_bytes, &dh1)
        .await
        .expect("a classic options block must be recognised whenever it arrives");
    let E1Outcome::Classic {
        options: got,
        padding_pre,
        ..
    } = outcome
    else {
        panic!("a classic options block must not be parsed as ML-KEM");
    };
    assert_eq!(got[0], 2);
    assert_eq!(got[1], 2);
    assert_eq!(padding_pre.len(), 8, "same-burst padding must be kept");
    assert!(
        NTCP2_CLASSIC_AFTER_MARKER.load(Ordering::Relaxed) > before,
        "the rescue must be counted"
    );
    drop(writer.await.unwrap());
}

/// A peer that sets the hybrid marker in `X` but then sends a *classic* request
/// must still be able to establish (live84: every stalled "hybrid" peer sent 32
/// to 95 bytes after X, that is, a classic 32-byte options block with padding).
/// Bob must answer with `SessionCreated` instead of waiting for an `e1` that will
/// never come.
#[tokio::test]
async fn hybrid_marker_with_classic_request_is_accepted() {
    use tokio::io::AsyncWriteExt;

    let bob_keys = RouterKeys::generate();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let bob = {
        let keys = bob_keys.clone();
        tokio::spawn(async move {
            let (sock, peer) = listener.accept().await.unwrap();
            let _ = handle_incoming(sock, Some(keys), None, format!("{peer}"), PqVariant::K768)
                .await;
        })
    };

    let mut client = tokio::net::TcpStream::connect(addr).await.unwrap();

    // A classic SessionRequest X with the hybrid marker set, a defect seen from
    // real peers.
    let x_secret = x25519::StaticSecret::random();
    let mut x_plain = x25519::PublicKey::from(&x_secret).to_bytes();
    x_plain[31] |= 0x80;
    let mut iv = bob_keys.ntcp2_iv;
    let enc_x = aes_cbc_encrypt_ephemeral(&bob_keys.ident_hash(), &mut iv, &x_plain);

    // Alice's classic Noise state (XK) runs over the *unmarked* X.
    let mut unmarked = x_plain;
    unmarked[31] &= 0x7f;
    let mut st = NoiseXkState::new_initiator(&bob_keys.x25519_public);
    st.mix_hash(&unmarked);
    st.mix_key(&x25519_agree(&x_secret, &bob_keys.x25519_public));

    let mut options = [0u8; 16];
    options[0] = I2P_NET_ID; // The network identifier.
    options[1] = NTCP2_VERSION; // The NTCP2 protocol version.
    options[4..6].copy_from_slice(&16u16.to_be_bytes()); // The advertised m3p2 length.
    let enc_options = st.encrypt(&options).unwrap();

    client.write_all(&enc_x).await.unwrap();
    client.write_all(&enc_options).await.unwrap();

    // Bob must answer with SessionCreated: encrypted Y (32 bytes) plus options
    // (32 bytes).
    let mut m2 = [0u8; 64];
    tokio::time::timeout(
        Duration::from_secs(5),
        tokio::io::AsyncReadExt::read_exact(&mut client, &mut m2),
    )
    .await
    .expect("Bob must answer a marker-but-classic request")
    .expect("SessionCreated read");
    bob.abort();
}

/// Bytes that authenticate under no variant must fail quickly, with a diagnostic
/// naming every variant that was tried, rather than being misread as a valid
/// token.
#[tokio::test]
async fn hybrid_e1_garbage_is_rejected() {
    use tokio::io::AsyncWriteExt;

    let bob_keys = RouterKeys::generate();
    let bob_pub = bob_keys.x25519_public;
    let x_bytes = [0x33u8; 32];
    let dh1 = [0x44u8; 32];

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let writer = tokio::spawn(async move {
        let mut c = tokio::net::TcpStream::connect(addr).await.unwrap();
        // The burst is as large as the largest variant requires, and no byte of it is
        // valid.
        c.write_all(&vec![0xA5u8; PqVariant::K1024.ek_size() + 16])
            .await
            .unwrap();
        c
    });

    let (mut server, _) = listener.accept().await.unwrap();
    // `NoiseXkState` does not implement `Debug`, so match on the result instead of
    // calling `expect_err`.
    let err = match read_e1_adaptive(&mut server, &bob_pub, &x_bytes, &dh1).await {
        Ok(_) => panic!("garbage must not be accepted as any variant"),
        Err(e) => e,
    };
    let msg = format!("{err}");
    assert!(msg.contains("every ML-KEM variant"), "{msg}");
    assert!(
        msg.contains("1584"),
        "diagnostic must report the bytes read: {msg}"
    );
    drop(writer.await.unwrap());
}

#[test]
fn test_make_data_nonce() {
    let nonce0 = make_data_nonce(0);
    assert_eq!(nonce0, [0u8; 12]);

    let nonce1 = make_data_nonce(1);
    let mut expected = [0u8; 12];
    expected[4] = 1;
    assert_eq!(nonce1, expected);

    let nonce_big = make_data_nonce(0xDEADBEEF);
    assert_eq!(nonce_big[4..], 0xDEADBEEFu64.to_le_bytes());
}

/// Builds a minimal RouterInfo carrying NTCP2 addresses with the given host and
/// port pairs.
fn ri_with_ntcp2_addrs(addrs: &[(Option<&str>, Option<&str>)]) -> RouterInfo {
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&[1u8; 32], &[2u8; 32]);
    let addresses = addrs
        .iter()
        .map(|(host, port)| {
            let mut options = std::collections::HashMap::new();
            if let Some(h) = host {
                options.insert("host".to_string(), h.to_string());
            }
            if let Some(p) = port {
                options.insert("port".to_string(), p.to_string());
            }
            i2p_core::router_info::Address {
                cost: 0,
                date: 0,
                transport: i2p_core::router_info::Transport::NTCP2,
                options,
            }
        })
        .collect();
    RouterInfo {
        identity,
        timestamp: 0,
        addresses,
        properties: std::collections::HashMap::new(),
        signature: Vec::new(),
        raw_canonical: None,
    }
}

/// Builds a minimal RouterInfo carrying one NTCP2 address.
fn ri_with_ntcp2(host: Option<&str>, port: Option<&str>) -> RouterInfo {
    ri_with_ntcp2_addrs(&[(host, port)])
}

/// The host-mismatch gate follows the reference rule: only addresses with both
/// `host` and `port` published, and of the same IP family as the endpoint,
/// count; a differing host is a mismatch, and every other case is ignored.
#[test]
fn host_mismatch_detects_published_mismatch() {
    let ip1: std::net::IpAddr = "1.2.3.4".parse().unwrap();
    let ip2: std::net::IpAddr = "5.6.7.8".parse().unwrap();
    // A published host matching the endpoint produces no mismatch.
    assert_eq!(
        ntcp2_host_mismatch(&ri_with_ntcp2(Some("1.2.3.4"), Some("1234")), ip1),
        None
    );
    // A published host differing from the endpoint is flagged.
    assert_eq!(
        ntcp2_host_mismatch(&ri_with_ntcp2(Some("1.2.3.4"), Some("1234")), ip2),
        Some(ip1)
    );
    // Unpublished addresses (no port) and host-less addresses are never flagged.
    assert_eq!(
        ntcp2_host_mismatch(&ri_with_ntcp2(Some("1.2.3.4"), None), ip2),
        None
    );
    assert_eq!(
        ntcp2_host_mismatch(&ri_with_ntcp2(None, Some("1234")), ip2),
        None
    );
    // A different IP family is ignored: the published address is IPv6 and the
    // endpoint is IPv4.
    assert_eq!(
        ntcp2_host_mismatch(&ri_with_ntcp2(Some("2001:db8::1"), Some("1234")), ip2),
        None
    );
    // v4-mapped IPv6 endpoints, as dual-stack listeners report them, count as IPv4:
    // with a dual-address RouterInfo the mapped endpoint must be compared against
    // the published v4 host and not the v6 one (live9: an inbound dual-stack peer
    // was rejected before this).
    let mapped: std::net::IpAddr = "::ffff:1.2.3.4".parse().unwrap();
    let dual = ri_with_ntcp2_addrs(&[
        (Some("2001:db8::1"), Some("1234")),
        (Some("1.2.3.4"), Some("1234")),
    ]);
    assert_eq!(ntcp2_host_mismatch(&dual, mapped), None);

    // IPv6 compares only the /64 prefix, following the reference rule: a temporary
    // (privacy) interface identifier is not a mismatch.
    let v6_peer: std::net::IpAddr = "2001:db8:1:2:aaaa:bbbb:cccc:dddd".parse().unwrap();
    let v6_other: std::net::IpAddr = "2001:db8:9:9::1".parse().unwrap();
    assert_eq!(
        ntcp2_host_mismatch(
            &ri_with_ntcp2(Some("2001:db8:1:2::1"), Some("1234")),
            v6_peer
        ),
        None
    );
    assert_eq!(
        ntcp2_host_mismatch(
            &ri_with_ntcp2(Some("2001:db8:1:2::1"), Some("1234")),
            v6_other
        ),
        Some("2001:db8:1:2::1".parse().unwrap())
    );
}

#[tokio::test]
async fn test_session_task_bad_addr() {
    let keys = RouterKeys::generate();
    let responder_pub = keys.x25519_public;
    let ident_hash = [0u8; 32];
    let iv = [0u8; 16];
    let (_tx, mut rx) = mpsc::channel::<I2npOutbound>(64);

    let result = session_task(
        "127.0.0.1:1",
        &keys,
        &responder_pub,
        &ident_hash,
        &iv,
        b"fake-ri",
        PqVariant::Classic,
        &mut rx,
        None,
    )
    .await;
    assert!(result.is_err());
}

/// A frame write that remains pending past the stall threshold makes the session
/// report itself backlogged; completing the write, including through the guard's
/// drop, clears that report.
#[test]
fn session_backlog_reports_a_stalled_write_and_clears() {
    let backlog = SessionBacklog::new();
    assert!(!backlog.is_backlogged());
    let now = SessionBacklog::backlog_now_ms();
    backlog.mark_write_started_at(now);
    assert!(
        !backlog.is_backlogged_at(now + NTCP2_BACKLOG_WRITE_MS - 1),
        "a short write is not a stall"
    );
    assert!(
        backlog.is_backlogged_at(now + NTCP2_BACKLOG_WRITE_MS),
        "a write pending for the threshold is a backlog"
    );
    backlog.end_write();
    assert!(!backlog.is_backlogged());
    assert!(!backlog.is_backlogged_at(now + NTCP2_BACKLOG_WRITE_MS * 2));

    {
        let _guard = BacklogWriteGuard::new(&backlog);
        assert!(
            backlog.write_started_ms.load(Ordering::Relaxed) != 0,
            "the guard marks the write in progress"
        );
    }
    assert!(
        backlog.write_started_ms.load(Ordering::Relaxed) == 0,
        "dropping the guard clears the stall mark"
    );
}

#[test]
fn session_backlog_keepalive_request_consumes_once() {
    let backlog = SessionBacklog::new();
    assert!(!backlog.take_keepalive_requested());
    backlog.request_keepalive();
    assert!(backlog.take_keepalive_requested());
    assert!(
        !backlog.take_keepalive_requested(),
        "keepalive request must be consumed once"
    );
}

/// Dropping the last outbound sender closes `run_session_io` immediately and
/// transmits a clean `Termination(reason = 2)` frame to the remote side instead
/// of leaving a zombie TCP socket open until the 120 s idle timeout.
#[tokio::test]
async fn dropping_session_sender_closes_ntcp2_io_and_sends_termination() {
    use chacha20poly1305::aead::{Aead, KeyInit};
    use chacha20poly1305::ChaCha20Poly1305;
    use tokio::io::AsyncReadExt;

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let client_stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    let (mut server_stream, _) = listener.accept().await.unwrap();

    let send_key = [0x11u8; 32];
    let recv_key = [0x22u8; 32];
    let mut send_mask = SipLenMask::from_sipkeys(&[0x33u8; 32]);
    let mut server_recv_mask = SipLenMask::from_sipkeys(&[0x33u8; 32]);
    let recv_mask = SipLenMask::from_sipkeys(&[0x66u8; 32]);
    let (tx, mut rx) = mpsc::channel::<I2npOutbound>(4);
    let backlog = SessionBacklog::new();

    let io_task = tokio::spawn(async move {
        run_session_io(
            client_stream,
            &send_key,
            &recv_key,
            &mut send_mask,
            recv_mask,
            &mut rx,
            None,
            None,
            None,
            true,
            &backlog,
        )
        .await
    });

    // Dropping `tx` simulates `RouterContext::close_ntcp2_session` / route replacement.
    drop(tx);

    let res = tokio::time::timeout(Duration::from_secs(2), io_task)
        .await
        .expect("run_session_io must exit promptly when tx is dropped")
        .expect("task join");
    assert!(res.is_ok());

    // The remote end must have received an encrypted Termination(reason = 2) frame.
    let mut len_bytes = [0u8; 2];
    server_stream.read_exact(&mut len_bytes).await.unwrap();
    let frame_len = (u16::from_be_bytes(len_bytes) ^ server_recv_mask.next_mask()) as usize;
    let mut enc = vec![0u8; frame_len];
    server_stream.read_exact(&mut enc).await.unwrap();
    let cipher = ChaCha20Poly1305::new((&send_key).into());
    let mut nonce = [0u8; 12];
    nonce[4..].copy_from_slice(&0u64.to_le_bytes());
    let plain = cipher.decrypt((&nonce).into(), enc.as_ref()).unwrap();
    let blocks = blocks::parse_blocks(&plain).unwrap();
    assert!(
        blocks
            .iter()
            .any(|b| matches!(b, blocks::Block::Termination { reason: 2, .. })),
        "expected Termination(reason = 2) block on channel drop, got {blocks:?}"
    );
}

/// A fully signed test RouterInfo (Ed25519 over the canonical bytes) with one
/// NTCP2 address. `version == None` omits `router.version`, which the reference
/// reads as version 0; `s == None` omits the address `s` option.
fn signed_test_ri(version: Option<&str>, caps: &str, s: Option<&str>) -> Vec<u8> {
    signed_test_ri_with_netid(version, caps, s, Some("2"))
}

/// [`signed_test_ri`] with an explicit `netId` (`None` omits the property); the
/// admission fixtures need a foreign and a missing id, both signed over the exact
/// bytes.
fn signed_test_ri_with_netid(
    version: Option<&str>,
    caps: &str,
    s: Option<&str>,
    net_id: Option<&str>,
) -> Vec<u8> {
    use i2p_core::router_info::{Address, Transport};

    let keys = RouterKeys::generate();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(
        &[0x42u8; 32],
        &keys.ed25519_verify.to_bytes(),
    );
    let mut options = std::collections::HashMap::new();
    options.insert("v".to_string(), "2".to_string());
    if let Some(s_b64) = s {
        options.insert("s".to_string(), s_b64.to_string());
    }
    let mut properties = std::collections::HashMap::new();
    properties.insert("caps".to_string(), caps.to_string());
    // The admission gate requires the RouterInfo to name this network, so every
    // accepted fixture must carry it.
    if let Some(id) = net_id {
        properties.insert("netId".to_string(), id.to_string());
    }
    if let Some(v) = version {
        properties.insert("router.version".to_string(), v.to_string());
    }
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let mut ri = RouterInfo {
        identity,
        timestamp: now_ms,
        addresses: vec![Address {
            cost: 14,
            date: now_ms,
            transport: Transport::NTCP2,
            options,
        }],
        properties,
        signature: Vec::new(),
        raw_canonical: None,
    };
    let canon = ri.canonical_bytes_without_sig();
    ri.signature = i2p_crypto::sign::sign_bytes(&keys.ed25519_signing, &canon);
    ri.serialize()
}

/// A missing `router.version` is read as version 0, and non-high-bandwidth peers
/// older than 0.9.58 are banned with reason 17; the high-bandwidth exemption
/// still applies.
#[test]
fn session_confirmed_missing_router_version_is_banned() {
    let alice_static = [0xAAu8; 32];
    let s_b64 = i2p_core::i2p_base64::encode(alice_static);
    // Missing version and not high-bandwidth: reason 17, as if the version were 0.
    let err =
        validate_session_confirmed_ri(&signed_test_ri(None, "L", Some(&s_b64)), &alice_static, None)
            .expect_err("missing version must be treated as version 0");
    assert_eq!(err.reason, Some(17));
    // Missing version but high-bandwidth: accepted under the exemption.
    assert!(validate_session_confirmed_ri(
        &signed_test_ri(None, "P", Some(&s_b64)),
        &alice_static,
        None
    )
    .is_ok());
    // An explicit old version and not high-bandwidth: reason 17.
    let err = validate_session_confirmed_ri(
        &signed_test_ri(Some("0.9.20"), "L", Some(&s_b64)),
        &alice_static,
        None,
    )
    .expect_err("old version must be rejected");
    assert_eq!(err.reason, Some(17));
}

/// A RouterInfo without the NTCP2 `s` option fails with S_MISMATCH (16), since
/// the reference treats such addresses as unsupported; the old identity-key
/// fallback is gone. A matching `s` still validates.
#[test]
fn session_confirmed_missing_s_is_s_mismatch() {
    let alice_static = [0xBBu8; 32];
    let s_b64 = i2p_core::i2p_base64::encode(alice_static);
    let err = validate_session_confirmed_ri(&signed_test_ri(None, "P", None), &alice_static, None)
        .expect_err("missing s must be rejected");
    assert_eq!(err.reason, Some(16));
    assert!(!err.ban_ip);
    assert!(validate_session_confirmed_ri(
        &signed_test_ri(None, "P", Some(&s_b64)),
        &alice_static,
        None
    )
    .is_ok());
}

/// SessionConfirmed must carry a RouterInfo for this network. The reference treats
/// a missing `netId` as unreachable and the subsequent admission then fails, which
/// ends the connection; the `DatabaseStore` path already required `netId == 2`.
/// Foreign and missing ids are rejected as message-3 errors (13).
#[test]
fn session_confirmed_rejects_a_foreign_or_missing_netid() {
    let alice_static = [0xEEu8; 32];
    let s_b64 = i2p_core::i2p_base64::encode(alice_static);
    for net_id in [None, Some("0"), Some("1")] {
        let err = validate_session_confirmed_ri(
            &signed_test_ri_with_netid(None, "P", Some(&s_b64), net_id),
            &alice_static,
            None,
        )
        .expect_err("a foreign or missing netId must be rejected");
        assert_eq!(err.reason, Some(13), "netId {net_id:?}");
    }
    assert!(validate_session_confirmed_ri(
        &signed_test_ri_with_netid(None, "P", Some(&s_b64), Some("2")),
        &alice_static,
        None
    )
    .is_ok());
}

/// `s` is compared with the NTCP2 address of the endpoint's IP family. Accepting a
/// match against *any* address allowed a RouterInfo to carry the victim's published
/// address alongside a second NTCP2 address owned by the attacker: the handshake
/// succeeded although the address this peer claimed to be reachable at belonged to
/// someone else.
#[test]
fn session_confirmed_s_must_match_the_address_of_the_peer_family() {
    use i2p_core::router_info::{Address, Transport};

    let attacker_static = [0xBBu8; 32];
    let victim_static = [0xAAu8; 32];
    let keys = RouterKeys::generate();
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(
        &[0x43u8; 32],
        &keys.ed25519_verify.to_bytes(),
    );
    let addr = |host: &str, s: &[u8; 32], now_ms: u64| {
        let mut options = std::collections::HashMap::new();
        options.insert("v".to_string(), "2".to_string());
        options.insert("host".to_string(), host.to_string());
        options.insert("port".to_string(), "1234".to_string());
        options.insert("s".to_string(), i2p_core::i2p_base64::encode(*s));
        Address {
            cost: 3,
            date: now_ms,
            transport: Transport::NTCP2,
            options,
        }
    };
    let now_ms = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let mut properties = std::collections::HashMap::new();
    properties.insert("caps".to_string(), "P".to_string());
    properties.insert("netId".to_string(), "2".to_string());
    properties.insert("router.version".to_string(), "0.9.68".to_string());
    let mut ri = RouterInfo {
        identity,
        timestamp: now_ms,
        addresses: vec![
            // This is the victim's published IPv4 address, which the attacker does not own.
            addr("1.2.3.4", &victim_static, now_ms),
            // Beside it stands the attacker's own IPv6 address.
            addr("2001:db8::1", &attacker_static, now_ms),
        ],
        properties,
        signature: Vec::new(),
        raw_canonical: None,
    };
    let canon = ri.canonical_bytes_without_sig();
    ri.signature = i2p_crypto::sign::sign_bytes(&keys.ed25519_signing, &canon);
    let wire = ri.serialize();

    // A v4 endpoint presenting the attacker's key does not own its family's
    // published address, so it is rejected, and since that address is published the
    // IP is banned.
    let err = validate_session_confirmed_ri(
        &wire,
        &attacker_static,
        Some("10.0.0.9".parse().unwrap()),
    )
    .expect_err("the family address carries another key");
    assert_eq!(err.reason, Some(16));
    assert!(err.ban_ip);

    // Presented from a v6 endpoint, that same key matches the published v6 address.
    assert!(validate_session_confirmed_ri(
        &wire,
        &attacker_static,
        Some("2001:db8:2::9".parse().unwrap())
    )
    .is_ok());
}

/// The SessionConfirmed check returns the sealed RouterInfo, bound to the exact
/// message Alice signed, so the router may store it without repeating the signature
/// check.
#[test]
fn session_confirmed_returns_the_exact_sealed_router_info() {
    let alice_static = [0xCCu8; 32];
    let s_b64 = i2p_core::i2p_base64::encode(alice_static);
    let wire = signed_test_ri(None, "P", Some(&s_b64));
    let sealed = validate_session_confirmed_ri(&wire, &alice_static, None)
        .expect("a valid SessionConfirmed RouterInfo");
    assert_eq!(sealed.wire_bytes(), wire, "seal keeps the received message");
    assert!(
        sealed.get().raw_canonical.is_some(),
        "the received buffer must survive into the seal (no re-encoding)"
    );
    let parsed = RouterInfo::deserialize(&wire).unwrap();
    assert_eq!(
        sealed.get().identity.public_key(),
        parsed.identity.public_key()
    );
    assert_eq!(sealed.get().timestamp, parsed.timestamp);
}

/// A SessionConfirmed whose signature does not cover its bytes is refused during
/// the handshake (reason 15) and never sealed.
#[test]
fn session_confirmed_with_a_changed_signature_is_refused() {
    let alice_static = [0xDDu8; 32];
    let s_b64 = i2p_core::i2p_base64::encode(alice_static);
    let mut wire = signed_test_ri(None, "P", Some(&s_b64));
    let n = wire.len();
    wire[n - 1] ^= 0xFF;
    let err = validate_session_confirmed_ri(&wire, &alice_static, None)
        .expect_err("a changed signature must be refused");
    assert_eq!(err.reason, Some(15));
}

#[test]
fn test_noise_xk_handshake_symmetric() {
    // Verifies that initiator and responder converge on the same keys, following
    // the NTCP2 Noise_XK handshake exactly as `alice_handshake` and
    // `handle_incoming` perform it.
    use i2p_crypto::noise::{
        aes_cbc_decrypt_ephemeral, aes_cbc_encrypt_ephemeral, derive_data_phase_keys,
        x25519_agree, NoiseXkState,
    };
    use x25519_dalek as x25519;

    let alice_keys = RouterKeys::generate();
    let bob_keys = RouterKeys::generate();

    let alice_static = &alice_keys.x25519_secret;
    let alice_static_pub = &alice_keys.x25519_public;
    let bob_static = &bob_keys.x25519_secret;
    let bob_static_pub = &bob_keys.x25519_public;

    // ============================================================
    // SessionRequest: Alice opens the exchange with Bob.
    // ============================================================
    let alice_eph_secret = x25519::StaticSecret::random();
    let alice_eph_pub = x25519::PublicKey::from(&alice_eph_secret);

    let bob_ident = bob_static_pub.to_bytes();
    let mut iv_a = [0u8; 16];
    let encrypted_x =
        aes_cbc_encrypt_ephemeral(&bob_ident, &mut iv_a, &alice_eph_pub.to_bytes());

    let mut alice_noise = NoiseXkState::new_initiator(bob_static_pub);
    alice_noise.mix_hash(&alice_eph_pub.to_bytes());
    let dh1_alice = x25519_agree(&alice_eph_secret, bob_static_pub);
    alice_noise.mix_key(&dh1_alice);

    let options_a = [0u8; 16];
    let encrypted_opts_a = alice_noise.encrypt(&options_a).unwrap();
    alice_noise.mix_hash(&encrypted_opts_a);

    // Bob now receives the SessionRequest and begins his side of the handshake.
    let mut iv_b = [0u8; 16];
    let x_bytes = aes_cbc_decrypt_ephemeral(&bob_ident, &mut iv_b, &encrypted_x);
    let alice_eph_pub_b = x25519::PublicKey::from(x_bytes);

    let mut bob_noise = NoiseXkState::new_responder(bob_static_pub);
    bob_noise.mix_hash(&x_bytes);
    let dh1_bob = x25519_agree(bob_static, &alice_eph_pub_b);
    bob_noise.mix_key(&dh1_bob);

    // Bob can decrypt Alice's options, since the key and nonce 0 are the same on
    // both sides.
    let decrypted_opts = bob_noise.decrypt(&encrypted_opts_a).unwrap();
    assert_eq!(&decrypted_opts, &options_a);
    bob_noise.mix_hash(&encrypted_opts_a);

    // ============================================================
    // SessionCreated: Bob answers Alice with his ephemeral key.
    // ============================================================
    let bob_eph_secret = x25519::StaticSecret::random();
    let bob_eph_pub = x25519::PublicKey::from(&bob_eph_secret);

    // The AES-CBC initialization vector is chained: Bob's encrypting IV continues
    // from the last block of the encrypted X.
    assert_eq!(iv_a, iv_b);
    let encrypted_y = aes_cbc_encrypt_ephemeral(&bob_ident, &mut iv_b, &bob_eph_pub.to_bytes());

    bob_noise.mix_hash(&bob_eph_pub.to_bytes());
    let dh2_bob = x25519_agree(&bob_eph_secret, &alice_eph_pub_b);
    bob_noise.mix_key(&dh2_bob);

    let options_b = [0u8; 16];
    let encrypted_opts_b = bob_noise.encrypt(&options_b).unwrap();
    bob_noise.mix_hash(&encrypted_opts_b);

    // Alice receives the SessionCreated message.
    let y_bytes = aes_cbc_decrypt_ephemeral(&bob_ident, &mut iv_a, &encrypted_y);
    let bob_eph_pub_a = x25519::PublicKey::from(y_bytes);

    alice_noise.mix_hash(&y_bytes);
    let dh2_alice = x25519_agree(&alice_eph_secret, &bob_eph_pub_a);
    alice_noise.mix_key(&dh2_alice);

    let decrypted_opts_b = alice_noise.decrypt(&encrypted_opts_b).unwrap();
    assert_eq!(&decrypted_opts_b, &options_b);
    alice_noise.mix_hash(&encrypted_opts_b);

    // ============================================================
    // SessionConfirmed: Alice returns her static key and RouterInfo.
    // ============================================================
    // m3p1 is sealed with the KDF2 key and nonce 1.
    let m3p1 = alice_noise.encrypt(&alice_static_pub.to_bytes()).unwrap();
    alice_noise.mix_hash(&m3p1);

    // The third key derivation (`KDF3Alice`) mixes the static-ephemeral shared
    // secret into the key schedule.
    let dh3_alice = x25519_agree(alice_static, &bob_eph_pub_a);
    alice_noise.mix_key(&dh3_alice);

    // m3p2 is sealed with the KDF3 key and nonce 0.
    let m3p2_payload = b"router-info-block";
    let m3p2 = alice_noise.encrypt(m3p2_payload).unwrap();
    alice_noise.mix_hash(&m3p2);

    // Bob processes SessionConfirmed.
    let alice_static_dec = bob_noise.decrypt(&m3p1).unwrap();
    assert_eq!(&alice_static_dec, &alice_static_pub.to_bytes());
    bob_noise.mix_hash(&m3p1);

    let dh3_bob = x25519_agree(
        &bob_eph_secret,
        &x25519::PublicKey::from(<[u8; 32]>::try_from(alice_static_dec.as_slice()).unwrap()),
    );
    bob_noise.mix_key(&dh3_bob);

    let m3p2_dec = bob_noise.decrypt(&m3p2).unwrap();
    assert_eq!(m3p2_dec, m3p2_payload);
    bob_noise.mix_hash(&m3p2);

    // ============================================================
    // The data-phase keys derived on both sides must agree.
    // ============================================================
    let alice_hh = *alice_noise.h();
    let alice_ck = alice_noise.ck();
    let (a_kab, a_kba, a_sipab, a_sipba) = derive_data_phase_keys(&alice_ck, &alice_hh);

    let bob_hh = *bob_noise.h();
    let bob_ck = bob_noise.ck();
    let (b_kab, b_kba, b_sipab, b_sipba) = derive_data_phase_keys(&bob_ck, &bob_hh);

    assert_eq!(alice_hh, bob_hh);
    assert_eq!(alice_ck, bob_ck);
    assert_eq!(a_kab, b_kab);
    assert_eq!(a_kba, b_kba);
    assert_eq!(a_sipab, b_sipab);
    assert_eq!(a_sipba, b_sipba);
}

