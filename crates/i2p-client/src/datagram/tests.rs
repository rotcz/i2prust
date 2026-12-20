use super::*;
use i2p_core::destination::LocalDestination;
use std::sync::Mutex;

/// The receiving destination hash used throughout the datagram2 tests, over which
/// Datagram2 signs.
const OWN: [u8; 32] = [0xA5u8; 32];

fn destination() -> (IdentityEx, SigningKey) {
    let local = LocalDestination::generate();
    (local.identity.clone(), local.signing_key.clone())
}

fn capture(service: &mut DatagramService, port: u16) -> Arc<Mutex<Vec<DatagramEvent>>> {
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink = events.clone();
    service.set_receiver(
        port,
        Arc::new(move |ev| sink.lock().expect("capture").push(ev)),
    );
    events
}

/// Peer bookkeeping must not grow forever, so a session idle for 10 minutes is
/// allowed to expire.
#[test]
fn peer_versions_are_pruned_when_idle() {
    let mut service = DatagramService::new();
    service.set_peer_version_at([1u8; 32], DatagramVersion::V1, 1_000);
    service.set_peer_version_at([2u8; 32], DatagramVersion::V2, 1_000);
    assert_eq!(service.peer_count(), 2);

    // Fresh activity from the second peer refreshes its standing in the table.
    service.set_peer_version_at([2u8; 32], DatagramVersion::V2, 100_000);

    // One millisecond before the idle bound is reached, the first peer still
    // survives the prune.
    service.prune_peers(1_000 + DATAGRAM_PEER_MAX_IDLE_MS - 1);
    assert_eq!(service.peer_count(), 2);
    // At the bound itself the first peer is dropped, for the comparison is
    // inclusive.
    service.prune_peers(1_000 + DATAGRAM_PEER_MAX_IDLE_MS);
    assert_eq!(service.peer_count(), 1);
    assert!(service.peer_version(&[1u8; 32]).is_none());
    assert!(service.peer_version(&[2u8; 32]).is_some());
    // The refreshed peer expires according to its own last activity, and not
    // according to the earlier one.
    service.prune_peers(100_000 + DATAGRAM_PEER_MAX_IDLE_MS);
    assert_eq!(service.peer_count(), 0);
}

#[test]
fn v1_roundtrip_and_tamper() {
    let (identity, key) = destination();
    let inner = build_datagram1(&identity, &key, b"hello").expect("build v1");
    let envelope = encode_envelope(DatagramVersion::V1, 11, 22, &inner).expect("envelope");

    let mut service = DatagramService::new();
    let events = capture(&mut service, 22);
    assert!(service.handle_data_message(&envelope, &PeerAuth::default(), &OWN));
    let events = events.lock().expect("capture");
    assert_eq!(events.len(), 1);
    let ev = &events[0];
    assert_eq!(ev.version, Some(DatagramVersion::V1));
    assert_eq!(ev.from_hash, *identity.ident_hash());
    assert_eq!(ev.from_identity, identity.to_bytes());
    assert_eq!((ev.from_port, ev.to_port), (11, 22));
    assert_eq!(ev.payload, b"hello");
    assert_eq!(
        service.peer_version(identity.ident_hash()),
        Some(DatagramVersion::V1)
    );
    drop(events);

    // A tampered payload makes signature verification fail, so nothing is
    // delivered; the flipped byte lies in the payload and not in the outer gzip
    // trailer, because the envelope must still decode as a datagram1.
    let mut tampered_inner = build_datagram1(&identity, &key, b"hello").expect("build v1");
    let last = tampered_inner.len() - 1;
    tampered_inner[last] ^= 0xFF;
    let tampered =
        encode_envelope(DatagramVersion::V1, 11, 22, &tampered_inner).expect("envelope");
    let mut service = DatagramService::new();
    let events = capture(&mut service, 22);
    assert!(service.handle_data_message(&tampered, &PeerAuth::default(), &OWN));
    assert!(events.lock().expect("capture").is_empty());
}

#[test]
fn v1_ratchet_trust_skips_signature() {
    let (identity, key) = destination();
    let inner = build_datagram1(&identity, &key, b"trusted").expect("build v1");
    let peer = PeerAuth {
        static_key: Some([9u8; 32]),
        dest: Some(*identity.ident_hash()),
        identity: Some(identity.to_bytes()),
        ls_key: Some([9u8; 32]),
    };
    // The signature is corrupted on purpose: the ratchet relation still
    // authenticates the sender, and `prepare` accepts the message without
    // performing the Ed25519 check.
    let mut corrupted = inner.clone();
    let sig_start = identity.full_len();
    corrupted[sig_start] ^= 0xFF;
    let envelope = encode_envelope(DatagramVersion::V1, 0, 7, &corrupted).expect("envelope");
    match DatagramService::prepare(&envelope, &peer, &OWN) {
        InboundDatagram::Ready(datagram) => {
            assert_eq!(datagram.version(), Some(DatagramVersion::V1));
            assert_eq!(datagram.payload(), b"trusted");
        }
        other => panic!("the ratchet session authenticates the sender, got {other:?}"),
    }

    let mut service = DatagramService::new();
    let events = capture(&mut service, 7);
    assert!(service.handle_data_message(&envelope, &peer, &OWN));
    assert_eq!(events.lock().expect("capture").len(), 1);
}

/// An unauthenticated datagram is dropped before it can teach the service a peer
/// version, since replies would otherwise take the forger's word for the version it
/// claims.
#[test]
fn a_forged_signature_records_no_peer_version() {
    let (identity, key) = destination();
    let mut inner = build_datagram2(&identity, &key, &OWN, b"forged", None).expect("build v2");
    let last = inner.len() - 1;
    inner[last] ^= 0xFF;
    let envelope = encode_envelope(DatagramVersion::V2, 1, 2, &inner).expect("envelope");
    let mut service = DatagramService::new();
    let events = capture(&mut service, 2);
    assert!(service.handle_data_message(&envelope, &PeerAuth::default(), &OWN));
    assert!(events.lock().expect("capture").is_empty());
    assert_eq!(
        service.peer_version(identity.ident_hash()),
        None,
        "a failed verification must not record a version"
    );
    assert_eq!(service.peer_count(), 0);
}

/// The receiver is chosen at dispatch time under the service lock, so a removal
/// before dispatch drops the event instead of handing it to a foreign subscription,
/// while a registration made after authentication still receives it.
#[test]
fn receiver_selection_happens_at_dispatch() {
    let (identity, key) = destination();
    let inner = build_datagram1(&identity, &key, b"late").expect("build v1");
    let envelope = encode_envelope(DatagramVersion::V1, 1, 42, &inner).expect("envelope");
    let mut service = DatagramService::new();
    let other = capture(&mut service, 43);

    // When the receiver is removed between authentication and dispatch, the
    // datagram is dropped, and neither the removed port nor its neighbour sees
    // it.
    let prepared = match DatagramService::prepare(&envelope, &PeerAuth::default(), &OWN) {
        InboundDatagram::Ready(datagram) => datagram,
        other => panic!("expected a prepared datagram, got {other:?}"),
    };
    let gone = capture(&mut service, 42);
    assert!(service.remove_receiver(42));
    assert!(
        service.dispatch(prepared).is_none(),
        "no receiver for the port means no event"
    );
    assert!(gone.lock().expect("capture").is_empty());
    assert!(other.lock().expect("capture").is_empty());
    // Because the sender was authenticated, the version it taught the service
    // is kept even though no receiver remained.
    assert_eq!(
        service.peer_version(identity.ident_hash()),
        Some(DatagramVersion::V1)
    );

    // A receiver registered after authentication but before dispatch receives
    // the datagram, because selection reads the registry only at dispatch.
    let prepared = match DatagramService::prepare(&envelope, &PeerAuth::default(), &OWN) {
        InboundDatagram::Ready(datagram) => datagram,
        other => panic!("expected a prepared datagram, got {other:?}"),
    };
    let late = capture(&mut service, 42);
    let delivery = service.dispatch(prepared).expect("the new receiver");
    delivery.deliver();
    assert_eq!(late.lock().expect("capture").len(), 1);
    assert!(other.lock().expect("capture").is_empty());
}

/// The service lock once covered the envelope parse, the signature check and the
/// synchronous receiver callback, so an outbound send reading `peer_version` had to
/// wait for all three. Delivery now runs outside the lock, so the version is
/// already visible and a second datagram is dispatched while the first receiver is
/// still blocked.
#[test]
fn a_receiver_runs_outside_the_service_lock() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::{mpsc, Condvar};
    use std::time::Duration;

    let service = Arc::new(Mutex::new(DatagramService::new()));
    let calls = Arc::new(AtomicUsize::new(0));
    let (entered_tx, entered_rx) = mpsc::channel::<()>();
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    {
        let calls = calls.clone();
        let gate = gate.clone();
        service.lock().expect("service").set_receiver(
            2,
            Arc::new(move |_ev| {
                calls.fetch_add(1, Ordering::SeqCst);
                entered_tx.send(()).ok();
                // The wait is bounded, so that a panicking test cannot leave
                // the delivery thread blocked forever.
                let deadline = std::time::Instant::now() + Duration::from_secs(10);
                let (lock, cv) = &*gate;
                let mut open = lock.lock().expect("gate");
                while !*open {
                    let now = std::time::Instant::now();
                    if now >= deadline {
                        break;
                    }
                    open = cv.wait_timeout(open, deadline - now).expect("gate").0;
                }
            }),
        );
    }
    let (identity, key) = destination();
    let inner = build_datagram2(&identity, &key, &OWN, b"slow", None).expect("build v2");
    let envelope = encode_envelope(DatagramVersion::V2, 1, 2, &inner).expect("envelope");
    let prepared = match DatagramService::prepare(&envelope, &PeerAuth::default(), &OWN) {
        InboundDatagram::Ready(datagram) => datagram,
        other => panic!("expected a prepared datagram, got {other:?}"),
    };
    let delivery = service
        .lock()
        .expect("service")
        .dispatch(prepared)
        .expect("receiver for port 2");
    let worker = std::thread::spawn(move || delivery.deliver());
    entered_rx
        .recv_timeout(Duration::from_secs(5))
        .expect("the receiver runs");

    // The callback is still blocked, yet the lock is free and the peer version
    // is already fixed, which is precisely what an outbound send reads.
    {
        let svc = service.lock().expect("the lock is not held during delivery");
        assert_eq!(
            svc.peer_version(identity.ident_hash()),
            Some(DatagramVersion::V2)
        );
    }
    // Meanwhile, a second datagram passes through dispatch and delivery without
    // waiting for the first.
    let fast = capture(&mut service.lock().expect("service"), 3);
    let inner3 = build_datagram1(&identity, &key, b"fast").expect("build v1");
    let envelope3 = encode_envelope(DatagramVersion::V1, 1, 3, &inner3).expect("envelope");
    assert!(service
        .lock()
        .expect("service")
        .handle_data_message(&envelope3, &PeerAuth::default(), &OWN));
    assert_eq!(fast.lock().expect("capture").len(), 1);

    {
        let (lock, cv) = &*gate;
        *lock.lock().expect("gate") = true;
        cv.notify_all();
    }
    worker.join().expect("delivery thread");
    assert_eq!(calls.load(Ordering::SeqCst), 1, "exactly one event");
}

#[test]
fn v2_roundtrip_and_tamper() {
    let (identity, key) = destination();
    let inner = build_datagram2(&identity, &key, &OWN, b"x", None).expect("build v2");
    let envelope = encode_envelope(DatagramVersion::V2, 3, 4, &inner).expect("envelope");

    let mut service = DatagramService::new();
    let events = capture(&mut service, 4);
    assert!(service.handle_data_message(&envelope, &PeerAuth::default(), &OWN));
    let events = events.lock().expect("capture");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].version, Some(DatagramVersion::V2));
    assert_eq!(events[0].payload, b"x");
    assert_eq!(events[0].options, None);
    drop(events);

    // The byte just before the 64-byte signature, which belongs to the payload,
    // is flipped.
    let mut tampered_inner = build_datagram2(&identity, &key, &OWN, b"x", None).expect("build v2");
    let idx = tampered_inner.len() - 65;
    tampered_inner[idx] ^= 0xFF;
    let tampered =
        encode_envelope(DatagramVersion::V2, 3, 4, &tampered_inner).expect("envelope");
    let mut service = DatagramService::new();
    let events = capture(&mut service, 4);
    assert!(service.handle_data_message(&tampered, &PeerAuth::default(), &OWN));
    assert!(events.lock().expect("capture").is_empty());
}

#[test]
fn v2_with_options_roundtrip() {
    let (identity, key) = destination();
    // The options blob is framed as a mapping: a big-endian u16 total length,
    // then `0x01` and `k`, an `=` sign, `0x01` and `v`, and a closing `;`.
    let options = [0x00, 0x06, 0x01, b'k', b'=', 0x01, b'v', b';'];
    let pad = vec![7u8; DATAGRAM2_MIN_SIZE];
    let inner = build_datagram2(&identity, &key, &OWN, &pad, Some(&options)).expect("build v2");
    let envelope = encode_envelope(DatagramVersion::V2, 0, 9, &inner).expect("envelope");

    let mut service = DatagramService::new();
    let events = capture(&mut service, 9);
    assert!(service.handle_data_message(&envelope, &PeerAuth::default(), &OWN));
    let events = events.lock().expect("capture");
    assert_eq!(events[0].payload, pad);
    assert_eq!(events[0].options.as_deref(), Some(&options[..]));
}

#[test]
fn v3_requires_matching_ratchet_peer() {
    let (identity, _) = destination();
    let inner = build_datagram3(identity.ident_hash(), b"ratchet");
    let envelope = encode_envelope(DatagramVersion::V3, 5, 6, &inner).expect("envelope");

    // Without a ratchet session, the datagram is dropped.
    let mut service = DatagramService::new();
    let events = capture(&mut service, 6);
    assert!(service.handle_data_message(&envelope, &PeerAuth::default(), &OWN));
    assert!(events.lock().expect("capture").is_empty());
    drop(events);

    // A ratchet session bound to the claimed destination authenticates the
    // datagram, and it is delivered.
    let mut service = DatagramService::new();
    let events = capture(&mut service, 6);
    let peer = PeerAuth {
        static_key: Some([1u8; 32]),
        dest: Some(*identity.ident_hash()),
        identity: Some(identity.to_bytes()),
        ls_key: Some([1u8; 32]),
    };
    assert!(service.handle_data_message(&envelope, &peer, &OWN));
    let events = events.lock().expect("capture");
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].version, Some(DatagramVersion::V3));
    assert_eq!(events[0].from_hash, *identity.ident_hash());
    assert_eq!(events[0].from_identity, identity.to_bytes());
    assert_eq!(events[0].payload, b"ratchet");
    drop(events);

    // A ratchet session belonging to a different destination causes the datagram to
    // be dropped, and the version of the claimed sender is not recorded.
    let mut service = DatagramService::new();
    let events = capture(&mut service, 6);
    let wrong = PeerAuth {
        static_key: Some([1u8; 32]),
        dest: Some([0xAA; 32]),
        identity: None,
        ls_key: None,
    };
    assert!(service.handle_data_message(&envelope, &wrong, &OWN));
    assert!(events.lock().expect("capture").is_empty());
    assert_eq!(service.peer_version(identity.ident_hash()), None);
    assert_eq!(service.peer_count(), 0);
}

#[test]
fn receiver_port_selection_default_and_raw() {
    let (identity, key) = destination();
    let inner = build_datagram1(&identity, &key, b"p").expect("build v1");

    let mut service = DatagramService::new();
    let port_events = capture(&mut service, 42);
    let default_events = Arc::new(Mutex::new(Vec::new()));
    let sink = default_events.clone();
    service.set_default_receiver(Arc::new(move |ev| {
        sink.lock().expect("capture").push(ev)
    }));
    let raw_events = Arc::new(Mutex::new(Vec::new()));
    let sink = raw_events.clone();
    service.set_default_raw_receiver(Arc::new(move |ev| {
        sink.lock().expect("capture").push(ev)
    }));

    // A datagram addressed to port 42 reaches the receiver registered for that
    // port.
    let env = encode_envelope(DatagramVersion::V1, 1, 42, &inner).expect("envelope");
    assert!(service.handle_data_message(&env, &PeerAuth::default(), &OWN));
    // A datagram addressed to port 43, which has no receiver of its own, falls
    // to the default receiver.
    let env = encode_envelope(DatagramVersion::V1, 1, 43, &inner).expect("envelope");
    assert!(service.handle_data_message(&env, &PeerAuth::default(), &OWN));
    // A raw datagram reaches the raw receiver, and never a normal one.
    let env = encode_raw_envelope(1, 42, b"raw").expect("envelope");
    assert!(service.handle_data_message(&env, &PeerAuth::default(), &OWN));

    assert_eq!(port_events.lock().expect("capture").len(), 1);
    {
        let defaults = default_events.lock().expect("capture");
        assert_eq!(defaults.len(), 1);
        assert_eq!(defaults[0].to_port, 43);
    }
    {
        let raws = raw_events.lock().expect("capture");
        assert_eq!(raws.len(), 1);
        assert_eq!(raws[0].version, None);
        assert_eq!(raws[0].payload, b"raw");
    }

    // A streaming protocol body is left untouched by the datagram service,
    // which returns false for it.
    let stream = i2p_i2np::i2cp::encode_i2cp_payload(&[0u8; 4], 0, 0, 6).expect("envelope");
    assert!(!service.handle_data_message(&stream, &PeerAuth::default(), &OWN));
    // Once the receiver for port 42 is removed, the port falls back to the
    // default receiver, which now receives its datagrams.
    assert!(service.remove_receiver(42));
    assert!(!service.remove_receiver(42));
    let env = encode_envelope(DatagramVersion::V1, 1, 42, &inner).expect("envelope");
    assert!(service.handle_data_message(&env, &PeerAuth::default(), &OWN));
    assert_eq!(default_events.lock().expect("capture").len(), 2);
}

#[test]
fn oversized_payload_rejected() {
    let (identity, key) = destination();
    let payload = vec![0u8; MAX_DATAGRAM_SIZE + 1];
    assert!(encode_outgoing(DatagramVersion::V3, &identity, &key, &OWN, 0, 0, &payload).is_err());
    let payload = vec![0u8; MAX_DATAGRAM_SIZE];
    assert!(encode_outgoing(DatagramVersion::V3, &identity, &key, &OWN, 0, 0, &payload).is_ok());
}

/// The datagram2 signature covers the **recipient** hash. A datagram destined for X
/// must not verify at Y, and the recipient hash inside the signed material is what
/// prevents such cross-destination replay.
#[test]
fn datagram2_signs_over_the_recipient_hash() {
    let (identity, key) = destination();
    let x = [0x58u8; 32];
    let y = [0x59u8; 32];
    let inner = build_datagram2(&identity, &key, &x, b"for x", None).expect("build v2");

    // The signed prefix is `x || flags || payload`, and not the sender's hash.
    let mut signed = Vec::from(x);
    signed.extend_from_slice(&inner[identity.full_len()..inner.len() - 64]);
    assert!(i2p_crypto::verify_bytes(
        &key.verifying_key(),
        &signed,
        &inner[inner.len() - 64..]
    ));

    let envelope = encode_envelope(DatagramVersion::V2, 1, 2, &inner).expect("envelope");
    match DatagramService::prepare(&envelope, &PeerAuth::default(), &x) {
        InboundDatagram::Ready(d) => assert_eq!(d.payload(), b"for x"),
        other => panic!("recipient X must accept its own datagram, got {other:?}"),
    }
    assert!(
        matches!(
            DatagramService::prepare(&envelope, &PeerAuth::default(), &y),
            InboundDatagram::Dropped
        ),
        "a datagram signed for X must not verify at Y"
    );
}

/// The low nibble of `flags[1]` carries the wire version, so a message signed with
/// complete correctness but bearing another version is still not datagram2.
#[test]
fn datagram2_rejects_a_wrong_version_nibble() {
    let (identity, key) = destination();
    let flags = [0x00u8, 0x03];
    let mut signed = Vec::from(OWN);
    signed.extend_from_slice(&flags);
    signed.extend_from_slice(b"v3?");
    let mut inner = identity.to_bytes();
    inner.extend_from_slice(&flags);
    inner.extend_from_slice(b"v3?");
    inner.extend_from_slice(&key.sign(&signed).to_bytes());
    let envelope = encode_envelope(DatagramVersion::V2, 1, 2, &inner).expect("envelope");
    assert!(matches!(
        DatagramService::prepare(&envelope, &PeerAuth::default(), &OWN),
        InboundDatagram::Dropped
    ));
}

/// A legacy DSA-SHA1 datagram1 signs `SHA256(payload)`, and a signature computed
/// over the raw payload does not follow the I2P rule.
#[test]
fn legacy_dsa_datagram1_signs_sha256_of_the_payload() {
    use i2p_core::identity::{CRYPTO_KEY_TYPE_ELGAMAL, SIGNING_KEY_TYPE_DSA_SHA1};

    let (dsa_pub, dsa_sk) = i2p_crypto::DsaSecretKey::generate();
    let identity = IdentityEx::new(
        &[0x21u8; 256],
        &dsa_pub.y,
        SIGNING_KEY_TYPE_DSA_SHA1,
        CRYPTO_KEY_TYPE_ELGAMAL,
    );
    let payload = b"dsa datagram";
    let signature = dsa_sk.sign(&i2p_crypto::sha256(payload));
    let mut inner = identity.to_bytes();
    inner.extend_from_slice(&signature);
    inner.extend_from_slice(payload);
    let envelope = encode_envelope(DatagramVersion::V1, 1, 2, &inner).expect("envelope");
    match DatagramService::prepare(&envelope, &PeerAuth::default(), &OWN) {
        InboundDatagram::Ready(d) => assert_eq!(d.payload(), payload),
        other => panic!("a DSA-SHA1 datagram1 must verify, got {other:?}"),
    }

    // DSA applied directly to the raw payload, which amounts to SHA-1(payload),
    // is not the I2P rule and must be rejected.
    let signature = dsa_sk.sign(payload);
    let mut inner = identity.to_bytes();
    inner.extend_from_slice(&signature);
    inner.extend_from_slice(payload);
    let envelope = encode_envelope(DatagramVersion::V1, 1, 2, &inner).expect("envelope");
    assert!(matches!(
        DatagramService::prepare(&envelope, &PeerAuth::default(), &OWN),
        InboundDatagram::Dropped
    ));
}

/// ECDSA P-256 datagram1 signatures verify, using the RFC 6979.2.5 vector over the
/// message "sample".
#[test]
fn ecdsa_p256_datagram1_verifies() {
    use i2p_core::identity::{CRYPTO_KEY_TYPE_ELGAMAL, SIGNING_KEY_TYPE_ECDSA_SHA256_P256};

    fn hex(s: &str) -> Vec<u8> {
        (0..s.len() / 2)
            .map(|i| u8::from_str_radix(&s[2 * i..2 * i + 2], 16).unwrap())
            .collect()
    }
    let pubkey = [
        hex("60FED4BA255A9D31C961EB74C6356D68C049B8923B61FA6CE669622E60F29FB6"),
        hex("7903FE1008B8BC99A41AE9E95628BC64F2F1B20C2D7E9F5177A3C294D4462299"),
    ]
    .concat();
    let signature = [
        hex("EFD48B2AACB6A8FD1140DD9CD45E81D69D2C877B56AAF991C34D0EA84EAF3716"),
        hex("F7CB1C942D657C41D436C7A1B6E29F65F3E900DBB9AFF4064DC4AB2F843ACDA8"),
    ]
    .concat();
    let mut signing_key = [0u8; 128];
    signing_key[64..].copy_from_slice(&pubkey);
    let identity = IdentityEx::new(
        &[0x22u8; 256],
        &signing_key,
        SIGNING_KEY_TYPE_ECDSA_SHA256_P256,
        CRYPTO_KEY_TYPE_ELGAMAL,
    );
    let mut inner = identity.to_bytes();
    inner.extend_from_slice(&signature);
    inner.extend_from_slice(b"sample");
    let envelope = encode_envelope(DatagramVersion::V1, 1, 2, &inner).expect("envelope");
    match DatagramService::prepare(&envelope, &PeerAuth::default(), &OWN) {
        InboundDatagram::Ready(d) => assert_eq!(d.payload(), b"sample"),
        other => panic!("an ECDSA P-256 datagram1 must verify, got {other:?}"),
    }
}

/// The datagram2 offline block precedes the payload and must be parsed, with the
/// signature length read from its key type, even along the ratchet-authenticated
/// short path; otherwise the payload offset would shift.
#[test]
fn datagram2_offline_block_keeps_the_payload_offset() {
    let alice = LocalDestination::generate();
    let transient = SigningKey::from_bytes(&[0x31u8; 32]);
    let expires = (now_secs() + 3600) as u32;
    let mut block = Vec::new();
    block.extend_from_slice(&expires.to_be_bytes());
    block.extend_from_slice(&SIGNING_KEY_TYPE_EDDSA_SHA512_ED25519.to_be_bytes());
    block.extend_from_slice(&transient.verifying_key().to_bytes());
    block.extend_from_slice(&alice.signing_key.sign(&block).to_bytes());

    let flags = [0x00u8, DATAGRAM2_VERSION | FLAG_OFFLINE_SIGNATURE];
    let payload = b"offline payload";
    let mut signed = Vec::from(OWN);
    signed.extend_from_slice(&flags);
    signed.extend_from_slice(&block);
    signed.extend_from_slice(payload);
    let signature = transient.sign(&signed);
    let mut inner = alice.identity.to_bytes();
    inner.extend_from_slice(&flags);
    inner.extend_from_slice(&block);
    inner.extend_from_slice(payload);
    inner.extend_from_slice(&signature.to_bytes());
    let envelope = encode_envelope(DatagramVersion::V2, 1, 2, &inner).expect("envelope");

    match DatagramService::prepare(&envelope, &PeerAuth::default(), &OWN) {
        InboundDatagram::Ready(d) => {
            assert_eq!(d.payload(), payload);
            assert_eq!(d.from_hash(), alice.identity.ident_hash());
        }
        other => panic!("the offline-signed datagram must pass, got {other:?}"),
    }

    // On the ratchet-authenticated path the signatures are skipped, yet the
    // offline block is still measured so that the payload offset remains exact.
    let peer = PeerAuth {
        static_key: Some([1u8; 32]),
        dest: Some(*alice.identity.ident_hash()),
        identity: Some(alice.identity.to_bytes()),
        ls_key: Some([1u8; 32]),
    };
    match DatagramService::prepare(&envelope, &peer, &OWN) {
        InboundDatagram::Ready(d) => assert_eq!(d.payload(), payload),
        other => panic!("the ratchet path must keep the payload offset, got {other:?}"),
    }

    // Because the signature covers the recipient hash, another destination
    // rejects the datagram.
    assert!(matches!(
        DatagramService::prepare(&envelope, &PeerAuth::default(), &[0xEEu8; 32]),
        InboundDatagram::Dropped
    ));
}

/// A maximum-size payload together with its datagram2 headers still fits within the
/// decompressed envelope bound and survives the round trip.
#[test]
fn a_maximum_datagram_payload_round_trips() {
    let (identity, key) = destination();
    let payload = vec![0x42u8; MAX_DATAGRAM_SIZE];
    let envelope = encode_outgoing(DatagramVersion::V2, &identity, &key, &OWN, 0, 7, &payload)
        .expect("maximum envelope");
    match DatagramService::prepare(&envelope, &PeerAuth::default(), &OWN) {
        InboundDatagram::Ready(d) => {
            assert_eq!(d.payload().len(), MAX_DATAGRAM_SIZE);
            assert_eq!(d.to_port(), 7);
        }
        other => panic!("a maximum payload must decode, got {other:?}"),
    }
}

/// The per-peer version map is bounded and evicts the least recently active peer,
/// rather than growing unchecked throughout the ten idle minutes.
#[test]
fn peer_versions_are_bounded_by_lru_eviction() {
    let mut service = DatagramService::new();
    let total = MAX_PEER_VERSIONS as u32 + 8;
    for i in 0..total {
        let mut peer = [0u8; 32];
        peer[..4].copy_from_slice(&i.to_be_bytes());
        service.set_peer_version_at(peer, DatagramVersion::V2, 10_000 + u64::from(i));
    }
    assert_eq!(service.peer_count(), MAX_PEER_VERSIONS);
    let mut oldest = [0u8; 32];
    oldest[..4].copy_from_slice(&0u32.to_be_bytes());
    assert!(service.peer_version(&oldest).is_none(), "the LRU peer is evicted");
    let mut newest = [0u8; 32];
    newest[..4].copy_from_slice(&(total - 1).to_be_bytes());
    assert_eq!(service.peer_version(&newest), Some(DatagramVersion::V2));

    // A fresh sign of activity refreshes the LRU position, so peer 1 survives
    // the next eviction pass while peer 2, untouched, no longer does.
    let mut refreshed = [0u8; 32];
    refreshed[..4].copy_from_slice(&1u32.to_be_bytes());
    service.set_peer_version_at(refreshed, DatagramVersion::V2, 10_000 + u64::from(total) + 10);
    let mut next = [0u8; 32];
    next[..4].copy_from_slice(&total.to_be_bytes());
    service.set_peer_version_at(next, DatagramVersion::V2, 10_000 + u64::from(total) + 11);
    assert!(service.peer_version(&refreshed).is_some());
    let mut second = [0u8; 32];
    second[..4].copy_from_slice(&2u32.to_be_bytes());
    assert!(service.peer_version(&second).is_none());
}
