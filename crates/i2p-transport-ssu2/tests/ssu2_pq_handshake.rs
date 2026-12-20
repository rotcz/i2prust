//! Integration tests for the PQ hybrid SSU2 handshake (ML-KEM-768, version 4).
//!
//! The hybrid interoperability surface is fixed as follows:
//! - the long-header `ver` byte carries the variant (2 = classic, 4 = ML-KEM-768), and
//!   there is no marker in X;
//! - the PQ KDF mixes `MixHash(bhash)` after the responder static key and before the
//!   header, in both roles;
//! - the SessionRequest payload carries `e1` (Alice's EK, 1184 bytes plus a 16-byte
//!   MAC, n = 0) and then the encrypted blocks (n = 1);
//! - the SessionCreated payload carries `ekem1` (Bob's ciphertext, 1088 bytes plus a
//!   16-byte MAC, n = 0), then `MixKey(ss)`, and then the encrypted blocks (n = 0
//!   again);
//! - a SessionRequest whose version cannot be served on our path MTU is answered with a
//!   Retry carrying reason 20 (version).

use i2p_core::{IdentityEx, RouterInfo};
use i2p_crypto::keys::RouterKeys;
use i2p_crypto::sign;
use i2p_transport_ssu2::handshake_spec::{
    request_header_version, HandshakeError, InitiatorHandshake, ResponderHandshake,
    MIN_MLKEM768_MTU_IPV4,
};
use x25519_dalek::{PublicKey, StaticSecret};

const ALICE_SOURCE: u64 = 0xAAAA_0000_0000_0001;
const BOB_SOURCE: u64 = 0xBBBB_0000_0000_0002;
const TOKEN: u64 = 0x1234_5678_9ABC_DEF0;

fn alice_static() -> StaticSecret {
    StaticSecret::from([0x11u8; 32])
}

fn bob_static() -> StaticSecret {
    StaticSecret::from([0x22u8; 32])
}

fn make_signed_ri(keys: &RouterKeys, ssu2_static_pub: [u8; 32]) -> Vec<u8> {
    let identity = IdentityEx::from_router_keys(keys);
    let mut ri = RouterInfo::with_ssu2(
        identity,
        "127.0.0.1".into(),
        0,
        i2p_core::i2p_base64::encode(ssu2_static_pub),
        i2p_core::i2p_base64::encode([0x42u8; 32]),
        String::new(),
    );
    let canon = ri.canonical_bytes_without_sig();
    ri.signature = sign::sign_bytes(&keys.ed25519_signing, &canon);
    ri.serialize()
}

fn start_pq_alice(bob_hash: [u8; 32]) -> (InitiatorHandshake, Vec<u8>) {
    let a = alice_static();
    let a_pub = PublicKey::from(&a);
    let b_pub = PublicKey::from(&bob_static());
    let mut alice = InitiatorHandshake::new(a, a_pub, b_pub, [0x33u8; 32], ALICE_SOURCE);
    alice.set_pq768(bob_hash);
    let req = alice
        .build_session_request(
            StaticSecret::from([0x55u8; 32]),
            BOB_SOURCE,
            1,
            TOKEN,
            1_700_000_000_000,
            29,
        )
        .unwrap();
    (alice, req)
}

/// A full in-process ML-KEM-768 handshake in which both roles must agree upon the
/// data-phase keys, which they will do only if the version byte, the `bhash` mixing,
/// the `e1` and `ekem1` sections and the section nonces all match.
#[test]
fn pq768_full_handshake_roundtrip() {
    let bob_hash = [0x44u8; 32];
    let (mut alice, req) = start_pq_alice(bob_hash);
    assert_eq!(alice.version(), 4);

    // The wire is checked for a version byte of 4 and the [headerX][e1 1200]
    // [payload+16] layout. The 29 requested padding bytes are clamped away, since
    // the hybrid request must fit the 1318-byte or 1338-byte MTU floor depending on
    // the address family.
    assert_eq!(request_header_version(&req, &[0x33u8; 32]), Some(4));
    assert_eq!(req.len(), 16 + 48 + (1184 + 16) + 7 + 3 + 16);

    let b = bob_static();
    let b_pub = PublicKey::from(&b);
    let mut bob = ResponderHandshake::new(b, b_pub, [0x33u8; 32], 0);
    bob.set_pq768(bob_hash, 1500, false);
    let parsed = bob.process_session_request(&req, |t| t == TOKEN).unwrap();
    assert_eq!(parsed.x, PublicKey::from(&StaticSecret::from([0x55u8; 32])));
    assert_eq!(bob.version(), 4);

    let created = bob
        .build_session_created(
            StaticSecret::from([0x66u8; 32]),
            1,
            1_700_000_001_000,
            "127.0.0.1:9999".parse().unwrap(),
            48,
        )
        .unwrap();
    // The datagram layout is [header 16][headerX 48][ekem1 1104][payload + MAC].
    assert!(created.len() >= 16 + 48 + (1088 + 16) + 16);

    let sc = alice.process_session_created(&created).unwrap();
    assert_eq!(sc.source_conn_id, 0);

    // SessionConfirmed is unchanged for PQ, riding on the same running Noise state.
    let ri = make_signed_ri(&RouterKeys::generate(), alice_static_pub_bytes());
    let frags = alice
        .build_session_confirmed(&ri, 1_700_000_002_000, 1436, 0)
        .unwrap();
    let refs: Vec<&[u8]> = frags.iter().map(|v| v.as_slice()).collect();
    let done = bob.process_session_confirmed(&refs).unwrap();
    assert_eq!(done.router_info, ri);

    let (a_send, a_recv) = alice.data_phase_keys().unwrap();
    let (b_send, b_recv) = bob.data_phase_keys().unwrap();
    assert_eq!(a_send, b_recv, "Alice-send keys must equal Bob-receive keys");
    assert_eq!(a_recv, b_send, "Alice-receive keys must equal Bob-send keys");
}

fn alice_static_pub_bytes() -> [u8; 32] {
    PublicKey::from(&alice_static()).to_bytes()
}

/// A full in-process ML-KEM-512 handshake (version 3, `XKHFS_512_SSU2`): the same
/// hybrid flow with the 800-byte EK and 768-byte ciphertext, and with no MTU minimum,
/// for only version 4 is gated.
#[test]
fn pq512_full_handshake_roundtrip() {
    let bob_hash = [0x44u8; 32];
    let a = alice_static();
    let a_pub = PublicKey::from(&a);
    let b_pub = PublicKey::from(&bob_static());
    let mut alice = InitiatorHandshake::new(a, a_pub, b_pub, [0x33u8; 32], ALICE_SOURCE);
    alice.set_pq512(bob_hash);
    assert_eq!(alice.version(), 3);
    let req = alice
        .build_session_request(
            StaticSecret::from([0x55u8; 32]),
            BOB_SOURCE,
            1,
            TOKEN,
            1_700_000_000_000,
            29,
        )
        .unwrap();
    // On the wire the version byte is 3 and the layout is [headerX][e1
    // 816][payload+16].
    assert_eq!(request_header_version(&req, &[0x33u8; 32]), Some(3));
    assert_eq!(req.len(), 16 + 48 + (800 + 16) + 7 + 3 + 29 + 16);

    let b = bob_static();
    let b_pub = PublicKey::from(&b);
    let mut bob = ResponderHandshake::new(b, b_pub, [0x33u8; 32], 0);
    // A tiny path MTU must still accept version 3, for no 512-bit minimum exists.
    bob.set_pq512(bob_hash, 300, false);
    let parsed = bob.process_session_request(&req, |t| t == TOKEN).unwrap();
    assert_eq!(parsed.x, PublicKey::from(&StaticSecret::from([0x55u8; 32])));
    assert_eq!(bob.version(), 3);

    let created = bob
        .build_session_created(
            StaticSecret::from([0x66u8; 32]),
            1,
            1_700_000_001_000,
            "127.0.0.1:9999".parse().unwrap(),
            48,
        )
        .unwrap();
    // The datagram layout is [header 16][headerX 48][ekem1 784][payload + MAC].
    assert!(created.len() >= 16 + 48 + (768 + 16) + 16);

    let sc = alice.process_session_created(&created).unwrap();
    assert_eq!(sc.source_conn_id, 0);

    let ri = make_signed_ri(&RouterKeys::generate(), alice_static_pub_bytes());
    let frags = alice
        .build_session_confirmed(&ri, 1_700_000_002_000, 1436, 0)
        .unwrap();
    let refs: Vec<&[u8]> = frags.iter().map(|v| v.as_slice()).collect();
    let done = bob.process_session_confirmed(&refs).unwrap();
    assert_eq!(done.router_info, ri);

    let (a_send, a_recv) = alice.data_phase_keys().unwrap();
    let (b_send, b_recv) = bob.data_phase_keys().unwrap();
    assert_eq!(a_send, b_recv, "Alice-send keys must equal Bob-receive keys");
    assert_eq!(a_recv, b_send, "Alice-receive keys must equal Bob-send keys");
}

/// A version-3 SessionRequest is rejected with `BadVersion` when PQ is not enabled, and
/// the caller answers with a Retry.
#[test]
fn pq512_rejected_when_disabled() {
    let a = alice_static();
    let a_pub = PublicKey::from(&a);
    let b_pub = PublicKey::from(&bob_static());
    let mut alice = InitiatorHandshake::new(a, a_pub, b_pub, [0x33u8; 32], ALICE_SOURCE);
    alice.set_pq512([0x44u8; 32]);
    let req = alice
        .build_session_request(
            StaticSecret::from([0x55u8; 32]),
            BOB_SOURCE,
            1,
            TOKEN,
            1_700_000_000_000,
            29,
        )
        .unwrap();
    let b = bob_static();
    let b_pub = PublicKey::from(&b);
    let mut bob = ResponderHandshake::new(b, b_pub, [0x33u8; 32], 0);
    assert_eq!(
        bob.process_session_request(&req, |_| true).unwrap_err(),
        HandshakeError::BadVersion { got: 3 },
        "without PQ acceptance version 3 must be rejected"
    );
}

/// A version-4 SessionRequest arriving on a path MTU too small to hold it is
/// rejected with [`HandshakeError::VersionMtuTooSmall`]; the caller answers with a
/// Retry carrying reason 20, and Alice lets that handshake fail rather than
/// dropping to the classic mode (a smaller path must not weaken the mode).
#[test]
fn pq768_rejected_on_small_mtu() {
    let (_, req) = start_pq_alice([0x44u8; 32]);
    let b = bob_static();
    let b_pub = PublicKey::from(&b);
    let mut bob = ResponderHandshake::new(b, b_pub, [0x33u8; 32], 0);
    assert_eq!(
        bob.process_session_request(&req, |_| true).unwrap_err(),
        HandshakeError::BadVersion { got: 4 },
        "without set_pq768 version 4 must be rejected"
    );

    let b = bob_static();
    let b_pub = PublicKey::from(&b);
    let mut bob = ResponderHandshake::new(b, b_pub, [0x33u8; 32], 0);
    bob.set_pq768([0x44u8; 32], MIN_MLKEM768_MTU_IPV4 - 1, false);
    assert_eq!(
        bob.process_session_request(&req, |_| true).unwrap_err(),
        HandshakeError::VersionMtuTooSmall { version: 4 }
    );
}

/// Classic requests (version 2) remain at version 2 and negotiate without any PQ state,
/// even when the handshake itself is PQ-capable.
#[test]
fn classic_request_stays_version_2() {
    let a = alice_static();
    let a_pub = PublicKey::from(&a);
    let b_pub = PublicKey::from(&bob_static());
    let mut alice = InitiatorHandshake::new(a, a_pub, b_pub, [0x33u8; 32], ALICE_SOURCE);
    assert_eq!(alice.version(), 2);
    let req = alice
        .build_session_request(
            StaticSecret::from([0x55u8; 32]),
            BOB_SOURCE,
            1,
            TOKEN,
            1_700_000_000_000,
            29,
        )
        .unwrap();
    assert_eq!(request_header_version(&req, &[0x33u8; 32]), Some(2));
    assert_eq!(req.len(), 16 + 48 + 7 + 3 + 29 + 16);
}

/// The hybrid SessionRequest must fit the MTU floor that the responder checks for
/// version 4, namely 1318 bytes over IPv4 and 1338 bytes over IPv6 including the IP
/// and UDP headers. The old fixed 29-byte padding produced 1347 or 1367 bytes, so
/// every ML-KEM-768 dial was dropped on paths between the two thresholds.
#[test]
fn pq768_session_request_fits_the_hybrid_mtu_floor() {
    use i2p_transport_ssu2::session_spec::SpecSession;

    for ipv6 in [false, true] {
        let mut alice = SpecSession::initiator(
            alice_static(),
            [0x33u8; 32],
            [0x34u8; 32],
            ALICE_SOURCE,
            PublicKey::from(&bob_static()),
            [0x33u8; 32],
            [0x35u8; 32],
            StaticSecret::from([0x55u8; 32]),
            StaticSecret::from([0x56u8; 32]),
        );
        alice.set_peer_addr(if ipv6 {
            "[::1]:29000".parse().unwrap()
        } else {
            "127.0.0.1:29000".parse().unwrap()
        });
        alice.set_path_mtu(1500);
        alice.enable_pq768(1500, ipv6);
        // The transport asks for 29 bytes of padding, and the session quietly clamps
        // that request for the hybrid version.
        let req = alice
            .start_request(BOB_SOURCE, 1, TOKEN, 1_700_000_000_000, 29)
            .unwrap();
        let (ip_udp, floor) = if ipv6 { (48, 1338) } else { (28, 1318) };
        let wire = req.len() + ip_udp;
        assert!(
            wire <= floor,
            "{}: hybrid SessionRequest is {wire} bytes, above the {floor}-byte floor",
            if ipv6 { "IPv6" } else { "IPv4" }
        );
        assert_eq!(
            alice.version(),
            4,
            "the request still selects ML-KEM-768"
        );
    }
}