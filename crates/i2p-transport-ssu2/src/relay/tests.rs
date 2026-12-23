use super::*;

#[test]
fn relay_conn_ids_match_i2pd_introduce() {
    // The source connID is htobe64((nonce << 32) | nonce) and the destination
    // is its bitwise complement. On little-endian hosts htobe64 is a byte
    // swap, and headers write connIDs as raw host words, so the wire bytes
    // are the little-endian form of the source, equal to the big-endian form
    // of nonce followed by nonce.
    let (src, dst) = relay_conn_ids(0x0102_0304);
    assert_eq!(src.to_le_bytes(), [1, 2, 3, 4, 1, 2, 3, 4]);
    assert_eq!(dst, !src);
}

#[test]
fn relay_request_data_round_trip() {
    let req = RelayRequestEvent {
        flag: 0,
        nonce: 0x11223344,
        relay_tag: 0x55667788,
        ts_secs: 0x090A0B0C,
        ver: 2,
        endpoint: vec![0x7f, 0, 0, 1, 0x12, 0x34],
        signature: vec![0xEE; 64],
    };
    let data = relay_request_data(&req);
    assert_eq!(&data[0..4], &0x11223344u32.to_be_bytes());
    assert_eq!(&data[4..8], &0x55667788u32.to_be_bytes());
    assert_eq!(&data[8..12], &0x090A0B0Cu32.to_be_bytes());
    assert_eq!(data[12], 2);
    assert_eq!(data[13], 6);
    assert_eq!(&data[14..20], &[0x7f, 0, 0, 1, 0x12, 0x34]);
    assert_eq!(data.len(), 14 + 6 + 64);
}

#[test]
fn relay_outcomes_reject_loopback_private_and_v4_mapped_endpoints() {
    use ed25519_dalek::SigningKey;
    use i2p_crypto::sign::sign_bytes;
    use std::net::SocketAddr;

    let bob_hash = [0x11u8; 32];
    let charlie_hash = [0x22u8; 32];
    let alice_sk = SigningKey::from_bytes(&[0x33u8; 32]);
    let alice_vk = alice_sk.verifying_key().to_bytes();
    let charlie_sk = SigningKey::from_bytes(&[0x44u8; 32]);
    let charlie_vk = charlie_sk.verifying_key().to_bytes();

    for evil in [
        "127.0.0.1:5353",
        "192.168.0.1:1900",
        "10.0.0.5:2082",
        "[::1]:5353",
        "[::ffff:127.0.0.1]:5353",
    ] {
        let ep: SocketAddr = evil.parse().unwrap();
        let ep_bytes = crate::wire::address_data(ep);
        let nonce = 0x1234_5678u32;
        let tag = 0x9988_7766u32;
        let ts = 1_700_000_000u32;

        // Charlie RelayIntro must reject reserved Alice endpoints.
        let req_sig = sign_bytes(
            &alice_sk,
            &relay_request_signed_data(&bob_hash, &charlie_hash, nonce, tag, ts, 2, &ep_bytes),
        );
        let req = RelayRequestEvent {
            flag: 0,
            nonce,
            relay_tag: tag,
            ts_secs: ts,
            ver: 2,
            endpoint: ep_bytes.clone(),
            signature: req_sig.to_vec(),
        };
        let intro = RelayIntroEvent {
            flag: 0,
            alice_hash: [0x55u8; 32],
            data: relay_request_data(&req),
        };
        assert_eq!(
            charlie_intro_outcome(&intro, &bob_hash, &charlie_hash, Some(&alice_vk), true),
            CharlieIntroOutcome::Reject(RELAY_RESPONSE_CHARLIE_UNSUPPORTED_ADDRESS),
            "Charlie must reject non-routable RelayIntro endpoint {evil}"
        );

        // Alice RelayResponse must reject reserved Charlie endpoints.
        let resp_sig = sign_bytes(
            &charlie_sk,
            &relay_response_signed_data(&bob_hash, nonce, ts, 2, &ep_bytes),
        );
        let resp = RelayResponseEvent {
            flag: 0,
            code: RELAY_RESPONSE_ACCEPT,
            nonce,
            ts_secs: ts,
            ver: 2,
            endpoint: ep_bytes,
            signature: resp_sig.to_vec(),
            token: Some(0xABCD_EF01_2345_6789),
        };
        assert!(
            matches!(
                alice_relay_outcome(&resp, &bob_hash, &charlie_vk),
                AliceRelayOutcome::Invalid
            ),
            "Alice must reject non-routable RelayResponse endpoint {evil}"
        );
    }

    // A globally routable endpoint still succeeds for both Charlie and Alice.
    let ok_ep: SocketAddr = "93.184.216.7:2082".parse().unwrap();
    let ok_bytes = crate::wire::address_data(ok_ep);
    let nonce = 0xCAFE_BABEu32;
    let tag = 0x1111_2222u32;
    let ts = 1_700_000_000u32;
    let req_sig = sign_bytes(
        &alice_sk,
        &relay_request_signed_data(&bob_hash, &charlie_hash, nonce, tag, ts, 2, &ok_bytes),
    );
    let req = RelayRequestEvent {
        flag: 0,
        nonce,
        relay_tag: tag,
        ts_secs: ts,
        ver: 2,
        endpoint: ok_bytes.clone(),
        signature: req_sig.to_vec(),
    };
    let intro = RelayIntroEvent {
        flag: 0,
        alice_hash: [0x55u8; 32],
        data: relay_request_data(&req),
    };
    assert_eq!(
        charlie_intro_outcome(&intro, &bob_hash, &charlie_hash, Some(&alice_vk), true),
        CharlieIntroOutcome::Accept { endpoint: ok_ep }
    );
}
