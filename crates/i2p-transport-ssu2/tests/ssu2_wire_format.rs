//! SSU2 wire-format regression tests.
//!
//! - **Golden vectors**: a complete SessionRequest -> SessionCreated ->
//!   SessionConfirmed exchange, with fragmentation, Retry and TokenRequest among its
//!   companions, generated independently by `gen_ssu2_handshake_vectors.py`, a
//!   from-scratch Python implementation checked against RFC 7748 (X25519), RFC 8439
//!   (ChaCha20/Poly1305/AEAD) and RFC 5869 (HKDF).
//! - **Spec-Bob and Spec-Alice**: our implementation driven against a hand-rolled,
//!   specification-faithful counterpart.
//! - **Round-trip and negative tests**: data-phase key agreement, fragmentation, token
//!   and Retry flow, a bad MAC, the wrong static key and a bad fragment order.

use i2p_crypto::{
    chacha20_xor, header_mask, hkdf_sha256, x25519_agree, NoiseXkState, SSU2_PROTOCOL_NAME,
};
use i2p_transport_ssu2::handshake_spec::{
    build_retry, build_token_request, parse_retry, parse_token_request, HandshakeError,
    InitiatorHandshake, ResponderHandshake, SessionCreated, SSU2_NET_ID,
};
use i2p_transport_ssu2::wire::{BlockParser, BlockType, Header, MessageType};
use x25519_dalek::{PublicKey, StaticSecret};

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).unwrap()
}

// The fixed test material below is shared by the golden and cross-checked cases.

fn alice_s() -> StaticSecret {
    StaticSecret::from([0x01u8; 32])
}
fn bob_s() -> StaticSecret {
    StaticSecret::from([0x02u8; 32])
}
fn x_sec() -> StaticSecret {
    StaticSecret::from([0x03u8; 32])
}
fn y_sec() -> StaticSecret {
    StaticSecret::from([0x04u8; 32])
}
const BOB_INTRO: [u8; 32] = [0x05; 32];
const ALICE_SOURCE: u64 = 0x0102030405060708;
const BOB_SOURCE: u64 = 0x1112131415161718;
const NOW_MS: u64 = 1789123456789;
const REQ_DEST: u64 = 0x2122232425262728;
const REQ_PKT: u32 = 0x31323334;
const TOKEN: u64 = 0x4142434445464748;
const CREATED_PKT: u32 = 0x51525354;
const RETRY_PKT: u32 = 0x71727374;
const RETRY_TOKEN: u64 = 0x8182838485868788;
const TOKREQ_PKT: u32 = 0x83848586;
const PEER_ADDR: &str = "127.0.0.1:41234";

// These golden datagrams were produced by `gen_ssu2_handshake_vectors.py`.
const SESSION_REQUEST: &str = "7e24f569391999d778b95fa0f58dcbe0d9319820aa2a1734ccb3b4a66acc5497343532d2fc1f99a5c2b89727571182033d45530a7d5947fc68b397dbad8a68a0f12abc950f0a120c48b7968f5e37ab4e1ea310b1c323773e66c374bf1b7460c93fcacdf4c15b503da2f88edbc4b4e6c17b423f768245e1";
const SESSION_CREATED: &str = "72a9a4a8a33111a027fbd21d069a9ab01240c129ebaa84628ba4883022ef5bc840a32e9a3476749bc5c4daae4ef739b97a07f0e91258db4a214e215c8b63cb44458417898a79dcde333c775e1cda91ff9bbdd78ec1b702b8a5051247d883f41abf920dc101147a771a0272244ca5c59ee2750c8acfc26775842b3b87130ab17e9aabc53b4b28acaba494b25eb00b9b1ff087a39672e1730dc3694771b077c37f";
const SESSION_CONFIRMED: &str = "5f7fe38efaf93eedcd4108f7fe56b575ca7c61b024061521a98bd9d72b8563382de7394efdee726c991a4f984b1be5480a6e0b7d21c9872199afafb8d5ea9cf11ad253ecb2dd485e2d25a53bde757e21f30a2b500a562bbd0d4266c6ea2eaf5814baae53a5ceb88ead5d96526be86d80d91e2e815bc3dae112f1baf0c0a918940f1bd3d487ceafd8516ef9dbafe6cbd535574eaa80ac97983e29f46daf2a494ff0111825db7a4074e4aa2c9c418af626b1df17475f";
const FRAG1: &str = "4b9258f1c91da2f6d7b2636ca1fccbd3ca7c61b024061521a98bd9d72b8563382de7394efdee726c991a4f984b1be5485358210d2698736bbe5e5ed8979aa4bc1ad2fbecb2d97c42596979df72f10a8d27f6e77476523f41d90e1a6246aa3bf460e662b7b9cacc9299914af6076cd96c0da262e567c7cedd46bd06142c2d8cf8bbc71ff09bca9bc4a5a2a5bf03623f79612b028e7ca883e46ae508c903aedde304cd5441c72d8bbe71ea639d922af7";
const FRAG2: &str = "77e568cd0c4e59f54868ac22bf8d1b9b3c12589291492f22ee9c39b20c180a3974d9d0d12e8da8329e0844ed93421299bc33bd70cc96845653dc197f9d039a26c54cae38679a46fd6c9a9a74c512ee383c64f69b2f73b5efb70bf70e701586aad1a1217f45492b1395204fe53a158e2c6d79700c8207ab2f730d407ec981";
const RETRY: &str = "c9c132b9aa4d1c7f3c17eb81a3672f48c9218830ba3a07240c737466aa0c94570ea0bf5f4e9eedb3fa6696637c55916843bae5c139056bfd2af42ea4f7586cbdf275226e6c271465fca55ae96d1a310c57f9b10051a0d018f4bfdc7de359c0857d208631522b2cda";
const TOKEN_REQUEST: &str = "14590473cc3445df5efc2657c1254272d9319820aa2a173484f4f2e32e8f16d6af5dfae597fcd6aaef1523b71df0232f069f367d4a8ed42a2287b2e79b2392af460c25179840f6ec05";
const KEYDATA_AB: &str = "ab47b75356c40997c8436317364b6e5a515b3d6e6b66cd124ba48cd4f5a15b562bcdcf619ef8ef13ebbee294f7e0287eef80e42e5cad112c3770473bbf877190";

fn ri_96() -> Vec<u8> {
    (0..96).map(|i| (i * 13 + 7) as u8).collect()
}

fn ri_200() -> Vec<u8> {
    (0..200).map(|i| (i * 29 + 3) as u8).collect()
}

/// Runs the request and SessionCreated exchange using the fixed golden parameters.
fn run_to_created() -> (InitiatorHandshake, ResponderHandshake, SessionCreated) {
    let mut alice = InitiatorHandshake::new(
        alice_s(),
        PublicKey::from(&alice_s()),
        PublicKey::from(&bob_s()),
        BOB_INTRO,
        ALICE_SOURCE,
    );
    let mut bob = ResponderHandshake::new(
        bob_s(),
        PublicKey::from(&bob_s()),
        BOB_INTRO,
        BOB_SOURCE,
    );

    let req = alice
        .build_session_request(x_sec(), REQ_DEST, REQ_PKT, TOKEN, NOW_MS, 29)
        .unwrap();
    bob.process_session_request(&req, |t| t == TOKEN).unwrap();
    let created = bob
        .build_session_created(
            y_sec(),
            CREATED_PKT,
            NOW_MS,
            PEER_ADDR.parse().unwrap(),
            61,
        )
        .unwrap();
    let sc = alice.process_session_created(&created).unwrap();
    (alice, bob, sc)
}

// The golden cases open the suite, checking both roles against fixed bytes.

#[test]
fn golden_full_exchange() {
    let mut alice = InitiatorHandshake::new(
        alice_s(),
        PublicKey::from(&alice_s()),
        PublicKey::from(&bob_s()),
        BOB_INTRO,
        ALICE_SOURCE,
    );
    let mut bob = ResponderHandshake::new(
        bob_s(),
        PublicKey::from(&bob_s()),
        BOB_INTRO,
        BOB_SOURCE,
    );

    let req = alice
        .build_session_request(x_sec(), REQ_DEST, REQ_PKT, TOKEN, NOW_MS, 29)
        .unwrap();
    assert_eq!(req, h(SESSION_REQUEST), "SessionRequest golden bytes");

    let parsed = bob.process_session_request(&req, |t| t == TOKEN).unwrap();
    assert_eq!(parsed.source_conn_id, ALICE_SOURCE);
    assert_eq!(parsed.token, TOKEN);
    assert_eq!(parsed.now_secs, 0x6aa3db81);

    let created = bob
        .build_session_created(
            y_sec(),
            CREATED_PKT,
            NOW_MS,
            PEER_ADDR.parse().unwrap(),
            61,
        )
        .unwrap();
    assert_eq!(created, h(SESSION_CREATED), "SessionCreated golden bytes");

    let sc = alice.process_session_created(&created).unwrap();
    assert_eq!(sc.source_conn_id, BOB_SOURCE);
    assert_eq!(
        sc.new_token, None,
        "SessionCreated carries no token block (SSU-20): the token comes in the first data packet"
    );
    assert_eq!(sc.address, Some(PEER_ADDR.parse().unwrap()));

    let frags = alice.build_session_confirmed(&ri_96(), NOW_MS, 160, 0).unwrap();
    assert_eq!(frags.len(), 1);
    assert_eq!(frags[0], h(SESSION_CONFIRMED), "SessionConfirmed golden bytes");

    let refs: Vec<&[u8]> = frags.iter().map(|v| v.as_slice()).collect();
    let done = bob.process_session_confirmed(&refs).unwrap();
    assert_eq!(done.router_info, ri_96());
    assert_eq!(done.s, PublicKey::from(&alice_s()));

    // For the data-phase keys, Alice's send key equals Bob's receive key and the
    // reverse holds too, matching the golden `ab` material.
    let (a_send, a_recv) = alice.data_phase_keys().unwrap();
    let (b_send, b_recv) = bob.data_phase_keys().unwrap();
    assert_eq!(a_send, b_recv);
    assert_eq!(a_recv, b_send);
    assert_eq!(a_send.to_vec(), h(KEYDATA_AB));
}

#[test]
fn golden_fragmented_session_confirmed() {
    let (mut alice, mut bob, _) = run_to_created();

    let frags = alice.build_session_confirmed(&ri_200(), NOW_MS, 160, 0).unwrap();
    assert_eq!(frags.len(), 2);
    assert_eq!(frags[0], h(FRAG1), "fragment 1 golden bytes");
    assert_eq!(frags[1], h(FRAG2), "fragment 2 golden bytes");

    let refs: Vec<&[u8]> = frags.iter().map(|v| v.as_slice()).collect();
    let done = bob.process_session_confirmed(&refs).unwrap();
    assert_eq!(done.router_info, ri_200());
    assert_eq!(done.s, PublicKey::from(&alice_s()));
}

#[test]
fn golden_retry_and_token_request() {
    // The Retry block is checked against its golden bytes and through a parse
    // round-trip.
    let d = build_retry(
        &BOB_INTRO,
        BOB_SOURCE,
        ALICE_SOURCE,
        RETRY_PKT,
        2,
        NOW_MS,
        PEER_ADDR.parse().unwrap(),
        None,
        Some(RETRY_TOKEN),
        37,
    );
    assert_eq!(d, h(RETRY), "Retry golden bytes");
    let info = parse_retry(&BOB_INTRO, &d).unwrap();
    assert_eq!(info.token, RETRY_TOKEN);
    assert_eq!(info.source_conn_id, BOB_SOURCE);
    assert_eq!(info.address, Some(PEER_ADDR.parse().unwrap()));
    assert_eq!(info.termination_reason, None);
    assert_eq!(info.now_secs, 0x6aa3db81);

    // Here the Retry carries a termination reason to report clock skew.
    let d = build_retry(
        &BOB_INTRO,
        BOB_SOURCE,
        ALICE_SOURCE,
        RETRY_PKT,
        2,
        NOW_MS,
        PEER_ADDR.parse().unwrap(),
        Some(7),
        None, // The token is zero.
        40,
    );
    let info = parse_retry(&BOB_INTRO, &d).unwrap();
    assert_eq!(info.token, 0);
    assert_eq!(info.termination_reason, Some(7));

    // TokenRequest is likewise checked against golden bytes and a parse round-trip.
    let d = build_token_request(&BOB_INTRO, ALICE_SOURCE, BOB_SOURCE, TOKREQ_PKT, 2, NOW_MS);
    assert_eq!(d, h(TOKEN_REQUEST), "TokenRequest golden bytes");
    let info = parse_token_request(&BOB_INTRO, &d).unwrap();
    assert_eq!(info.source_conn_id, ALICE_SOURCE);
    assert_eq!(info.now_secs, 0x6aa3db81);
}

// The specification-faithful Bob below cross-checks the responder side of the exchange.

/// A hand-rolled, specification-faithful Bob, following `ProcessSessionRequest`, which
/// returns the post-request Noise state together with the plaintext header and headerX.
fn spec_bob_process_request(
    bob_sec: &StaticSecret,
    bob_pub: &PublicKey,
    intro: &[u8; 32],
    datagram: &[u8],
) -> ([u8; 16], Vec<u8>, NoiseXkState) {
    let len = datagram.len();
    let m0 = header_mask(intro, &datagram[len - 24..len - 12].try_into().unwrap());
    let m1 = header_mask(intro, &datagram[len - 12..].try_into().unwrap());
    let mut hbytes: [u8; 16] = datagram[..16].try_into().unwrap();
    for i in 0..8 {
        hbytes[i] ^= m0[i];
        hbytes[8 + i] ^= m1[i];
    }
    assert_eq!(hbytes[12], MessageType::SessionRequest as u8);
    assert_eq!(hbytes[13], 2); // This byte is the version.
    assert_eq!(hbytes[14], SSU2_NET_ID);

    let mut headerx = datagram[16..64].to_vec();
    chacha20_xor(intro, &[0u8; 12], &mut headerx);

    let mut noise = NoiseXkState::new_with_protocol(bob_pub, SSU2_PROTOCOL_NAME);
    noise.mix_hash2(&hbytes, &headerx[..16]); // This mixes the handshake hash hs1.
    noise.mix_hash(&headerx[16..]); // This mixes the initiator's ephemeral key, aepk.
    let x: [u8; 32] = headerx[16..48].try_into().unwrap();
    noise.mix_key(&x25519_agree(bob_sec, &PublicKey::from(x)));

    let plain = noise.decrypt(&datagram[64..]).expect("spec bob: request AEAD");
    let mut blocks = BlockParser::new(&plain);
    assert_eq!(
        blocks.next().unwrap().unwrap().block_type(),
        Some(BlockType::DateTime)
    );
    noise.mix_hash(&datagram[64..]);
    (hbytes, headerx, noise)
}

#[test]
fn alice_against_spec_bob() {
    let mut alice = InitiatorHandshake::new(
        alice_s(),
        PublicKey::from(&alice_s()),
        PublicKey::from(&bob_s()),
        BOB_INTRO,
        ALICE_SOURCE,
    );
    let req = alice
        .build_session_request(x_sec(), REQ_DEST, REQ_PKT, TOKEN, NOW_MS, 29)
        .unwrap();

    // The specification-faithful Bob processes the request.
    let (_req_hdr, req_hx, mut noise) =
        spec_bob_process_request(&bob_s(), &PublicKey::from(&bob_s()), &BOB_INTRO, &req);

    // The specification-faithful Bob then builds SessionCreated.
    let y_pub = PublicKey::from(&y_sec());
    let mut kh2 = [0u8; 32];
    hkdf_sha256(&noise.ck(), b"", b"SessCreateHeader", &mut kh2).unwrap();
    let header = Header::new(ALICE_SOURCE, CREATED_PKT, MessageType::SessionCreated, [2, 2, 0]);
    let mut headerx = [0u8; 48];
    headerx[..8].copy_from_slice(&BOB_SOURCE.to_le_bytes());
    headerx[16..].copy_from_slice(y_pub.as_bytes());
    noise.mix_hash2(&header.encode(), &headerx[..16]); // This mixes the handshake hash hs2.
    noise.mix_hash(&headerx[16..]); // This mixes the responder's ephemeral key, bepk.
    let x: [u8; 32] = req_hx[16..48].try_into().unwrap();
    noise.mix_key(&x25519_agree(&y_sec(), &PublicKey::from(x)));

    let mut payload = Vec::new();
    payload.extend_from_slice(&[0, 0, 4]);
    payload.extend_from_slice(&0x6aa3db81u32.to_be_bytes()); // These bytes form the DateTime block.
    payload.extend_from_slice(&[BlockType::Address as u8, 0, 6]);
    payload.extend_from_slice(&41234u16.to_be_bytes());
    payload.extend_from_slice(&[127, 0, 0, 1]);
    payload.extend_from_slice(&[BlockType::Padding as u8, 0, 61]);
    payload.extend(std::iter::repeat_n(0u8, 61));
    let enc = noise.encrypt(&payload).unwrap();
    let m0 = header_mask(&BOB_INTRO, &enc[enc.len() - 24..enc.len() - 12].try_into().unwrap());
    let m1 = header_mask(&kh2, &enc[enc.len() - 12..].try_into().unwrap());
    let masked = header.masked(&m0, &m1);
    let mut headerx_obf = headerx;
    chacha20_xor(&kh2, &[0u8; 12], &mut headerx_obf);
    noise.mix_hash(&enc);
    let mut created = Vec::new();
    created.extend_from_slice(&masked.encode());
    created.extend_from_slice(&headerx_obf);
    created.extend_from_slice(&enc);

    // Our Alice processes the SessionCreated.
    let sc = alice.process_session_created(&created).unwrap();
    assert_eq!(sc.source_conn_id, BOB_SOURCE);
    assert_eq!(sc.address, Some(PEER_ADDR.parse().unwrap()));

    // Our Alice then builds SessionConfirmed.
    let frags = alice.build_session_confirmed(&ri_96(), NOW_MS, 160, 0).unwrap();
    assert_eq!(frags.len(), 1);
    let confirmed = &frags[0];

    // The specification-faithful Bob processes SessionConfirmed.
    let mut kh2c = [0u8; 32];
    hkdf_sha256(&noise.ck(), b"", b"SessionConfirmed", &mut kh2c).unwrap();
    let len = confirmed.len();
    let m0 = header_mask(&BOB_INTRO, &confirmed[len - 24..len - 12].try_into().unwrap());
    let m1 = header_mask(&kh2c, &confirmed[len - 12..].try_into().unwrap());
    let mut hbytes: [u8; 16] = confirmed[..16].try_into().unwrap();
    for i in 0..8 {
        hbytes[i] ^= m0[i];
        hbytes[8 + i] ^= m1[i];
    }
    assert_eq!(hbytes[12], MessageType::SessionConfirmed as u8);
    assert_eq!(u32::from_be_bytes(hbytes[8..12].try_into().unwrap()), 0);
    noise.mix_hash(&hbytes);
    let s_bytes = noise.decrypt(&confirmed[16..64]).unwrap();
    noise.mix_hash(&confirmed[16..64]);
    let s: [u8; 32] = s_bytes.as_slice().try_into().unwrap();
    let s_pub = PublicKey::from(s);
    assert_eq!(s_pub, PublicKey::from(&alice_s()));
    noise.mix_key(&x25519_agree(&y_sec(), &s_pub));
    let plain = noise.decrypt(&confirmed[64..]).unwrap();
    let mut blocks = BlockParser::new(&plain);
    let ri_block = blocks.next().unwrap().unwrap();
    assert_eq!(ri_block.block_type(), Some(BlockType::RouterInfo));
    assert_eq!(ri_block.data[0], 0); // This byte is the flag.
    assert_eq!(ri_block.data[1], 1); // This byte is the fragment index.
    assert_eq!(&ri_block.data[2..], ri_96().as_slice());

    // The data-phase keys of the specification-faithful Bob must mirror Alice's.
    let (spec_send, spec_recv) = {
        let mut keydata = [0u8; 64];
        hkdf_sha256(&noise.ck(), b"", b"", &mut keydata).unwrap();
        let mut ab = [0u8; 64];
        hkdf_sha256(&keydata[..32], b"", b"HKDFSSU2DataKeys", &mut ab).unwrap();
        let mut ba = [0u8; 64];
        hkdf_sha256(&keydata[32..], b"", b"HKDFSSU2DataKeys", &mut ba).unwrap();
        (ba, ab)
    };
    let (a_send, a_recv) = alice.data_phase_keys().unwrap();
    assert_eq!(a_send, spec_recv);
    assert_eq!(a_recv, spec_send);
}

// The specification-faithful Alice below cross-checks the initiator side of the
// exchange.

/// A hand-rolled, specification-faithful Alice that builds a SessionRequest.
fn spec_alice_build_request(
    bob_pub: &PublicKey,
    intro: &[u8; 32],
    x: &StaticSecret,
    dest_conn: u64,
    packet_num: u32,
    token: u64,
    noise: &mut NoiseXkState,
) -> Vec<u8> {
    let header = Header::new(dest_conn, packet_num, MessageType::SessionRequest, [2, 2, 0]);
    let mut headerx = [0u8; 48];
    headerx[..8].copy_from_slice(&ALICE_SOURCE.to_le_bytes());
    headerx[8..16].copy_from_slice(&token.to_le_bytes());
    headerx[16..].copy_from_slice(PublicKey::from(x).as_bytes());
    noise.mix_hash2(&header.encode(), &headerx[..16]);
    noise.mix_hash(&headerx[16..]);
    noise.mix_key(&x25519_agree(x, bob_pub));

    let mut payload = Vec::new();
    payload.extend_from_slice(&[0, 0, 4]);
    payload.extend_from_slice(&0x6aa3db81u32.to_be_bytes());
    payload.extend_from_slice(&[BlockType::Padding as u8, 0, 29]);
    payload.extend(std::iter::repeat_n(0u8, 29));
    let enc = noise.encrypt(&payload).unwrap();
    let m0 = header_mask(intro, &enc[enc.len() - 24..enc.len() - 12].try_into().unwrap());
    let m1 = header_mask(intro, &enc[enc.len() - 12..].try_into().unwrap());
    let masked = header.masked(&m0, &m1);
    let mut headerx_obf = headerx;
    chacha20_xor(intro, &[0u8; 12], &mut headerx_obf);
    noise.mix_hash(&enc);
    let mut d = Vec::new();
    d.extend_from_slice(&masked.encode());
    d.extend_from_slice(&headerx_obf);
    d.extend_from_slice(&enc);
    d
}

#[test]
fn spec_alice_against_bob() {
    let mut noise_a = NoiseXkState::new_with_protocol(&PublicKey::from(&bob_s()), SSU2_PROTOCOL_NAME);
    let req = spec_alice_build_request(
        &PublicKey::from(&bob_s()),
        &BOB_INTRO,
        &x_sec(),
        REQ_DEST,
        REQ_PKT,
        TOKEN,
        &mut noise_a,
    );

    // Our Bob processes that request.
    let mut bob = ResponderHandshake::new(
        bob_s(),
        PublicKey::from(&bob_s()),
        BOB_INTRO,
        BOB_SOURCE,
    );
    let parsed = bob.process_session_request(&req, |t| t == TOKEN).unwrap();
    assert_eq!(parsed.source_conn_id, ALICE_SOURCE);
    assert_eq!(parsed.token, TOKEN);

    // Our Bob then builds SessionCreated.
    let created = bob
        .build_session_created(
            y_sec(),
            CREATED_PKT,
            NOW_MS,
            PEER_ADDR.parse().unwrap(),
            61,
        )
        .unwrap();

    // The specification-faithful Alice processes SessionCreated.
    let y_pub = PublicKey::from(&y_sec());
    let mut kh2 = [0u8; 32];
    hkdf_sha256(&noise_a.ck(), b"", b"SessCreateHeader", &mut kh2).unwrap();
    let len = created.len();
    let m0 = header_mask(&BOB_INTRO, &created[len - 24..len - 12].try_into().unwrap());
    let m1 = header_mask(&kh2, &created[len - 12..].try_into().unwrap());
    let mut hbytes: [u8; 16] = created[..16].try_into().unwrap();
    for i in 0..8 {
        hbytes[i] ^= m0[i];
        hbytes[8 + i] ^= m1[i];
    }
    assert_eq!(hbytes[12], MessageType::SessionCreated as u8);
    let mut headerx = created[16..64].to_vec();
    chacha20_xor(&kh2, &[0u8; 12], &mut headerx);
    noise_a.mix_hash2(&hbytes, &headerx[..16]);
    noise_a.mix_hash(&headerx[16..]);
    noise_a.mix_key(&x25519_agree(&x_sec(), &y_pub));
    let plain = noise_a.decrypt(&created[64..]).unwrap();
    noise_a.mix_hash(&created[64..]);
    let mut blocks = BlockParser::new(&plain);
    assert_eq!(
        blocks.next().unwrap().unwrap().block_type(),
        Some(BlockType::DateTime)
    );

    // The specification-faithful Alice builds SessionConfirmed.
    let mut kh2c = [0u8; 32];
    hkdf_sha256(&noise_a.ck(), b"", b"SessionConfirmed", &mut kh2c).unwrap();
    let header = Header::new(BOB_SOURCE, 0, MessageType::SessionConfirmed, [0x01, 0, 0]);
    noise_a.mix_hash(&header.encode());
    let part1 = noise_a.encrypt(PublicKey::from(&alice_s()).as_bytes()).unwrap();
    noise_a.mix_hash(&part1);
    noise_a.mix_key(&x25519_agree(&alice_s(), &y_pub));
    // The second part carries the RouterInfo block and padding up to 112 bytes.
    let mut part2 = Vec::new();
    part2.push(BlockType::RouterInfo as u8);
    part2.extend_from_slice(&((ri_96().len() + 2) as u16).to_be_bytes());
    part2.extend_from_slice(&[0, 1]);
    part2.extend_from_slice(&ri_96());
    part2.push(BlockType::Padding as u8);
    part2.extend_from_slice(&8u16.to_be_bytes());
    part2.extend(std::iter::repeat_n(0u8, 8));
    let part2_enc = noise_a.encrypt(&part2).unwrap();
    noise_a.mix_hash(&part2_enc);
    let m0 = header_mask(&BOB_INTRO, &part2_enc[part2_enc.len() - 24..part2_enc.len() - 12].try_into().unwrap());
    let m1 = header_mask(&kh2c, &part2_enc[part2_enc.len() - 12..].try_into().unwrap());
    let masked = header.masked(&m0, &m1);
    let mut confirmed = Vec::new();
    confirmed.extend_from_slice(&masked.encode());
    confirmed.extend_from_slice(&part1);
    confirmed.extend_from_slice(&part2_enc);

    // Our Bob processes SessionConfirmed.
    let done = bob.process_session_confirmed(&[confirmed.as_slice()]).unwrap();
    assert_eq!(done.router_info, ri_96());
    assert_eq!(done.s, PublicKey::from(&alice_s()));

    // The keys from both sides must agree.
    let (a_send, a_recv) = {
        let mut keydata = [0u8; 64];
        hkdf_sha256(&noise_a.ck(), b"", b"", &mut keydata).unwrap();
        let mut ab = [0u8; 64];
        hkdf_sha256(&keydata[..32], b"", b"HKDFSSU2DataKeys", &mut ab).unwrap();
        let mut ba = [0u8; 64];
        hkdf_sha256(&keydata[32..], b"", b"HKDFSSU2DataKeys", &mut ba).unwrap();
        (ab, ba)
    };
    let (b_send, b_recv) = bob.data_phase_keys().unwrap();
    assert_eq!(a_send, b_recv);
    assert_eq!(a_recv, b_send);
}

// The negative cases below probe how each side refuses what cannot be trusted.

#[test]
fn token_rejection_and_retry_flow() {
    let mut alice = InitiatorHandshake::new(
        alice_s(),
        PublicKey::from(&alice_s()),
        PublicKey::from(&bob_s()),
        BOB_INTRO,
        ALICE_SOURCE,
    );
    let mut bob = ResponderHandshake::new(
        bob_s(),
        PublicKey::from(&bob_s()),
        BOB_INTRO,
        BOB_SOURCE,
    );

    // With the wrong token Bob rejects the request, and Alice learns a fresh token from
    // the Retry.
    let req = alice
        .build_session_request(x_sec(), REQ_DEST, REQ_PKT, 0xDEADBEEFDEADBEEF, NOW_MS, 29)
        .unwrap();
    let err = bob
        .process_session_request(&req, |t| t == TOKEN)
        .unwrap_err();
    assert_eq!(err, HandshakeError::TokenRejected);

    let retry = build_retry(
        &BOB_INTRO,
        BOB_SOURCE,
        ALICE_SOURCE,
        RETRY_PKT,
        2,
        NOW_MS,
        PEER_ADDR.parse().unwrap(),
        None,
        Some(TOKEN),
        37,
    );
    let info = parse_retry(&BOB_INTRO, &retry).unwrap();
    assert_eq!(info.token, TOKEN);

    // Alice sends again with the new token and, as the protocol demands, a fresh
    // ephemeral key.
    let req2 = alice
        .build_session_request(StaticSecret::from([0x13u8; 32]), REQ_DEST, 0x99999999, TOKEN, NOW_MS, 29)
        .unwrap();
    let parsed = bob.process_session_request(&req2, |t| t == TOKEN).unwrap();
    assert_eq!(parsed.token, TOKEN);

    // The handshake is carried to completion to prove that the state remains
    // consistent.
    let created = bob
        .build_session_created(
            StaticSecret::from([0x14u8; 32]),
            CREATED_PKT,
            NOW_MS,
            PEER_ADDR.parse().unwrap(),
            32,
        )
        .unwrap();
    alice.process_session_created(&created).unwrap();
}

#[test]
fn wrong_static_key_fails_request() {
    let mut alice = InitiatorHandshake::new(
        alice_s(),
        PublicKey::from(&alice_s()),
        PublicKey::from(&StaticSecret::from([0x77u8; 32])), // This is the wrong static key for Bob.
        BOB_INTRO,
        ALICE_SOURCE,
    );
    let mut bob = ResponderHandshake::new(
        bob_s(),
        PublicKey::from(&bob_s()),
        BOB_INTRO,
        BOB_SOURCE,
    );
    let req = alice
        .build_session_request(x_sec(), REQ_DEST, REQ_PKT, TOKEN, NOW_MS, 29)
        .unwrap();
    assert_eq!(
        bob.process_session_request(&req, |_| true).unwrap_err(),
        HandshakeError::BadAead
    );
}

#[test]
fn corrupted_mac_fails() {
    let mut alice = InitiatorHandshake::new(
        alice_s(),
        PublicKey::from(&alice_s()),
        PublicKey::from(&bob_s()),
        BOB_INTRO,
        ALICE_SOURCE,
    );
    let mut bob = ResponderHandshake::new(
        bob_s(),
        PublicKey::from(&bob_s()),
        BOB_INTRO,
        BOB_SOURCE,
    );
    let mut req = alice
        .build_session_request(x_sec(), REQ_DEST, REQ_PKT, TOKEN, NOW_MS, 29)
        .unwrap();
    // One ciphertext byte is corrupted outside the mask windows: the payload starts at
    // 64, while the windows cover the last 24 bytes of the datagram.
    req[69] ^= 0x01;
    assert_eq!(
        bob.process_session_request(&req, |_| true).unwrap_err(),
        HandshakeError::BadAead
    );
}

#[test]
fn wrong_type_rejected() {
    let mut alice = InitiatorHandshake::new(
        alice_s(),
        PublicKey::from(&alice_s()),
        PublicKey::from(&bob_s()),
        BOB_INTRO,
        ALICE_SOURCE,
    );
    let mut bob = ResponderHandshake::new(
        bob_s(),
        PublicKey::from(&bob_s()),
        BOB_INTRO,
        BOB_SOURCE,
    );
    let mut req = alice
        .build_session_request(x_sec(), REQ_DEST, REQ_PKT, TOKEN, NOW_MS, 29)
        .unwrap();

    // The masked type bit is flipped on the wire; because the receiver XORs the mask
    // back on, it deterministically observes type 1 instead of 0.
    req[12] ^= 0x01;
    assert_eq!(
        bob.process_session_request(&req, |_| true).unwrap_err(),
        HandshakeError::WrongType {
            expected: MessageType::SessionRequest as u8,
            got: MessageType::SessionRequest as u8 ^ 1,
        }
    );

    // The same trick is applied to the golden SessionCreated presented to Alice.
    let mut created = h(SESSION_CREATED);
    created[12] ^= 0x01;
    let err = alice.process_session_created(&created).unwrap_err();
    assert_eq!(
        err,
        HandshakeError::WrongType {
            expected: MessageType::SessionCreated as u8,
            got: MessageType::SessionCreated as u8 ^ 1,
        }
    );
}

#[test]
fn fragment_order_checked() {
    let (mut alice, mut bob, _) = run_to_created();
    let frags = alice.build_session_confirmed(&ri_200(), NOW_MS, 160, 0).unwrap();
    assert_eq!(frags.len(), 2);

    // With the fragments reversed, the first carries fragment index 1, and it is
    // rejected.
    let refs: Vec<&[u8]> = vec![frags[1].as_slice(), frags[0].as_slice()];
    assert_eq!(
        bob.process_session_confirmed(&refs).unwrap_err(),
        HandshakeError::BadFragmentIndex { got: 1 }
    );

    // Only one fragment is supplied for an exchange that demands two.
    let mut bob2 = ResponderHandshake::new(
        bob_s(),
        PublicKey::from(&bob_s()),
        BOB_INTRO,
        BOB_SOURCE,
    );
    let mut alice2 = InitiatorHandshake::new(
        alice_s(),
        PublicKey::from(&alice_s()),
        PublicKey::from(&bob_s()),
        BOB_INTRO,
        ALICE_SOURCE,
    );
    let req = alice2
        .build_session_request(x_sec(), REQ_DEST, REQ_PKT, TOKEN, NOW_MS, 29)
        .unwrap();
    bob2.process_session_request(&req, |t| t == TOKEN).unwrap();
    bob2.build_session_created(y_sec(), CREATED_PKT, NOW_MS, PEER_ADDR.parse().unwrap(), 61)
        .unwrap();
    let refs: Vec<&[u8]> = vec![frags[0].as_slice()];
    assert_eq!(
        bob2.process_session_confirmed(&refs).unwrap_err(),
        HandshakeError::FragmentCountMismatch
    );
}

#[test]
fn non_zero_packet_num_rejected() {
    // The specification-faithful Alice builds a SessionConfirmed whose packetNum is not
    // 0.
    let mut noise_a = NoiseXkState::new_with_protocol(&PublicKey::from(&bob_s()), SSU2_PROTOCOL_NAME);
    let _ = spec_alice_build_request(
        &PublicKey::from(&bob_s()),
        &BOB_INTRO,
        &x_sec(),
        REQ_DEST,
        REQ_PKT,
        TOKEN,
        &mut noise_a,
    );
    let y_pub = PublicKey::from(&y_sec());
    noise_a.mix_key(&x25519_agree(&x_sec(), &y_pub));
    let mut kh2c = [0u8; 32];
    hkdf_sha256(&noise_a.ck(), b"", b"SessionConfirmed", &mut kh2c).unwrap();
    let header = Header::new(BOB_SOURCE, 0x00000007, MessageType::SessionConfirmed, [0x01, 0, 0]);
    noise_a.mix_hash(&header.encode());
    let part1 = noise_a.encrypt(PublicKey::from(&alice_s()).as_bytes()).unwrap();
    noise_a.mix_hash(&part1);
    noise_a.mix_key(&x25519_agree(&alice_s(), &y_pub));
    let mut part2 = Vec::new();
    part2.extend_from_slice(&[BlockType::RouterInfo as u8, 0, 5, 0, 1, b'a', b'b', b'c']);
    part2.push(BlockType::Padding as u8);
    part2.extend_from_slice(&0u16.to_be_bytes());
    let part2_enc = noise_a.encrypt(&part2).unwrap();
    let m0 = header_mask(&BOB_INTRO, &part2_enc[part2_enc.len() - 24..part2_enc.len() - 12].try_into().unwrap());
    let m1 = header_mask(&kh2c, &part2_enc[part2_enc.len() - 12..].try_into().unwrap());
    let masked = header.masked(&m0, &m1);
    let mut confirmed = Vec::new();
    confirmed.extend_from_slice(&masked.encode());
    confirmed.extend_from_slice(&part1);
    confirmed.extend_from_slice(&part2_enc);

    let mut bob = ResponderHandshake::new(
        bob_s(),
        PublicKey::from(&bob_s()),
        BOB_INTRO,
        BOB_SOURCE,
    );
    let mut alice = InitiatorHandshake::new(
        alice_s(),
        PublicKey::from(&alice_s()),
        PublicKey::from(&bob_s()),
        BOB_INTRO,
        ALICE_SOURCE,
    );
    let req = alice
        .build_session_request(x_sec(), REQ_DEST, REQ_PKT, TOKEN, NOW_MS, 29)
        .unwrap();
    bob.process_session_request(&req, |t| t == TOKEN).unwrap();
    let created = bob
        .build_session_created(y_sec(), CREATED_PKT, NOW_MS, PEER_ADDR.parse().unwrap(), 61)
        .unwrap();
    let _ = alice.process_session_created(&created).unwrap();
    assert_eq!(
        bob.process_session_confirmed(&[confirmed.as_slice()]).unwrap_err(),
        HandshakeError::NonZeroPacketNum
    );
}

/// A forged `SessionCreated` must not touch the pending handshake. The transcript
/// advances on a clone and is committed only once every AEAD tag has verified, so
/// the genuine answer still completes the exchange; before, a single flipped bit
/// left Alice unable to open it.
#[test]
fn a_forged_session_created_does_not_break_the_handshake() {
    let mut alice = InitiatorHandshake::new(
        alice_s(),
        PublicKey::from(&alice_s()),
        PublicKey::from(&bob_s()),
        BOB_INTRO,
        ALICE_SOURCE,
    );
    let mut bob = ResponderHandshake::new(
        bob_s(),
        PublicKey::from(&bob_s()),
        BOB_INTRO,
        BOB_SOURCE,
    );
    let req = alice
        .build_session_request(x_sec(), REQ_DEST, REQ_PKT, TOKEN, NOW_MS, 29)
        .unwrap();
    bob.process_session_request(&req, |t| t == TOKEN).unwrap();
    let created = bob
        .build_session_created(y_sec(), CREATED_PKT, NOW_MS, PEER_ADDR.parse().unwrap(), 61)
        .unwrap();

    // One byte of the encrypted payload is flipped: the header, and therefore the
    // message type, still parses, and only the AEAD tag fails.
    let mut forged = created.clone();
    forged[64] ^= 0x01;
    assert_eq!(
        alice.process_session_created(&forged).unwrap_err(),
        HandshakeError::BadAead
    );

    // The genuine packet must still verify against the untouched transcript.
    let sc = alice.process_session_created(&created).unwrap();
    assert_eq!(sc.source_conn_id, BOB_SOURCE);
    let frags = alice.build_session_confirmed(&ri_96(), NOW_MS, 160, 0).unwrap();
    let refs: Vec<&[u8]> = frags.iter().map(|v| v.as_slice()).collect();
    let done = bob.process_session_confirmed(&refs).unwrap();
    assert_eq!(done.router_info, ri_96());
}

/// The same holds for the responder: a forged `SessionConfirmed` fragment must
/// leave Bob's transcript and data-phase keys untouched.
#[test]
fn a_forged_session_confirmed_does_not_break_the_handshake() {
    let (mut alice, mut bob, _) = run_to_created();
    let frags = alice.build_session_confirmed(&ri_96(), NOW_MS, 160, 0).unwrap();
    let mut forged = frags[0].clone();
    forged[64] ^= 0x01;
    assert_eq!(
        bob.process_session_confirmed(&[forged.as_slice()]).unwrap_err(),
        HandshakeError::BadAead
    );
    assert!(bob.data_phase_keys().is_none(), "no keys before authentication");
    let refs: Vec<&[u8]> = frags.iter().map(|v| v.as_slice()).collect();
    let done = bob.process_session_confirmed(&refs).unwrap();
    assert_eq!(done.router_info, ri_96());
    let (a_send, a_recv) = alice.data_phase_keys().unwrap();
    let (b_send, b_recv) = bob.data_phase_keys().unwrap();
    assert_eq!(a_send, b_recv, "the genuine exchange still agrees on keys");
    assert_eq!(a_recv, b_send);
}