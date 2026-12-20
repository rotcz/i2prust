#![no_main]
use libfuzzer_sys::fuzz_target;
use i2p_transport_ssu2::handshake_spec::ResponderHandshake;
use x25519_dalek::StaticSecret;

// Exercises the responder's SessionRequest processor against arbitrary bytes,
// so that no malformed request can disturb it.
fuzz_target!(|data: &[u8]| {
    let own_secret = StaticSecret::from([0x42u8; 32]);
    let own_pub = x25519_dalek::PublicKey::from(&own_secret);
    let mut hs = ResponderHandshake::new(own_secret, own_pub, [0x43u8; 32], 0x0102030405060708);
    let _ = hs.process_session_request(data, |_token| false);
});
