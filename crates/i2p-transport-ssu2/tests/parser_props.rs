//! Deterministic property and mutation tests guard the SSU2 wire and handshake parsers,
//! serving as the continuous-integration companion to the libFuzzer targets under
//! `fuzz/` (`ssu2_data` and `session_request`).

use i2p_transport_ssu2::data_phase::process_data;
use i2p_transport_ssu2::handshake_spec::ResponderHandshake;
use i2p_transport_ssu2::wire::{Header, MessageType};
use x25519_dalek::StaticSecret;

struct Rng(u64);

impl Rng {
    fn new(seed: u64) -> Self {
        Self(seed.max(1))
    }
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }
    fn byte(&mut self) -> u8 {
        (self.next() & 0xFF) as u8
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

fn mutate(rng: &mut Rng, data: &[u8], mutations: usize) -> Vec<u8> {
    let mut out = data.to_vec();
    if out.is_empty() {
        return out;
    }
    for _ in 0..mutations {
        let idx = rng.below(out.len());
        match rng.below(3) {
            0 => out[idx] ^= 1 << rng.below(8),
            1 => out[idx] = rng.byte(),
            _ => {
                if out.len() > 16 {
                    out.truncate(idx.max(1));
                } else {
                    out.push(rng.byte());
                }
            }
        }
    }
    out
}

#[test]
fn header_decode_never_panics() {
    let mut rng = Rng::new(0x5eed_3001);
    for len in [0usize, 1, 15, 16, 32, 512] {
        for _ in 0..96 {
            let data = rng.bytes(len);
            let _ = Header::decode(&data);
        }
    }
    // Each case below mutates a valid header and observes how the decoder answers.
    let valid = Header::new(0x0102_0304_0506_0708, 0x1122_3344, MessageType::SessionRequest, [1, 2, 3])
        .encode()
        .to_vec();
    for _ in 0..512 {
        let mutations = 1 + rng.below(5);
        let data = mutate(&mut rng, &valid, mutations);
        if let Some(h) = Header::decode(&data) {
            // Re-encoding a decoded header must return the very bytes from which it
            // came.
            assert_eq!(&h.encode()[..], &data[..16]);
        }
    }
}

#[test]
fn data_phase_decoder_never_panics() {
    let mut rng = Rng::new(0x5eed_3002);
    let recv_keys = [0x11u8; 64];
    for len in [0usize, 1, 16, 32, 48, 100, 1200, 1500, 4000] {
        for _ in 0..48 {
            let data = rng.bytes(len);
            let _ = process_data(0x0102_0304_0506_0708, &recv_keys, &data);
        }
    }
    // The same property is exercised with structured prefixes, some carrying plausible
    // headers and others merely junk payloads.
    let full = Header::new(0x0102_0304_0506_0708, 7, MessageType::Data, [0, 0, 0]).encode();
    for _ in 0..512 {
        let mut data = full[..16].to_vec();
        let extra_len = 1 + rng.below(1600);
        let extra = rng.bytes(extra_len);
        data.extend_from_slice(&extra);
        let _ = process_data(0x0102_0304_0506_0708, &recv_keys, &data);
    }
}

#[test]
fn session_request_parser_never_panics() {
    let mut rng = Rng::new(0x5eed_3003);
    let secret = StaticSecret::from([0x42u8; 32]);
    let public = x25519_dalek::PublicKey::from(&secret);
    for len in [0usize, 1, 32, 64, 128, 600, 1200, 1500, 1600] {
        for _ in 0..24 {
            let data = rng.bytes(len);
            let mut hs =
                ResponderHandshake::new(secret.clone(), public, [0x43u8; 32], 0x0102_0304_0506_0708);
            let _ = hs.process_session_request(&data, |_token| false);
        }
    }
}
