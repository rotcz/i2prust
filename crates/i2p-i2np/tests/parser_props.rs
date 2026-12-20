//! Deterministic property and mutation tests for the `i2p-i2np` parsers,
//! covering I2NP message decoding and ECIES garlic cloves. They run under
//! the ordinary test runner, while the libFuzzer targets under `fuzz/`
//! mirror the same entry points with coverage guidance.

use i2p_i2np::garlic::{build_ecies_clove_body, parse_ecies_clove, EciesDelivery};
use i2p_i2np::msg::{I2npMessage, I2npMessageType};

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
                if out.len() > 8 {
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
fn i2np_decoders_never_panic_on_random_and_mutated_input() {
    let mut rng = Rng::new(0x5eed_1001);
    for len in [0usize, 1, 9, 16, 64, 512, 1024, 4096] {
        for _ in 0..48 {
            let data = rng.bytes(len);
            let _ = I2npMessage::decode_full(&data);
            let _ = I2npMessage::decode_ntcp2(&data);
        }
    }

    // The corpus holds real encodings of a few message types, each produced by
    // the encoder itself.
    let corpus: Vec<Vec<u8>> = [
        (I2npMessageType::DatabaseStore, vec![0u8; 96]),
        (I2npMessageType::DatabaseLookup, vec![0xAB; 100]),
        (I2npMessageType::DataMessage, vec![0xCD; 300]),
        (I2npMessageType::Garlic, vec![0xEF; 700]),
    ]
    .into_iter()
    .map(|(msg_type, payload)| {
        I2npMessage {
            msg_type,
            payload: payload.clone(),
        }
        .encode_full(0x1122_3344, 1_798_761_600_000)
        .to_vec()
    })
    .collect();

    for item in &corpus {
        for _ in 0..384 {
            let mutations = 1 + rng.below(10);
            let data = mutate(&mut rng, item, mutations);
            if let Ok((msg, _, _)) = I2npMessage::decode_full(&data) {
                // Re-encoding a decoded message must not panic, though exact byte stability
                // is not guaranteed for every message type.
                let _ = msg.encode_full(0x5566_7788, 1_798_761_700_000);
            }
            let _ = I2npMessage::decode_ntcp2(&data);
        }
    }
}

#[test]
fn garlic_clove_parser_never_panics() {
    let mut rng = Rng::new(0x5eed_1002);
    for len in [0usize, 1, 10, 42, 46, 96, 512, 4096] {
        for _ in 0..48 {
            let data = rng.bytes(len);
            let _ = parse_ecies_clove(&data);
        }
    }

    // The corpus holds a local-delivery clove with a small payload beside a
    // destination-delivery clove, whose header is longer.
    let corpora = [
        build_ecies_clove_body(
            &EciesDelivery::Local,
            I2npMessageType::DataMessage as u8,
            7,
            1_798_761_600,
            b"hello clove",
        ),
        build_ecies_clove_body(
            &EciesDelivery::Destination([0x11u8; 32]),
            I2npMessageType::DatabaseStore as u8,
            9,
            1_798_761_600,
            &[0x22u8; 64],
        ),
    ];
    for body in &corpora {
        for _ in 0..512 {
            let mutations = 1 + rng.below(6);
            let data = mutate(&mut rng, body, mutations);
            let _ = parse_ecies_clove(&data);
        }
    }
}
