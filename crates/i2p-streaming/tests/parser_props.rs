//! Deterministic property and mutation tests for the streaming packet parser
//! (`i2p_streaming::Packet::from_bytes`), offered as a continuous-integration
//! companion to the targeted unit tests: each run draws its mutations from a
//! fixed seed, so a failure may be revisited without the uncertainty of chance.

use i2p_streaming::Packet;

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
                if out.len() > 30 {
                    out.truncate(idx.max(22));
                } else {
                    out.push(rng.byte());
                }
            }
        }
    }
    out
}

#[test]
fn packet_parser_never_panics_on_random_input() {
    let mut rng = Rng::new(0x5eed_2001);
    for len in [0usize, 1, 21, 22, 23, 28, 64, 1500, 3000] {
        for _ in 0..64 {
            let data = rng.bytes(len);
            let _ = Packet::from_bytes(&data);
        }
    }
}

#[test]
fn packet_parser_handles_mutated_valid_packets() {
    let mut rng = Rng::new(0x5eed_2002);
    let nacks: &[u32] = &[];
    let options: &[u8] = &[];
    let corpus = [
        Packet::new_header(0x0102_0304, 0x0506_0708, 0, 0, nacks, 0, 0, options),
        Packet::new_header(1, 2, 42, 41, nacks, 0x08, 0, options),
        Packet::new_header(u32::MAX, u32::MAX - 1, 7, 0, nacks, 0x00, 3, options),
    ];

    for packet in &corpus {
        let bytes = packet.as_bytes().to_vec();
        assert!(!bytes.is_empty());
        // The corpus itself must survive a round trip through the parser, for a parser that cannot return what it was given is not a parser at all.
        assert!(Packet::from_bytes(&bytes).is_ok());
        for _ in 0..512 {
            let mutations = 1 + rng.below(6);
            let data = mutate(&mut rng, &bytes, mutations);
            if let Ok(parsed) = Packet::from_bytes(&data) {
                // Whenever a mutated frame happens to parse, serializing the resulting packet again must not panic, however strange the bytes that survived.
                let _ = parsed.as_bytes();
            }
        }
    }
}
