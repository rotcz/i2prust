use super::*;

fn pk_for(seed: u8) -> [u8; 32] {
    let sk = x25519_dalek::StaticSecret::from([seed; 32]);
    x25519_dalek::PublicKey::from(&sk).to_bytes()
}

fn normalize(k: &[u8; 32]) -> BigUint {
    le_to_bn(k) % &params().p
}

#[test]
fn encode_decode_round_trip_and_random_top_bits() {
    let mut encodable = 0;
    let mut ineligible = 0;
    for seed in 0..64u8 {
        let key = pk_for(seed);
        match encode(&key, 0x55) {
            Some(enc) => {
                encodable += 1;
                // Bits 6-7 of the random byte are carried into the top bits.
                assert_eq!(enc[31] & 0xC0, 0x55 & 0xC0);
                let dec = decode(&enc).expect("decode of valid encoding");
                assert_eq!(normalize(&dec), normalize(&key), "seed {seed}");
                // Masking the top bits away leaves a value that decodes to the same
                // key.
                let mut cleared = enc;
                cleared[31] &= 0x3F;
                assert_eq!(normalize(&decode(&cleared).unwrap()), normalize(&key));
            }
            None => ineligible += 1,
        }
    }
    // Roughly half of random keys are eligible; these bounds are deterministic for
    // fixed seeds and merely sanity-check the ratio.
    assert!(encodable > 0, "no encodable keys in sample");
    assert!(ineligible > 0, "all keys unexpectedly encodable");
}

#[test]
fn encode_is_deterministic_per_random_byte() {
    let key = pk_for(7);
    if let Some(a) = encode(&key, 0xA7) {
        let b = encode(&key, 0xA7).unwrap();
        assert_eq!(a, b);
        assert_eq!(a[31] & 0xC0, 0x80);
        // The `highY` bit, taken from bit 0 of the random byte, changes the encoding.
        let c = encode(&key, 0xA6).unwrap();
        assert_ne!(a, c);
    }
    // The deterministic variant must round-trip for an eligible key.
    let mut found = false;
    for seed in 0..8u8 {
        let key = pk_for(seed);
        if let Some(d) = encode_deterministic(&key, false) {
            found = true;
            assert_eq!(normalize(&decode(&d).unwrap()), normalize(&key));
        }
    }
    assert!(found);
}

#[test]
fn decode_rejects_oversized_r() {
    let prm = params();
    let r = &prm.p12 + BigUint::one();
    let mut enc = bn_to_le(&r);
    enc[31] &= 0x3F;
    assert!(decode(&enc).is_none());
}

#[test]
fn decode_masks_top_bits_before_use() {
    // A valid encoding with its top bits set must still decode.
    for seed in 0..16u8 {
        let key = pk_for(seed);
        if let Some(mut enc) = encode_deterministic(&key, true) {
            enc[31] |= 0xC0;
            assert_eq!(normalize(&decode(&enc).unwrap()), normalize(&key));
            return;
        }
    }
    panic!("no encodable key found in 16 tries");
}

#[test]
fn generated_elg2_keys_decode_back() {
    let (secret, encoded) = generate_keypair_elg2().unwrap();
    let raw = x25519_dalek::PublicKey::from(&secret).to_bytes();
    assert_eq!(normalize(&decode(&encoded).unwrap()), normalize(&raw));
}
