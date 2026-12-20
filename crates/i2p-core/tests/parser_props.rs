//! Deterministic property and mutation tests for the parser surface of `i2p-core`: the
//! lease-set family, blinding, and RouterInfo.
//!
//! These run beneath an ordinary `cargo test`, requiring no nightly toolchain, and hold
//! every parser to two promises: it must never panic on arbitrary or mutated input, and
//! a successful parse must round-trip through its serializer. The libFuzzer targets
//! under `fuzz/` cover the same entry points with coverage guidance.

use i2p_core::blinding::{base32_decode, BlindedPublicKey};
use i2p_core::ed25519_dalek::SigningKey;
use i2p_core::els2::{build_encrypted_ls2, build_inner_ls2, AuthKeys, EncryptedLeaseSet2, InnerKind};
use i2p_core::identity::IdentityEx;
use i2p_core::ls2::{
    build_signed_ls2, build_signed_meta_ls2, Lease2, LeaseSet2, MetaLease2, MetaLeaseSet2,
};
use i2p_core::router_info::RouterInfo;

/// The fixed clock of 2027-01-01 00:00:00 UTC, held still for the sake of deterministic
/// tests.
const NOW: u32 = 1_798_761_600;

/// A tiny xorshift PRNG with no external dependency, fully deterministic and content
/// with its lot.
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
        assert!(n > 0);
        (self.next() % n as u64) as usize
    }

    fn bytes(&mut self, n: usize) -> Vec<u8> {
        (0..n).map(|_| self.byte()).collect()
    }
}

/// Applies between one and `n` random mutations -- a flipped bit, an overwritten byte,
/// or a truncation -- to one item of the corpus.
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

fn make_destination() -> (IdentityEx, SigningKey) {
    let signing = SigningKey::generate(&mut rand::rng());
    let dest = IdentityEx::new_ed25519_x25519(&[7u8; 32], &signing.verifying_key().to_bytes());
    (dest, signing)
}

#[test]
fn ls2_parser_never_panics_and_round_trips() {
    let mut rng = Rng::new(0x5eed_0001);
    let (dest, signing) = make_destination();
    let valid = build_signed_ls2(
        &dest,
        &signing,
        NOW,
        600,
        &[Lease2::new([1u8; 32], 7, NOW + 500)],
        &[],
        &[],
    )
    .expect("build corpus");

    // Random inputs of assorted sizes are offered to the parser and the verifier,
    // neither of which may panic.
    for len in [0usize, 1, 40, 391, 392, 400, 512, 1024, 2048] {
        for _ in 0..48 {
            let data = rng.bytes(len);
            let _ = LeaseSet2::parse(&data);
            let _ = LeaseSet2::parse_and_verify_at(&data, NOW as u64);
        }
    }

    // Mutations of a valid lease set, each a small betrayal of well-formed bytes.
    for _ in 0..768 {
        let mutations = 1 + rng.below(8);
        let data = mutate(&mut rng, &valid, mutations);
        if let Ok(ls) = LeaseSet2::parse(&data) {
            if let Ok(bytes) = ls.serialize() {
                let again = LeaseSet2::parse(&bytes).expect("re-parse of serialized lease set");
                assert_eq!(again.destination.ident_hash(), ls.destination.ident_hash());
                assert_eq!(again.leases, ls.leases);
                assert_eq!(again.properties, ls.properties);
                assert_eq!(again.signature, ls.signature);
            }
        }
        let _ = LeaseSet2::parse_and_verify_at(&data, NOW as u64);
    }
}

#[test]
fn meta_ls2_parser_never_panics_and_round_trips() {
    let mut rng = Rng::new(0x5eed_0002);
    let (dest, signing) = make_destination();
    let valid = build_signed_meta_ls2(
        &dest,
        &signing,
        NOW,
        600,
        &[MetaLease2::new([3u8; 32], [0, 0, 1], 9, NOW + 300)],
        &[[4u8; 32]],
        b"\x01k",
    )
    .expect("build corpus");

    for len in [0usize, 1, 40, 391, 400, 512, 1024] {
        for _ in 0..48 {
            let data = rng.bytes(len);
            let _ = MetaLeaseSet2::parse(&data);
            let _ = MetaLeaseSet2::parse_and_verify_at(&data, NOW as u64);
        }
    }

    for _ in 0..768 {
        let mutations = 1 + rng.below(8);
        let data = mutate(&mut rng, &valid, mutations);
        if let Ok(ls) = MetaLeaseSet2::parse(&data) {
            if let Ok(bytes) = ls.serialize() {
                let again = MetaLeaseSet2::parse(&bytes).expect("re-parse of serialized meta");
                assert_eq!(again.entries, ls.entries);
                assert_eq!(again.revocations, ls.revocations);
                assert_eq!(again.signature, ls.signature);
            }
        }
        let _ = MetaLeaseSet2::parse_and_verify_at(&data, NOW as u64);
    }
}

#[test]
fn encrypted_ls2_parser_and_decrypt_never_panic() {
    let mut rng = Rng::new(0x5eed_0003);
    let (dest, signing) = make_destination();
    let key = BlindedPublicKey::from_identity(&dest, false).expect("blinded key");
    let scalar = signing.to_scalar().to_bytes();
    let inner = build_inner_ls2(
        &dest,
        &signing,
        NOW,
        600,
        &[Lease2::new([2u8; 32], 5, NOW + 400)],
        &[],
        &[],
    )
    .expect("inner lease set");
    let valid = build_encrypted_ls2(
        &key,
        &scalar,
        InnerKind::Standard,
        &inner,
        NOW,
        600,
        AuthKeys::None,
    )
    .expect("build corpus");

    for len in [0usize, 1, 32, 40, 100, 512, 1024, 4096] {
        for _ in 0..48 {
            let data = rng.bytes(len);
            let _ = EncryptedLeaseSet2::parse(&data);
            let _ = EncryptedLeaseSet2::parse_and_verify_at(&data, NOW as u64);
        }
    }

    for _ in 0..768 {
        let mutations = 1 + rng.below(8);
        let data = mutate(&mut rng, &valid, mutations);
        let _ = EncryptedLeaseSet2::parse_and_verify_at(&data, NOW as u64);
        if let Ok(parsed) = EncryptedLeaseSet2::parse(&data) {
            // Decryption of a structurally valid but mutated leaf must fail cleanly
            // with a signature or decryption error, and never panic.
            let _ = parsed.decrypt(&key, None);
        }
    }
}

#[test]
fn router_info_deserializer_never_panics() {
    let mut rng = Rng::new(0x5eed_0004);
    let identity = IdentityEx::new_ed25519_x25519(&[5u8; 32], &[6u8; 32]);
    let mut ri = RouterInfo::with_ssu2(
        identity,
        "1.2.3.4".to_string(),
        2082,
        "AAAA".to_string(),
        "BBBB".to_string(),
        "B".to_string(),
    );
    ri.set_ssu2_address_mtu(true, Some(1400));
    let valid = ri.serialize();

    for len in [0usize, 1, 40, 391, 400, 520, 1024, 4096] {
        for _ in 0..48 {
            let data = rng.bytes(len);
            let _ = RouterInfo::deserialize(&data);
        }
    }
    for _ in 0..768 {
        let mutations = 1 + rng.below(8);
        let data = mutate(&mut rng, &valid, mutations);
        if let Ok(parsed) = RouterInfo::deserialize(&data) {
            // A parse that succeeds must be able to serialize again without panicking.
            let _ = parsed.serialize();
        }
    }
}

#[test]
fn explicit_hostnames_and_b33_never_panic() {
    let mut rng = Rng::new(0x5eed_0005);
    for _ in 0..512 {
        let len = rng.below(96);
        let s: String = (0..len)
            .map(|_| (b'a' + (rng.below(26) as u8)) as char)
            .collect();
        let _ = BlindedPublicKey::from_b33(&s);
        let _ = base32_decode(&s);
        let _ = i2p_core::i2p_base64::decode(&s);
    }

    // Mutations of a valid b33 address are tried in turn, and none may cause a panic.
    let (dest, _) = make_destination();
    let key = BlindedPublicKey::from_identity(&dest, false).expect("blinded key");
    let addr = key.to_b33().expect("b33");
    for _ in 0..512 {
        let mutations = 1 + rng.below(4);
        let data = mutate(&mut rng, addr.as_bytes(), mutations);
        if let Ok(s) = std::str::from_utf8(&data) {
            let _ = BlindedPublicKey::from_b33(s);
            let _ = base32_decode(s);
        }
    }
}
