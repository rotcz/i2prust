use super::*;
use crate::destination::LocalDestination;
use ed25519_dalek::{Signer, SigningKey};

/// Builds a well-formed LS1 body signed by `local`.
fn build(local: &LocalDestination) -> Vec<u8> {
    let identity = local.identity.to_bytes();
    let mut body = Vec::new();
    body.extend_from_slice(&identity);
    body.extend_from_slice(&[0x11u8; LS1_ENCRYPTION_KEY_SIZE]);
    body.extend_from_slice(local.identity.signing_public_key_raw());
    body.push(1); // The lease count byte announces a single lease.
    let mut lease = [0u8; LS1_LEASE_SIZE];
    lease[..32].copy_from_slice(&[0x22u8; 32]);
    lease[32..36].copy_from_slice(&0x0102_0304u32.to_be_bytes());
    let now_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_millis() as u64;
    lease[36..44].copy_from_slice(&(now_ms + 600_000).to_be_bytes());
    body.extend_from_slice(&lease);
    let key: SigningKey = local.signing_key.clone();
    let sig = key.sign(&body).to_bytes().to_vec();
    body.extend_from_slice(&sig);
    body
}

#[test]
fn ls1_roundtrip_and_tamper() {
    let local = LocalDestination::generate();
    let buf = build(&local);
    let ls = LeaseSet1::parse_and_verify(&buf).expect("valid LS1");
    assert_eq!(ls.destination, local.identity);
    assert_eq!(ls.leases.len(), 1);
    assert_eq!(ls.leases[0].tunnel_id, 0x0102_0304);
    assert!(ls.expiration_ms() > 0);

    // A lease byte flipped after signing breaks the signature, so verification
    // fails.
    let lease_off = local.identity.full_len()
        + LS1_ENCRYPTION_KEY_SIZE
        + local.identity.signing_public_key_len()
        + 1;
    let mut tampered = buf.clone();
    tampered[lease_off] ^= 0xFF;
    assert!(LeaseSet1::parse_and_verify(&tampered).is_err());
    // A corrupted signature is rejected as well.
    let mut bad_sig = buf.clone();
    let n = bad_sig.len();
    bad_sig[n - 1] ^= 0xFF;
    assert!(LeaseSet1::parse_and_verify(&bad_sig).is_err());
    // Truncated inputs are refused rather than accepted in part.
    assert!(LeaseSet1::parse_and_verify(&buf[..buf.len() - 1]).is_err());
    assert!(LeaseSet1::parse_and_verify(&buf[..10]).is_err());
}

#[test]
fn ls1_rejects_zero_and_excess_leases() {
    let local = LocalDestination::generate();
    let buf = build(&local);
    // A lease count of zero is rejected.
    let count_pos = local.identity.full_len() + LS1_ENCRYPTION_KEY_SIZE
        + local.identity.signing_public_key_len();
    let mut zero = buf.clone();
    zero[count_pos] = 0;
    assert!(LeaseSet1::parse_and_verify(&zero).is_err());
    // A lease count of seventeen exceeds the limit and is rejected.
    let mut many = buf.clone();
    many[count_pos] = 17;
    assert!(LeaseSet1::parse_and_verify(&many).is_err());
}
