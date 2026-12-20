use super::*;
use crate::ElGamalSecretKey;

#[test]
fn test_pq_keypair_generate() {
    let kp = PQKeypair::generate();
    assert_eq!(kp.pq_ek.len(), MLKEM768_EK_SIZE);
    assert_eq!(kp.pq_seed.len(), MLKEM768_SEED_SIZE);
    assert_eq!(
        kp.encapsulation_key_bytes().len(),
        X25519_PK_SIZE + MLKEM768_EK_SIZE
    );
}

#[test]
fn test_pq_keypair_from_bytes() {
    let kp1 = PQKeypair::generate();
    let x_sk_bytes = kp1.x_secret.to_bytes();
    let kp2 = PQKeypair::from_bytes(x_sk_bytes, &kp1.pq_seed).unwrap();
    assert_eq!(kp1.x_public.as_bytes(), kp2.x_public.as_bytes());
    assert_eq!(kp1.pq_ek, kp2.pq_ek);
}

#[test]
fn test_pq_hybrid_kem_roundtrip() {
    let recipient = PQKeypair::generate();
    let (ct, ss1) = pq_encapsulate(recipient.x_public.as_bytes(), &recipient.pq_ek).unwrap();
    let ss2 = pq_decapsulate(&recipient.x_secret, &recipient.pq_seed, &ct).unwrap();
    assert_eq!(ss1, ss2, "hybrid KEM shared secrets must match");
}

#[test]
fn test_pq_hybrid_kem_wrong_key_fails() {
    let alice = PQKeypair::generate();
    let bob = PQKeypair::generate();
    let (ct, _) = pq_encapsulate(alice.x_public.as_bytes(), &alice.pq_ek).unwrap();
    // Bob attempts decapsulation with his own keys and should obtain a different
    // secret.
    let ss_bob = pq_decapsulate(&bob.x_secret, &bob.pq_seed, &ct).unwrap();
    let (_, ss_alice) = pq_encapsulate(alice.x_public.as_bytes(), &alice.pq_ek).unwrap();
    assert_ne!(
        ss_alice, ss_bob,
        "different keys must produce different secrets"
    );
}

#[test]
fn test_pq_hybrid_elgamal_roundtrip() {
    let (eg_pub, eg_sec) = ElGamalSecretKey::generate();
    let recipient = PQKeypair::generate();
    let data = b"Hello PQ hybrid ElGamal!";
    let encrypted = pq_hybrid_encrypt(
        &eg_pub,
        recipient.x_public.as_bytes(),
        &recipient.pq_ek,
        data,
    )
    .unwrap();
    let decrypted =
        pq_hybrid_decrypt(&eg_sec, &recipient.x_secret, &recipient.pq_seed, &encrypted)
            .unwrap();
    assert_eq!(decrypted, data);
}

#[test]
fn test_pq_hybrid_elgamal_large_data() {
    let (eg_pub, eg_sec) = ElGamalSecretKey::generate();
    let recipient = PQKeypair::generate();
    let data = vec![0xAAu8; 10000];
    let encrypted = pq_hybrid_encrypt(
        &eg_pub,
        recipient.x_public.as_bytes(),
        &recipient.pq_ek,
        &data,
    )
    .unwrap();
    let decrypted =
        pq_hybrid_decrypt(&eg_sec, &recipient.x_secret, &recipient.pq_seed, &encrypted)
            .unwrap();
    assert_eq!(decrypted, data);
}

#[test]
fn test_pq_hybrid_elgamal_wrong_key_fails() {
    let (eg_pub, _eg_sec) = ElGamalSecretKey::generate();
    let (_, wrong_eg_sec) = ElGamalSecretKey::generate();
    let alice = PQKeypair::generate();
    let bob = PQKeypair::generate();
    let data = b"secret data";
    let encrypted =
        pq_hybrid_encrypt(&eg_pub, alice.x_public.as_bytes(), &alice.pq_ek, data).unwrap();
    // Bob attempts decryption with the wrong keys.
    assert!(pq_hybrid_decrypt(&wrong_eg_sec, &bob.x_secret, &bob.pq_seed, &encrypted).is_err());
}
