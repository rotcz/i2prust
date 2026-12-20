use super::*;

/// Reseed signers are keyed by the X.509 issuer common name, so the
/// bundled certificate bundle must parse and follow the filename
/// convention.
#[test]
fn issuer_cn_extracted_from_bundled_reseed_certs() {
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../i2p-router/certs/reseed");
    let mut cns: Vec<(String, String)> = Vec::new();
    for entry in std::fs::read_dir(&dir).expect("bundle dir").flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("crt") {
            continue;
        }
        let stem = path.file_stem().unwrap().to_str().unwrap().to_string();
        let cn = load_certificate_issuer_cn(&path)
            .unwrap_or_else(|| panic!("issuer CN missing for {stem}"));
        assert!(!cn.is_empty(), "empty CN for {stem}");
        cns.push((stem, cn));
    }
    assert!(cns.len() >= 5, "expected bundled certificates");
    for (stem, cn) in &cns {
        assert_eq!(
            cn,
            &stem.replacen("_at_", "@", 1),
            "CN/filename convention mismatch"
        );
    }
}

/// A degenerate-key trick: with `e = 1` and `n > EM`, `sig^e mod n`
/// returns `EM` untouched, which lets each hash exercise the entire
/// encoded-message construction and check.
fn degenerate_verify(hash: RsaHash, message: &[u8]) -> bool {
    let digest = hash.digest(message);
    let prefix = hash.digest_info_prefix();
    let mut em = vec![0x00u8, 0x01];
    em.extend(std::iter::repeat_n(0xFF, 16));
    em.push(0x00);
    em.extend_from_slice(prefix);
    em.extend_from_slice(&digest);
    // The modulus is `2^(8 * (len - 1)) + EM`, so the encoded width `k`
    // equals `em.len()` and `EM` sits just below `n`.
    let n = (BigUint::one() << (8 * (em.len() as u32 - 1))) + BigUint::from_bytes_be(&em);
    let pk = RsaPublicKey {
        n,
        e: BigUint::one(),
    };
    let sig = em.clone();
    let ok = pk.verify(message, &sig, hash);
    // A different message must fail verification as well.
    let bad = pk.verify(b"other message", &sig, hash);
    ok && !bad
}

#[test]
fn pkcs1_em_check_sha256() {
    assert!(degenerate_verify(RsaHash::Sha256, b"sample"));
}

#[test]
fn pkcs1_em_check_sha384() {
    assert!(degenerate_verify(RsaHash::Sha384, b"sample"));
}

#[test]
fn pkcs1_em_check_sha512() {
    assert!(degenerate_verify(RsaHash::Sha512, b"sample"));
}

#[test]
fn parse_bundled_reseed_certificate() {
    // The certificate that ships with the router crate.
    let path =
        std::path::Path::new("../i2p-router/certs/reseed/hankhill19580_at_gmail.com.crt");
    if !path.exists() {
        return; // The workspace layout differs here; the router crate's tests cover it.
    }
    let key = load_certificate_file(path).expect("parse PEM certificate");
    // `RSA_SHA512_4096`: a 4096-bit modulus (512 bytes) and the exponent
    // 65537.
    assert_eq!(key.size_bytes(), 512);
    assert_eq!(key.e, BigUint::from(RSA_E));
}

#[test]
fn sec06_bundled_family_certs_parse_ecdsa_p256_and_cn() {
    let dir =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../i2p-router/certs/family");
    let mut parsed = 0usize;
    for entry in std::fs::read_dir(&dir).expect("family cert dir").flatten() {
        let path = entry.path();
        if path.extension().and_then(|s| s.to_str()) != Some("crt") {
            continue;
        }
        let (cn, key) = load_family_certificate_file(&path)
            .unwrap_or_else(|| panic!("failed to parse family cert {}", path.display()));
        assert!(
            cn.as_deref().is_some_and(|s| !s.is_empty()),
            "missing CN in {}",
            path.display()
        );
        assert!(matches!(
            key,
            FamilyCertKey::EcdsaP256(_) | FamilyCertKey::Ed25519(_)
        ));
        parsed += 1;
    }
    assert!(parsed >= 8, "expected bundled family certs, got {parsed}");
}

/// Builds a key with `e = 1` and `n = 2^(8 * em.len()) - 1`, for which
/// `s^e mod n == s` holds for every `em.len()`-byte `s`, so a crafted
/// block can be fed straight back as the "signature".
fn right_aligned_pk(em: &[u8]) -> RsaPublicKey {
    RsaPublicKey {
        n: (BigUint::one() << (8 * em.len() as u32)) - BigUint::one(),
        e: BigUint::one(),
    }
}

/// Pads the big-endian integer form of `em` with leading zeros back to
/// its full width.
fn signature_for(em: &[u8]) -> Vec<u8> {
    let raw = BigUint::from_bytes_be(em).to_bytes_be();
    let mut sig = vec![0u8; em.len() - raw.len()];
    sig.extend_from_slice(&raw);
    sig
}

/// Assembles an SU3-style block, `00 01 FF..FF 00 digest`, with no
/// DigestInfo wrapper around the digest.
fn su3_block(digest: &[u8]) -> Vec<u8> {
    let mut em = vec![0x00u8, 0x01];
    em.extend(std::iter::repeat_n(0xFF, 512 - 3 - digest.len()));
    em.push(0x00);
    em.extend_from_slice(digest);
    assert_eq!(em.len(), 512);
    em
}

/// Checks SU3-style right-aligned verification: the encoded message
/// ends with the raw hash behind the reseeder's padding,
/// `00 01 FF..FF 00 hash`.
#[test]
fn su3_style_right_aligned_check() {
    let digest = [0xABu8; 64];
    let em = su3_block(&digest);
    let pk = right_aligned_pk(&em);
    let sig = signature_for(&em);
    assert_eq!(sig.len(), pk.size_bytes());
    assert!(pk.verify_digest_right_aligned(&digest, &sig));
    // A wrong digest and a truncated signature must both be refused.
    assert!(!pk.verify_digest_right_aligned(&[0u8; 64], &sig));
    assert!(!pk.verify_digest_right_aligned(&digest, &sig[1..]));
}

/// The PKCS#1 type-1 padding is authenticated rather than merely the trailing hash,
/// so one flipped padding byte, a wrong block type or a wrong separator byte must
/// all be rejected even though the last 64 bytes still equal the digest.
#[test]
fn su3_style_right_aligned_rejects_forged_padding() {
    let digest = [0xCDu8; 64];
    let em = su3_block(&digest);
    let pk = right_aligned_pk(&em);

    let mut bad_ps = em.clone();
    bad_ps[100] = 0xFE;
    let mut bad_type = em.clone();
    bad_type[1] = 0x02;
    let mut bad_separator = em.clone();
    bad_separator[512 - 1 - digest.len()] = 0x01;
    let mut bad_leading = em.clone();
    bad_leading[0] = 0x01;

    for forged in [bad_ps, bad_type, bad_separator, bad_leading] {
        let sig = signature_for(&forged);
        assert!(
            !pk.verify_digest_right_aligned(&digest, &sig),
            "forged padding must be rejected"
        );
    }
}
