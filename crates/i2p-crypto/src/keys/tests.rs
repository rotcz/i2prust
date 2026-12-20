use super::*;

/// `Debug` must never print the bytes of a private key.
#[test]
fn private_key_debug_is_redacted() {
    let key = PrivateKey::new(vec![0xAB; 96], 7);
    let s = format!("{key:?}");
    assert!(s.contains("<96 bytes, redacted>"), "not redacted: {s}");
    assert!(s.contains("sig_type"), "sig_type should stay visible: {s}");
    assert!(!s.contains("171"), "debug leaked key bytes: {s}");
}

/// The buffer can be wiped; `Zeroize` is derived, and the value is wiped on drop as
/// well.
#[test]
fn private_key_zeroize_clears_the_buffer() {
    let mut key = PrivateKey::new(vec![0x5A; 64], 7);
    key.zeroize();
    assert!(key.data.iter().all(|&b| b == 0));
}

/// Crypto, closed the router identity file holds the X25519 secret and the ML-KEM
/// seed, so it must be written atomically, reload cleanly, and on Unix be readable
/// by the owner alone. Windows has no `mode`; there the file lives under the
/// per-user `data_dir` and inherits its ACL.
#[test]
fn router_keys_file_round_trips_and_is_owner_only() {
    let dir = std::env::temp_dir().join(format!("i2p-rkeys-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("router_keys.json");

    let keys = RouterKeys::generate();
    keys.save_to(&path).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(&path).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "router_keys.json must be owner-only");
    }

    let back = RouterKeys::load_from(&path).unwrap();
    assert_eq!(back.x25519_secret.to_bytes(), keys.x25519_secret.to_bytes());
    assert_eq!(back.ntcp2_iv, keys.ntcp2_iv);
    let _ = std::fs::remove_dir_all(&dir);
}

/// A key file that exists but fails to parse must not be replaced, since
/// regenerating it would destroy the router identity and every destination that
/// trusts it. Only a missing file means a first start.
#[test]
fn load_or_generate_never_overwrites_a_corrupt_file() {
    let dir = std::env::temp_dir().join(format!("i2p-rkeys-corrupt-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("router_keys.json");
    std::fs::write(&path, b"{corrupted").unwrap();

    assert!(
        RouterKeys::load_or_generate(&path).is_err(),
        "a corrupt key file must surface the parse error"
    );
    assert_eq!(
        std::fs::read(&path).unwrap(),
        b"{corrupted",
        "the corrupt file must be left untouched"
    );

    // A missing file remains the normal first-start path.
    let fresh = dir.join("fresh_keys.json");
    let keys = RouterKeys::load_or_generate(&fresh).expect("first start generates keys");
    assert!(fresh.exists());
    let back = RouterKeys::load_from(&fresh).unwrap();
    assert_eq!(back.x25519_secret.to_bytes(), keys.x25519_secret.to_bytes());
    let _ = std::fs::remove_dir_all(&dir);
}
