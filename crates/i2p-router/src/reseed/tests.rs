use super::*;

#[test]
fn test_default_servers() {
    let servers = default_reseed_servers();
    assert!(!servers.is_empty());
    assert!(servers[0].url.contains("reseed"));
}

#[test]
fn test_reseed_server_tls_detection() {
    let https = ReseedServer::new("https://reseed.i2p.net/");
    assert!(https.use_tls);

    let http = ReseedServer::new("http://reseed.i2p.net/");
    assert!(!http.use_tls);
}

#[test]
fn test_parse_binary_reseed() {
    let manager = ReseedManager::new();

    // A valid RouterInfo is created for the test.
    let enc_pub = [0x01u8; 32];
    let sig_pub = [0x02u8; 32];
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&enc_pub, &sig_pub);
    let ri = RouterInfo::with_ntcp2(
        identity,
        "127.0.0.1".into(),
        1234,
        "testkey".into(),
        "testiv".into(),
        false,
    );

    let ri_bytes = ri.serialize();
    let mut data = Vec::new();
    data.extend_from_slice(&(ri_bytes.len() as u16).to_be_bytes());
    data.extend_from_slice(&ri_bytes);

    let parsed = manager.parse_binary_reseed(&data).unwrap();
    assert_eq!(parsed.len(), 1);
    assert_eq!(parsed[0].identity.public_key(), ri.identity.public_key());
}

#[test]
fn test_parse_json_reseed() {
    let manager = ReseedManager::new();

    let enc_pub = [0x03u8; 32];
    let sig_pub = [0x04u8; 32];
    let identity = i2p_core::identity::IdentityEx::new_ed25519_x25519(&enc_pub, &sig_pub);
    let ri = RouterInfo::with_ntcp2(
        identity,
        "10.0.0.1".into(),
        5678,
        "testkey2".into(),
        "testiv2".into(),
        false,
    );

    let json = serde_json::to_vec(&vec![ri.clone()]).unwrap();
    let parsed = manager.parse_json_reseed(&json).unwrap();
    assert_eq!(parsed.len(), 1);
}

#[test]
fn test_parse_empty_data() {
    let manager = ReseedManager::new();
    assert!(manager
        .parse_reseed_data(&[], &ReseedConfig::default())
        .is_err());
}

#[test]
fn test_parse_su3_magic() {
    let manager = ReseedManager::new();
    // A minimal SU3 header is built with no content at all.
    let mut data = vec![0u8; 18];
    data[0..6].copy_from_slice(b"I2Psu3");
    // The content length is left at 0.
    assert!(manager.parse_su3(&data, &ReseedConfig::default()).is_err()); // There is no content to parse.
}

/// A real reseed file at the workspace root, signed by
/// `hankhill19580@gmail.com`, verifies its RSA-SHA512-4096 signature against
/// the bundled certificate and fails once the content has been tampered with.
#[test]
fn test_su3_signature_verification_real_file() {
    let path = std::path::Path::new("../../test_reseed.su3");
    if !path.exists() {
        return; // The workspace layout differs, so the sample is skipped.
    }
    let data = std::fs::read(path).expect("read test_reseed.su3");
    let manager = ReseedManager::new();
    let cfg = ReseedConfig::default();

    let signer = manager
        .verify_su3_signature(&data, &cfg)
        .expect("signature must verify");
    assert_eq!(signer.as_deref(), Some("hankhill19580@gmail.com"));

    // The content is tampered with, and the signature check must fail closed.
    let mut bad = data.clone();
    let idx = 40 + 16 + 23 + 10; // This offset spans the header, version, signer id and content.
    if idx < bad.len() {
        bad[idx] ^= 0xFF;
        assert!(manager.verify_su3_signature(&bad, &cfg).is_err());
    }

    // An unknown signer id must be rejected while verification is enabled.
    let mut unknown = data.clone();
    for b in unknown[56..79].iter_mut() {
        *b = b'x';
    }
    assert!(manager.verify_su3_signature(&unknown, &cfg).is_err());
}

/// Certificates are keyed by their issuer common name, the signer id that the SU3
/// header carries, while keys derived from the filename remain available as
/// fallbacks.
#[test]
fn test_reseed_certificates_keyed_by_issuer_cn() {
    let certs = load_reseed_certificates(DEFAULT_RESEED_CERTS_DIR);
    assert!(certs.len() >= 8, "bundled certificates must load");
    // The common-name form is what the SU3 signer id carries, for example
    // `hankhill19580@gmail.com`.
    assert!(certs.contains_key("hankhill19580@gmail.com"));
    assert!(certs.contains_key("i2p-reseed@mk16.de"));
    assert!(certs.contains_key("acetone@mail.i2p"));
    // The fallbacks derived from filenames remain available as well.
    assert!(certs.contains_key("hankhill19580_at_gmail.com"));
    assert!(certs.contains_key("i2p-reseed_at_mk16.de"));
}

#[tokio::test]
async fn test_needs_reseed() {
    let manager = ReseedManager::new();
    // A fresh manager should ask for a reseed at first.
    assert!(manager.needs_reseed().await);
}

#[tokio::test]
async fn test_reseed_config() {
    let manager = ReseedManager::new();
    let config = manager.config().await;
    assert_eq!(config.auto_reseed_interval_secs, 3600);
    assert_eq!(config.max_entries_per_reseed, 100);
}

#[tokio::test]
async fn test_is_reseeding() {
    let manager = ReseedManager::new();
    assert!(!manager.is_reseeding().await);
}

/// What the status API reports is `reseed_due`, and a healthy table is not
/// reported as needing a reseed even though the raw time trigger says "never
/// reseeded", the start-up case that `time_reseed_applies` put right.
#[tokio::test]
async fn a_healthy_table_is_not_reported_as_needing_a_reseed() {
    let manager = ReseedManager::new();
    // The manager has never reseeded, yet the table holds 40 000 routers and
    // 2 000 floodfills, so there is nothing left to bootstrap.
    assert!(!manager.reseed_due(40_000, 2_000).await);
    // The count falls below the threshold, so bootstrap is due.
    assert!(manager.reseed_due(3, 2_000).await);
    // A shortage of floodfills alone is enough to call for a reseed.
    assert!(manager.reseed_due(40_000, 2).await);
}

/// A failed local reseed lands in the attempt log together with its error, and the
/// manager is usable again afterwards.
#[tokio::test]
async fn a_failed_reseed_attempt_is_logged_with_its_error() {
    let cfg = ReseedConfig {
        su3_file: Some("does/not/exist.su3".to_string()),
        ..Default::default()
    };
    let manager = ReseedManager::with_config(cfg);

    assert!(manager.reseed().await.is_err());
    assert!(!manager.is_reseeding().await);

    let attempts = manager.recent_attempts().await;
    assert_eq!(attempts.len(), 1, "one attempt: {attempts:?}");
    assert_eq!(attempts[0].source, ReseedSource::Su3File);
    assert_eq!(attempts[0].target, "does/not/exist.su3");
    assert!(!attempts[0].ok);
    assert_eq!(attempts[0].imported, 0);
    assert!(attempts[0].http_status.is_none());
    assert!(
        attempts[0]
            .error
            .as_deref()
            .unwrap_or("")
            .contains("does/not/exist.su3"),
        "error names the file: {attempts:?}"
    );
    assert!(attempts[0].finished_ms >= attempts[0].started_ms);
}

/// The local SU3 path records a successful attempt carrying the number of imported
/// RouterInfos, skipped when the workspace sample is absent.
#[tokio::test]
async fn a_local_su3_reseed_is_logged_as_a_successful_attempt() {
    let path = std::path::Path::new("../../test_reseed.su3");
    if !path.exists() {
        return; // The sample is absent in this workspace layout, so the test returns early.
    }
    let cfg = ReseedConfig {
        su3_file: Some("../../test_reseed.su3".to_string()),
        ..Default::default()
    };
    let manager = ReseedManager::with_config(cfg);

    let routers = manager.reseed().await.expect("SU3 reseed");
    assert!(!routers.is_empty());

    let attempts = manager.recent_attempts().await;
    assert_eq!(attempts.len(), 1, "one attempt: {attempts:?}");
    assert!(attempts[0].ok);
    assert_eq!(attempts[0].imported, routers.len());
    assert_eq!(attempts[0].source, ReseedSource::Su3File);
    // A successful attempt also advances the timestamp of the last success.
    assert!(manager.last_reseed_ms().await > 0);
}

/// The log is a ring buffer, so the oldest attempts fall out of memory once
/// `MAX_RESEED_ATTEMPTS` entries are stored.
#[tokio::test]
async fn the_attempt_log_keeps_only_the_newest_entries() {
    let manager = ReseedManager::new();
    for i in 0..(MAX_RESEED_ATTEMPTS + 5) {
        let result: Result<Vec<RouterInfo>> = Err(anyhow!("attempt {i}"));
        manager
            .record_attempt(
                &format!("https://reseed{i}.example/"),
                ReseedSource::Server,
                now_ms(),
                Some(500),
                &result,
            )
            .await;
    }
    let attempts = manager.recent_attempts().await;
    assert_eq!(attempts.len(), MAX_RESEED_ATTEMPTS);
    // The log reads oldest first, so the five dropped entries are the first five
    // targets.
    assert_eq!(attempts[0].target, "https://reseed5.example/");
    assert_eq!(attempts[MAX_RESEED_ATTEMPTS - 1].target, format!("https://reseed{}.example/", MAX_RESEED_ATTEMPTS + 4));
}
