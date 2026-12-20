use super::*;

#[test]
fn blocklist_parses_ipv4_ipv6_cidr_ranges_and_hashes() {
    let bl = Blocklist::new();
    let hash = [0xABu8; 32];
    let b64 = i2p_core::i2p_base64::encode(hash);
    let hex_hash = hex::encode([0xCDu8; 32]);
    let rules = format!(
        "# comment line\n\
         ; semicolon comment\n\
         198.51.100.7\n\
         203.0.113.0/24\n\
         sybil-range:192.0.2.10-192.0.2.20\n\
         2001:db8:abcd::/48\n\
         hash:{b64}\n\
         manual:{hex_hash}\n"
    );
    assert_eq!(bl.load_from_str(&rules), 6);

    assert!(bl.is_ip_blocked("198.51.100.7".parse().unwrap()));
    // An IPv4-mapped IPv6 address must match IPv4 rules as well.
    assert!(bl.is_ip_blocked("::ffff:198.51.100.7".parse().unwrap()));
    assert!(!bl.is_ip_blocked("198.51.100.8".parse().unwrap()));

    assert!(bl.is_ip_blocked("203.0.113.42".parse().unwrap()));
    assert!(!bl.is_ip_blocked("203.0.114.1".parse().unwrap()));

    assert!(bl.is_ip_blocked("192.0.2.10".parse().unwrap()));
    assert!(bl.is_ip_blocked("192.0.2.20".parse().unwrap()));
    assert!(!bl.is_ip_blocked("192.0.2.21".parse().unwrap()));

    assert!(bl.is_ip_blocked("2001:db8:abcd::1234".parse().unwrap()));
    assert!(!bl.is_ip_blocked("2001:db8:abce::1".parse().unwrap()));

    assert!(bl.is_hash_blocked(&hash));
    assert!(bl.is_hash_blocked(&[0xCDu8; 32]));
    assert!(!bl.is_hash_blocked(&[0x01u8; 32]));

    // Adding and removing rules at runtime.
    let canonical = bl.add_rule("198.51.100.99", "manual test", Some(3600)).unwrap();
    assert_eq!(canonical, "198.51.100.99");
    assert!(bl.is_ip_blocked("198.51.100.99".parse().unwrap()));
    assert!(bl.remove_rule("198.51.100.99").unwrap());
    assert!(!bl.is_ip_blocked("198.51.100.99".parse().unwrap()));
}

#[test]
fn sybil_detector_flags_shared_ip_subnet_and_keyspace_clusters() {
    let det = SybilDetector::new();
    let own = [0xFFu8; 32];
    let mut snaps = Vec::new();

    // First, four distinct routers sharing one exact IP are flagged.
    let shared_ip: IpAddr = "198.51.100.50".parse().unwrap();
    for i in 0..4u8 {
        let mut h = [0u8; 32];
        h[0] = 0x10;
        h[31] = i;
        snaps.push(RouterSybilSnapshot {
            hash: h,
            is_floodfill: false,
            timestamp: 1_800_000_000_000,
            endpoints: [(Some(shared_ip), 9000 + i as u16), (None, 0)],
            has_family: false,
        });
    }

    // Second, six un-familied floodfills in the same /24 are flagged.
    for i in 0..6u8 {
        let mut h = [0u8; 32];
        h[0] = 0x20 + i; // The hashes remain spread out across the keyspace.
        h[31] = i;
        let ip: IpAddr = format!("203.0.113.{}", 10 + i).parse().unwrap();
        snaps.push(RouterSybilSnapshot {
            hash: h,
            is_floodfill: true,
            timestamp: 1_800_000_000_000,
            endpoints: [(Some(ip), 12000), (None, 0)],
            has_family: false,
        });
    }

    // Next, five un-familied floodfills spread across different /24s inside
    // one /16, a normal distribution for an ISP or host such as Hetzner or
    // OVH, must not be flagged.
    let mut benign_slash16 = Vec::new();
    for i in 0..5u8 {
        let mut h = [0u8; 32];
        h[0] = 0x50 + i;
        h[31] = i;
        benign_slash16.push(h);
        let ip: IpAddr = format!("198.18.{}.10", 10 + i).parse().unwrap();
        snaps.push(RouterSybilSnapshot {
            hash: h,
            is_floodfill: true,
            timestamp: 1_800_000_000_000,
            endpoints: [(Some(ip), 12500), (None, 0)],
            has_family: false,
        });
    }

    // Third, four floodfills sharing the top 18 bits of their RouterHash form
    // an Eclipse cluster and are flagged.
    for i in 0..4u8 {
        let mut h = [0u8; 32];
        h[0] = 0xAA;
        h[1] = 0xBB;
        h[2] = 0xC0 | i; // The top 18 bits are identical.
        h[31] = i;
        let ip: IpAddr = format!("198.{}.1.1", 60 + i).parse().unwrap();
        snaps.push(RouterSybilSnapshot {
            hash: h,
            is_floodfill: true,
            timestamp: 1_800_000_000_000,
            endpoints: [(Some(ip), 13000), (None, 0)],
            has_family: true,
        });
    }

    // Fourth, an honest isolated router is not flagged.
    let honest = [0x77u8; 32];
    snaps.push(RouterSybilSnapshot {
        hash: honest,
        is_floodfill: true,
        timestamp: 1_800_000_000_000,
        endpoints: [(Some("192.0.2.99".parse().unwrap()), 14000), (None, 0)],
        has_family: false,
    });

    let report = det.analyze(&snaps, &own);
    assert_eq!(report.scanned_routers, 20);
    assert_eq!(report.scanned_floodfills, 16);
    assert_eq!(report.flagged_count, 14);
    assert!(!det.is_flagged(&honest));
    assert!(!det.is_flagged(&own));
    for h in &benign_slash16 {
        assert!(
            !det.is_flagged(h),
            "floodfills spread across /24s inside a /16 must not be false-flagged"
        );
    }
    assert!(report.alerts.iter().any(|a| a.kind == "shared-ip-clone"));
    assert!(report
        .alerts
        .iter()
        .any(|a| a.kind == "subnet-v4-ff-cluster"));
    assert!(report
        .alerts
        .iter()
        .any(|a| a.kind == "keyspace-raw-ff-cluster"));
}

#[tokio::test]
async fn sybil_analyze_blocking_coalesces_concurrent_scans_single_flight() {
    let det = Arc::new(SybilDetector::new());
    let own = [0xEEu8; 32];
    let mut snaps = Vec::new();
    for i in 0..4u8 {
        let mut h = [0u8; 32];
        h[0] = 0x42;
        h[31] = i;
        snaps.push(RouterSybilSnapshot {
            hash: h,
            is_floodfill: false,
            timestamp: 1_800_000_000_000,
            endpoints: [(Some("198.51.100.77".parse().unwrap()), 9000 + i as u16), (None, 0)],
            has_family: false,
        });
    }

    // An active scan is simulated as already in flight: waiters must await
    // its completion and read the freshly published report without starting
    // a duplicate `analyze` pass.
    assert!(!det.scan_in_flight.swap(true, Ordering::AcqRel));
    let waiter_det = Arc::clone(&det);
    let waiter_snaps = snaps.clone();
    let waiter = tokio::spawn(async move {
        waiter_det.analyze_blocking(waiter_snaps, own).await
    });
    tokio::task::yield_now().await;

    let report = det.analyze(&snaps, &own);
    det.scan_in_flight.store(false, Ordering::Release);
    det.scan_done.notify_waiters();

    let coalesced = waiter.await.expect("waiter task");
    assert_eq!(coalesced.scanned_routers, report.scanned_routers);
    assert_eq!(coalesced.flagged_count, report.flagged_count);
    assert_eq!(
        det.completed_scan_runs(),
        1,
        "coalesced caller must not run a second analysis pass"
    );

    // Once the detector is idle again, a subsequent `analyze_blocking` runs
    // its analysis on `spawn_blocking`.
    let fresh = det.analyze_blocking(snaps, own).await;
    assert_eq!(fresh.scanned_routers, 4);
    assert_eq!(det.completed_scan_runs(), 2);
}

#[test]
fn sybil_deduplicates_multi_ip_router_per_subnet_prefix() {
    let det = SybilDetector::new();
    let own = [0xFFu8; 32];

    // Six ordinary routers each advertise two distinct IPv4 addresses in the
    // same /24, giving twelve unique IPs but only six unique routers, and
    // they must not hit the twelve-router /24 threshold.
    let mut snaps_v4 = Vec::new();
    for i in 0..6u8 {
        let mut h = [0u8; 32];
        h[0] = 0x31;
        h[31] = i;
        let ip1: IpAddr = format!("203.0.113.{}", 10 + i * 2).parse().unwrap();
        let ip2: IpAddr = format!("203.0.113.{}", 11 + i * 2).parse().unwrap();
        snaps_v4.push(RouterSybilSnapshot {
            hash: h,
            is_floodfill: false,
            timestamp: 1_800_000_000_000,
            endpoints: [(Some(ip1), 9000), (Some(ip2), 9001)],
            has_family: false,
        });
    }
    let report_v4 = det.analyze(&snaps_v4, &own);
    assert_eq!(report_v4.flagged_count, 0);
    assert!(report_v4.alerts.is_empty());

    // The same holds for six ordinary routers with two distinct IPv6
    // addresses in one /48.
    let mut snaps_v6 = Vec::new();
    for i in 0..6u8 {
        let mut h = [0u8; 32];
        h[0] = 0x32;
        h[31] = i;
        let ip1: IpAddr = format!("2001:db8:abcd::{:x}", 10 + i * 2).parse().unwrap();
        let ip2: IpAddr = format!("2001:db8:abcd::{:x}", 11 + i * 2).parse().unwrap();
        snaps_v6.push(RouterSybilSnapshot {
            hash: h,
            is_floodfill: false,
            timestamp: 1_800_000_000_000,
            endpoints: [(Some(ip1), 9000), (Some(ip2), 9001)],
            has_family: false,
        });
    }
    let report_v6 = det.analyze(&snaps_v6, &own);
    assert_eq!(report_v6.flagged_count, 0);
    assert!(report_v6.alerts.is_empty());
}

#[test]
fn sybil_subnet_scoring_is_monotonic_when_floodfills_increase() {
    let det = SybilDetector::new();
    let own = [0xFFu8; 32];
    let build = |ff_count: u8| -> Vec<RouterSybilSnapshot> {
        (0..12u8)
            .map(|i| {
                let mut h = [0u8; 32];
                h[0] = 0x40 + i;
                h[31] = i;
                let ip: IpAddr = format!("198.51.100.{}", 10 + i).parse().unwrap();
                RouterSybilSnapshot {
                    hash: h,
                    is_floodfill: i < ff_count,
                    timestamp: 1_800_000_000_000,
                    endpoints: [(Some(ip), 9000), (None, 0)],
                    has_family: false,
                }
            })
            .collect()
    };

    let r5 = det.analyze(&build(5), &own);
    assert_eq!(r5.flagged_count, 12);
    let r6 = det.analyze(&build(6), &own);
    assert_eq!(
        r6.flagged_count, 12,
        "adding a 6th floodfill to a 12-router /24 must not unflag the 6 non-floodfills"
    );
}

#[test]
fn sybil_safety_cap_tie_breaking_is_deterministic() {
    let det = SybilDetector::new();
    let own = [0xFFu8; 32];
    let mut snaps = Vec::with_capacity(200);
    // Thirty-six equally scored routers share one IP, alongside 164 honest
    // routers that stand alone.
    let shared: IpAddr = "198.51.100.200".parse().unwrap();
    for i in 0..36u8 {
        let mut h = [0u8; 32];
        h[0] = 0x01;
        h[31] = i;
        snaps.push(RouterSybilSnapshot {
            hash: h,
            is_floodfill: false,
            timestamp: 1_800_000_000_000,
            endpoints: [(Some(shared), 9000 + i as u16), (None, 0)],
            has_family: false,
        });
    }
    for i in 0..164u16 {
        let mut h = [0u8; 32];
        h[0] = 0x80;
        h[30] = (i >> 8) as u8;
        h[31] = (i & 0xFF) as u8;
        let ip: IpAddr = format!("192.0.{}.{}", (i / 250) + 1, (i % 250) + 1)
            .parse()
            .unwrap();
        snaps.push(RouterSybilSnapshot {
            hash: h,
            is_floodfill: false,
            timestamp: 1_800_000_000_000,
            endpoints: [(Some(ip), 9000), (None, 0)],
            has_family: false,
        });
    }

    let first_report = det.analyze(&snaps, &own);
    assert_eq!(first_report.flagged_count, 30); // Fifteen percent of 200.
    let first_set = det.flagged_snapshot();
    for _ in 0..16 {
        let r = det.analyze(&snaps, &own);
        assert_eq!(r.flagged_count, 30);
        assert_eq!(det.flagged_snapshot(), first_set);
    }
}

#[tokio::test]
async fn sybil_requires_verified_known_family_signature_for_subnet_exemption() {
    use ed25519_dalek::{Signer, SigningKey};
    use i2p_core::identity::IdentityEx;
    use i2p_core::router_info::RouterInfo;
    use i2p_crypto::keys::RouterKeys;

    let families = crate::families::FamiliesManager::new();
    let fam_sk = SigningKey::from_bytes(&[0x42u8; 32]);
    let fam_vk = fam_sk.verifying_key().to_bytes();
    families
        .register_family_key(
            "legitfam",
            i2p_crypto::rsa::FamilyCertKey::Ed25519(fam_vk),
            vec![],
        )
        .await;

    let make_ff = |ip: &str, family: Option<(&str, Option<String>)>| -> RouterInfo {
        let keys = RouterKeys::generate();
        let (pub_key, sign_key) = keys.router_identity();
        let identity = IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
        let mut ri = RouterInfo::with_ntcp2_version(
            identity,
            ip.to_string(),
            12345,
            i2p_core::i2p_base64::encode(keys.x25519_public.to_bytes()),
            i2p_core::i2p_base64::encode(keys.ntcp2_iv),
            0,
        );
        ri.addresses[0].options.insert("host".into(), ip.to_string());
        ri.addresses[0].options.insert("port".into(), "12345".into());
        ri.add_cap('f');
        if let Some((fam_name, sig_opt)) = family {
            ri.properties.insert("family".into(), fam_name.into());
            if let Some(sig) = sig_opt {
                ri.properties.insert("family.sig".into(), sig);
            }
        }
        crate::test_support::sign(&mut ri, &keys.ed25519_signing);
        ri
    };

    // In the first case, six floodfills in one /24 claim an unverified or
    // forged family, with both unsigned claims and a bogus 64-byte signature,
    // and they must still be flagged.
    let netdb_forged = i2p_netdb::NetDb::new();
    for i in 0..6u8 {
        let ip = format!("203.0.113.{}", 10 + i);
        let bogus_sig = if i % 2 == 0 {
            None
        } else {
            Some(i2p_core::i2p_base64::encode([0xAAu8; 64]))
        };
        let ri = make_ff(&ip, Some(("forgedfam", bogus_sig)));
        netdb_forged.insert(crate::test_support::seal(ri)).await;
    }
    let det = Arc::new(SybilDetector::new());
    let rep_forged = det
        .analyze_netdb_with_families(&netdb_forged, Some(&families), [0xFFu8; 32])
        .await;
    assert_eq!(
        rep_forged.flagged_count, 6,
        "unverified or forged family claims must not bypass /24 floodfill Sybil rules"
    );

    // In the second case, six floodfills in one /24 present a valid Ed25519
    // `family.sig` from the registered family key and keep the family
    // exemption.
    let netdb_legit = i2p_netdb::NetDb::new();
    for i in 0..6u8 {
        let ip = format!("198.51.100.{}", 10 + i);
        let keys = RouterKeys::generate();
        let (pub_key, sign_key) = keys.router_identity();
        let identity = IdentityEx::new_ed25519_x25519(&pub_key, &sign_key);
        let ident_hash = *identity.ident_hash();
        let mut msg = Vec::with_capacity("legitfam".len() + 32);
        msg.extend_from_slice(b"legitfam");
        msg.extend_from_slice(&ident_hash);
        let sig = fam_sk.sign(&msg).to_bytes();
        let mut ri = RouterInfo::with_ntcp2_version(
            identity,
            ip.clone(),
            12345,
            i2p_core::i2p_base64::encode(keys.x25519_public.to_bytes()),
            i2p_core::i2p_base64::encode(keys.ntcp2_iv),
            0,
        );
        ri.addresses[0].options.insert("host".into(), ip);
        ri.addresses[0].options.insert("port".into(), "12345".into());
        ri.add_cap('f');
        ri.properties.insert("family".into(), "LegitFam".into());
        ri.properties
            .insert("family.sig".into(), i2p_core::i2p_base64::encode(sig));
        crate::test_support::sign(&mut ri, &keys.ed25519_signing);
        netdb_legit.insert(crate::test_support::seal(ri)).await;
    }
    let rep_legit = det
        .analyze_netdb_with_families(&netdb_legit, Some(&families), [0xFFu8; 32])
        .await;
    assert_eq!(
        rep_legit.flagged_count, 0,
        "cryptographically verified known family members keep the subnet exemption"
    );
}
