use super::*;

#[test]
fn clamps_and_defaults() {
    assert_eq!(clamp(0), 1500);
    assert_eq!(clamp(900), 1280);
    assert_eq!(clamp(9000), 1500);
    assert_eq!(clamp(1400), 1400);
}

#[test]
fn configured_value_wins_over_detection() {
    assert_eq!(effective(Some(1400), 1500), 1400);
    assert_eq!(effective(Some(1000), 1500), 1280);
    assert_eq!(effective(None, 1492), 1492);
    assert_eq!(effective(None, 0), 1500);
    // A detected value below the protocol floor is raised rather than
    // dropped, matching the reference behaviour of clamping at the boundary.
    assert_eq!(effective(None, 1000), 1280);
}

/// Both families are resolved from one enumeration, and the configured values
/// must emerge unchanged regardless of what the interfaces report.
#[test]
fn effective_pair_covers_both_families_in_one_pass() {
    let cfg = i2p_config::ConfigBuilder::default()
        .ssu2_mtu4(1400)
        .ssu2_mtu6(1300)
        .build();
    assert_eq!(effective_pair(&cfg), (1400, 1300));
    // When neither family is configured, both results are the clamped
    // detection or the 1500-byte default.
    let cfg = i2p_config::ConfigBuilder::default().build();
    let (v4, v6) = effective_pair(&cfg);
    let res = resolve(&cfg);
    assert_eq!((v4, v6), (res.v4.effective, res.v6.effective));
    assert!((SSU2_MIN_MTU..=SSU2_MAX_MTU).contains(&v4));
    assert!((SSU2_MIN_MTU..=SSU2_MAX_MTU).contains(&v6));
}

/// The rule requires that an explicit configuration neither enumerates adapters nor
/// probes an egress address.
#[test]
fn resolve_short_circuits_when_both_configured() {
    let cfg = i2p_config::ConfigBuilder::default()
        .ssu2_mtu4(1400)
        .ssu2_mtu6(1300)
        .build();
    let res = resolve(&cfg);
    for (info, expected) in [(&res.v4, 1400usize), (&res.v6, 1300)] {
        assert_eq!(info.source, MtuSource::Config);
        assert_eq!(info.detected_raw, 0, "no adapter was enumerated");
        assert_eq!(info.detected_after_quirk, 0);
        assert!(info.interface_name.is_none());
        assert!(info.egress_ip.is_none());
        assert_eq!(info.effective, expected);
        assert_eq!(info.advertised, advertised(expected));
    }
    assert_eq!(res.v4.configured, Some(1400));
    assert_eq!(res.v6.configured, Some(1300));
    assert!(res.resolved_at_ms > 0);

    // Zero means "not configured", because setting `ssu2.mtu4 = 0` disables
    // the cap.
    let cfg = i2p_config::ConfigBuilder::default()
        .ssu2_mtu4(0)
        .ssu2_mtu6(1300)
        .build();
    let res = resolve(&cfg);
    assert_eq!(res.v4.configured, None);
    assert_ne!(res.v4.source, MtuSource::Config);
    assert_eq!(res.v6.source, MtuSource::Config);
    assert_eq!(res.v6.effective, 1300);
}

/// The wildcard-bind pick must follow the egress interface rather than the smallest
/// adapter, so a VPN or Docker interface at 1420 bytes cannot lower the MTU of the
/// 1500-byte default-route interface.
#[test]
fn pick_interface_prefers_bind_then_egress_then_min() {
    let interfaces = vec![
        InterfaceInfo {
            name: "eth0".into(),
            addr: "192.0.2.10".parse().unwrap(),
            mtu: 1500,
        },
        InterfaceInfo {
            name: "wg0".into(),
            addr: "10.8.0.2".parse().unwrap(),
            mtu: 1420,
        },
    ];
    // The egress address takes precedence over the smallest interface of the
    // family.
    let (mtu, source, name) = pick_interface(
        &interfaces,
        true,
        None,
        Some("192.0.2.10".parse().unwrap()),
    );
    assert_eq!((mtu, source), (1500, MtuSource::InterfaceEgress));
    assert_eq!(name.as_deref(), Some("eth0"));
    // An explicit bind match takes precedence over the egress match.
    let (mtu, source, name) = pick_interface(
        &interfaces,
        true,
        Some("10.8.0.2".parse().unwrap()),
        Some("192.0.2.10".parse().unwrap()),
    );
    assert_eq!((mtu, source), (1420, MtuSource::InterfaceBind));
    assert_eq!(name.as_deref(), Some("wg0"));
    // When nothing matches, the smallest interface of the family is the
    // fallback.
    let (mtu, source, _) = pick_interface(&interfaces, true, None, None);
    assert_eq!((mtu, source), (1420, MtuSource::InterfaceMin));
    // An egress address that belongs to no adapter leads to the same
    // fallback.
    let (mtu, source, _) =
        pick_interface(&interfaces, true, None, Some("198.51.100.7".parse().unwrap()));
    assert_eq!((mtu, source), (1420, MtuSource::InterfaceMin));
    // When the family has no interfaces at all, the 1500-byte default stands.
    let (mtu, source, name) = pick_interface(&interfaces, false, None, None);
    assert_eq!((mtu, source, name), (0, MtuSource::Default, None));
}

/// APIPA addresses in `169.254.0.0/16` are self-assigned after DHCP failure,
/// leaving their adapter without a real path; such an address must never pull the
/// MTU down (a Windows-only filter).
#[test]
fn ipv4_apipa_is_filtered_from_mtu() {
    assert!(!ip_is_usable("169.254.1.1".parse().unwrap(), true));
    assert!(!ip_is_usable("169.254.1.1".parse().unwrap(), false));
    assert!(ip_is_usable("192.0.2.10".parse().unwrap(), false));
    assert!(ip_is_usable("10.8.0.2".parse().unwrap(), true));
    // Loopback is usable only for the bind-host check.
    assert!(ip_is_usable("127.0.0.1".parse().unwrap(), true));
    assert!(!ip_is_usable("127.0.0.1".parse().unwrap(), false));
    // An IPv6 link-local address is never a path.
    assert!(!ip_is_usable("fe80::1".parse().unwrap(), true));
    assert!(ip_is_usable("2001:db8::1".parse().unwrap(), false));
}

#[test]
fn only_non_default_values_are_published() {
    assert_eq!(advertised(1500), None);
    assert_eq!(advertised(1492), Some(1492));
    assert_eq!(advertised(1280), Some(1280));
    // Configured values below the floor are published as the clamped 1280,
    // because the reference warns and clamps rather than hiding the value.
    assert_eq!(advertised(1000), Some(1280));
}

#[test]
fn tunnel_quirks_match_java() {
    let he: IpAddr = "2001:470:1f0a::1".parse().unwrap();
    let route48: IpAddr = "2a06:a004:1::1".parse().unwrap();
    let plain: IpAddr = "2001:db8::1".parse().unwrap();
    assert_eq!(tunnel_quirk_named(he, 1500), (1472, Some("he-6in4")));
    assert_eq!(tunnel_quirk_named(route48, 1500), (1420, Some("route48")));
    assert_eq!(tunnel_quirk_named(plain, 1500), (1500, None));
    // There is nothing to correct below the quirk values.
    assert_eq!(tunnel_quirk_named(he, 1400), (1400, None));
}

/// The in-band SSU2 uplink consensus may lower the effective value and the
/// published `mtu`, but may never raise either and may never override a manual
/// `ssu2_mtu4` or `ssu2_mtu6` that is already lower.
#[test]
fn probed_uplink_only_narrows_the_resolution() {
    let detected = || family_info(None, 1500, MtuSource::InterfaceEgress, None, None, None);

    let mut narrowed = detected();
    apply_probed_uplink(&mut narrowed, Some(1492));
    assert_eq!(narrowed.probed_uplink, Some(1492));
    assert_eq!(narrowed.effective, 1492);
    assert_eq!(narrowed.advertised, Some(1492));
    assert_eq!(narrowed.source, MtuSource::Ssu2Probed);

    // A wider measurement, or a cleared one, leaves the detected path in
    // place.
    let mut wide = detected();
    apply_probed_uplink(&mut wide, Some(1500));
    assert_eq!(wide.effective, 1500);
    assert_eq!(wide.source, MtuSource::InterfaceEgress);
    let mut cleared = detected();
    apply_probed_uplink(&mut cleared, None);
    assert_eq!(cleared.effective, 1500);
    assert_eq!(cleared.probed_uplink, None);

    // An operator's manual cap below the measurement continues to win.
    let mut manual = family_info(Some(1400), 0, MtuSource::Config, None, None, None);
    apply_probed_uplink(&mut manual, Some(1492));
    assert_eq!(manual.effective, 1400);
    assert_eq!(manual.advertised, Some(1400));
    assert_eq!(manual.source, MtuSource::Config);
    assert_eq!(manual.probed_uplink, Some(1492));
}

/// When the real path lies below the SSU2 floor, the family is disabled rather than
/// raised to 1280, and a manual `ssu2_mtu*` above the physical value cannot conceal
/// the deficiency.
#[test]
fn a_physical_mtu_below_the_ssu2_floor_is_unusable() {
    let interfaces = vec![InterfaceInfo {
        name: "eth0".into(),
        addr: "192.0.2.10".parse().unwrap(),
        mtu: 1000,
    }];

    let cfg = i2p_config::ConfigBuilder::default()
        .ssu2_bind_host("192.0.2.10")
        .build();
    let res = resolve_with(&cfg, &interfaces, None, None);
    assert_eq!(res.v4.detected_raw, 1000);
    assert!(!res.v4.usable, "a 1000-byte path must not be published");
    // IPv6 is unknown on this host, so there is no evidence against it and it
    // remains usable.
    assert!(res.v6.usable);

    // The manual value above the physical 1000 bytes does not hide the
    // adapter's limit.
    let cfg = i2p_config::ConfigBuilder::default()
        .ssu2_bind_host("192.0.2.10")
        .ssu2_mtu4(1400)
        .build();
    let res = resolve_with(&cfg, &interfaces, None, None);
    assert_eq!(res.v4.effective, 1400);
    assert!(
        !res.v4.usable,
        "ssu2_mtu4 must not mask an adapter that cannot carry 1280"
    );

    // A manual value below the floor leaves the family unusable even when no
    // adapter is present.
    let cfg = i2p_config::ConfigBuilder::default().ssu2_mtu4(1000).build();
    let res = resolve_with(&cfg, &[], None, None);
    assert!(!res.v4.usable);
    assert_eq!(res.v4.effective, SSU2_MIN_MTU);
    assert!(res.v4.configured.is_some(), "the rejection is reported");

    // The value 1280 itself is the protocol floor and remains usable.
    let cfg = i2p_config::ConfigBuilder::default()
        .ssu2_mtu4(SSU2_MIN_MTU as u16)
        .build();
    let res = resolve_with(&cfg, &[], None, None);
    assert!(res.v4.usable);
    assert_eq!(res.v4.effective, SSU2_MIN_MTU);
}

/// The bind-host check needs the machine's own addresses, and loopback must
/// be among them: a listener on 127.0.0.1 is a valid setup, even though
/// loopback is filtered out of the MTU set because of its artificial
/// 65536-byte MTU.
#[test]
fn local_addresses_include_loopback() {        let addrs = local_addresses();
    if cfg!(any(windows, unix)) {
        assert!(
            addrs.iter().any(|ip| ip.is_loopback()),
            "loopback missing from {addrs:?}"
        );
        assert!(
            addrs.iter().all(|ip| !ip.is_unspecified()),
            "wildcard is not an address: {addrs:?}"
        );
    }
}

/// Detection must not panic, must report plausible values, and must fall back
/// to the family minimum when the requested address is not in the usable set,
/// as the reference explains by placing such a client "probably behind a
/// NAT".
#[test]
fn detection_runs_and_skips_loopback() {
    let all = detect(None);
    println!("detected interface MTU: v4={} v6={}", all.v4, all.v6);
    assert!(all.v4 == 0 || (576..=65535).contains(&all.v4));
    assert!(all.v6 == 0 || (576..=65535).contains(&all.v6));
    // Loopback belongs outside the usable set, so binding to it takes the
    // same fallback path as a wildcard bind.
    assert_eq!(
        detect(Some("127.0.0.1".parse().unwrap())).v4,
        all.v4,
        "an unmatched address falls back to the family minimum"
    );
}

#[test]
fn wildcard_binds_are_detection_targets() {
    assert_eq!(bind_target("0.0.0.0"), None);
    assert_eq!(bind_target("::"), None);
    assert_eq!(bind_target(""), None);
    assert_eq!(bind_target("example.com"), None);
    assert_eq!(
        bind_target("10.0.0.1"),
        Some("10.0.0.1".parse().unwrap())
    );
}
