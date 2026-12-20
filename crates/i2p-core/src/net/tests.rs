use super::*;

#[test]
fn reserved_range_table_matches_i2pd() {
    let p = |s: &str| s.parse::<SocketAddr>().unwrap();
    // Every IPv4 entry of the reserved table, as the published convention lists them.
    for reserved in [
        "0.0.0.1:1",
        "10.0.0.1:1",
        "100.64.0.1:1",
        "127.0.0.1:1",
        "169.254.1.1:1",
        "172.16.0.1:1",
        "192.0.0.1:1",
        "192.0.2.1:1",
        "192.88.99.1:1",
        "192.168.1.1:1",
        "198.18.0.1:1",
        "198.19.255.254:1",
        "198.51.100.1:1",
        "203.0.113.5:1",
        "224.0.0.1:1",
        "255.255.255.255:1",
    ] {
        assert!(is_reserved_range(&p(reserved)), "{reserved} reserved");
    }
    // Addresses that belong to the public Internet, among them one lying just outside
    // the `172.16/12` block.
    for public in ["8.8.8.8:1", "1.1.1.1:1", "172.32.0.1:1", "100.128.0.1:1"] {
        assert!(!is_reserved_range(&p(public)), "{public} public");
    }
    // The standard special-purpose IPv6 prefixes, each expected to be refused.
    assert!(is_reserved_range(&p("[fe80::1]:1")));
    assert!(is_reserved_range(&p("[fc00::1]:1")));
    assert!(is_reserved_range(&p("[fd12::1]:1")));
    assert!(is_reserved_range(&p("[2001:db8::1]:1")));
    assert!(!is_reserved_range(&p("[2001:4860:4860::8888]:1")));
    // IPv4-mapped forms, as a dual-stack listener reports them, must reach the IPv4
    // table.
    assert!(is_reserved_range(&p("[::ffff:10.0.0.1]:1")));
    assert!(is_reserved_range(&p("[::ffff:192.168.1.1]:1")));
    assert!(is_reserved_range(&p("[::ffff:127.0.0.1]:1")));
    assert!(!is_reserved_range(&p("[::ffff:8.8.8.8]:1")));
}

#[test]
fn canonical_forms_unmap_v4_mapped() {
    let mapped: std::net::IpAddr = "::ffff:82.64.41.82".parse().unwrap();
    assert_eq!(canonical_ip(mapped).to_string(), "82.64.41.82");
    let sa: SocketAddr = "[::ffff:82.64.41.82]:51149".parse().unwrap();
    assert_eq!(canonical_sockaddr(sa).to_string(), "82.64.41.82:51149");
    let v6: std::net::IpAddr = "2001:db8::1".parse().unwrap();
    assert_eq!(canonical_ip(v6), v6);
    let v4: std::net::IpAddr = "10.0.0.1".parse().unwrap();
    assert_eq!(canonical_ip(v4), v4);
}
