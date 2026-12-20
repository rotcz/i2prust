use super::*;
use crate::destination::LocalDestination;
use crate::ls2::Lease2;

#[test]
fn service_key_validation_matches_proposal_167() {
    let key = ServiceKey::parse("_smtp._tcp").unwrap();
    assert_eq!(key.service, "smtp");
    assert_eq!(key.proto, "tcp");
    assert_eq!(key.to_option_key(), "_smtp._tcp");

    assert!(ServiceKey::parse("_domain-s._udp").is_ok());
    // Wildcards, uppercase letters, leading or trailing hyphens, and a trailing dot are
    // all refused.
    assert!(ServiceKey::parse("_*._tcp").is_err());
    assert!(ServiceKey::parse("_SMTP._tcp").is_err());
    assert!(ServiceKey::parse("_-smtp._tcp").is_err());
    assert!(ServiceKey::parse("_smtp-._tcp").is_err());
    assert!(ServiceKey::parse("_smtp._tcp.").is_err());
    assert!(ServiceKey::parse("smtp._tcp").is_err());
}

#[test]
fn parse_and_format_self_and_redirect_records() {
    let self_recs = parse_service_records("0 999999 25").unwrap();
    assert_eq!(
        self_recs,
        vec![ServiceRecord::SelfService {
            ttl: 999999,
            port: 25,
            app_options: None,
        }]
    );
    assert_eq!(format_service_records(&self_recs).unwrap(), "0 999999 25");

    // A redirect spread across several servers, including the shorthand continuation
    // shown in Proposal 167.
    let b1 = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.b32.i2p";
    let b2 = "cccccccccccccccccccccccccccccccccccccccccccccccccccc.b32.i2p";
    let wire = format!("1 86400 0 0 25 {b1},86400 1 0 25 {b2}");
    let recs = parse_service_records(&wire).unwrap();
    assert_eq!(recs.len(), 2);
    assert_eq!(
        recs[0],
        ServiceRecord::Redirect {
            ttl: 86400,
            priority: 0,
            weight: 0,
            port: 25,
            target: b1.to_string(),
            app_options: None,
        }
    );
    assert_eq!(
        recs[1],
        ServiceRecord::Redirect {
            ttl: 86400,
            priority: 1,
            weight: 0,
            port: 25,
            target: b2.to_string(),
            app_options: None,
        }
    );

    // A redirect carrying application options, here the email-forwarding example from
    // Proposal 167.
    let fwd = parse_service_records("1 86400 0 0 25 smtp.postman.i2p example@mail.i2p").unwrap();
    assert_eq!(
        fwd,
        vec![ServiceRecord::Redirect {
            ttl: 86400,
            priority: 0,
            weight: 0,
            port: 25,
            target: "smtp.postman.i2p".to_string(),
            app_options: Some("example@mail.i2p".to_string()),
        }]
    );

    // Each of these is invalid for its own reason: a zero TTL, a trailing dot in the
    // target, or a record that mixes the self and redirect forms.
    assert!(parse_service_records("0 0 25").is_err());
    assert!(parse_service_records("1 86400 0 0 25 smtp.postman.i2p.").is_err());
    assert!(parse_service_records("0 86400 25,1 86400 0 0 25 smtp.postman.i2p").is_err());
}

#[test]
fn ls2_properties_are_sorted_and_verified_with_target_self_check() {
    let dest = LocalDestination::generate();
    let options = vec![
        ("_smtp._tcp".to_string(), "0 86400 25".to_string()),
        ("_domain._udp".to_string(), "0 86400 53".to_string()),
    ];
    let leases = vec![Lease2::new([0xAAu8; 32], 42, 1_800_000_600)];
    let ls2_bytes = dest
        .build_ls2_with_options(&leases, 1_800_000_000, 600, &options)
        .unwrap();
    let ls2 = LeaseSet2::parse_and_verify_at(&ls2_bytes, 1_800_000_000).unwrap();

    // The keys must emerge in canonical order, with `_domain._udp` placed before
    // `_smtp._tcp`.
    let parsed_props = ls2.parsed_properties().unwrap();
    assert_eq!(parsed_props[0].0, "_domain._udp");
    assert_eq!(parsed_props[1].0, "_smtp._tcp");

    assert!(verify_target_self_record(&ls2, "smtp", "tcp"));
    assert!(verify_target_self_record(&ls2, "domain", "udp"));
    assert!(!verify_target_self_record(&ls2, "http", "tcp"));
}

#[test]
fn i2cp_option_extraction_and_sam_formatting_sanitize_invalid_entries() {
    let mut map = HashMap::new();
    map.insert(
        "i2cp.leaseSetOption.1".to_string(),
        "_smtp._tcp=0 86400 25".to_string(),
    );
    map.insert(
        "i2cp.leaseSetOption.0".to_string(),
        "_domain._udp=0 86400 53".to_string(),
    );
    map.insert("other.key".to_string(), "ignored".to_string());
    let extracted = extract_i2cp_leaseset_options(&map);
    assert_eq!(
        extracted,
        vec![
            ("_domain._udp".to_string(), "0 86400 53".to_string()),
            ("_smtp._tcp".to_string(), "0 86400 25".to_string()),
        ]
    );

    let sam = format_sam_options(&[
        ("_smtp._tcp".to_string(), "0 86400 25".to_string()),
        ("bad=key".to_string(), "val".to_string()),
        ("newline".to_string(), "evil\nINJECT".to_string()),
        ("simple".to_string(), "ok".to_string()),
    ]);
    assert_eq!(sam, " OPTION:_smtp._tcp=\"0 86400 25\" OPTION:simple=ok");
}
