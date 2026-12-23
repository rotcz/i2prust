use super::*;
use std::net::Ipv4Addr;

fn ipv4(a: u8, b: u8, c: u8, d: u8) -> IpAddr {
    IpAddr::V4(Ipv4Addr::new(a, b, c, d))
}

/// Only a globally routable literal is accepted; anything else falls through to the
/// peer-reported path instead of publishing a dead endpoint.
#[test]
fn config_external_ip_validation() {
    assert_eq!(
        parse_config_v4(Some("93.184.216.7")),
        Some(Ipv4Addr::new(93, 184, 216, 7))
    );
    // Whitespace around the value is tolerated, as one expects from a hand-edited
    // configuration.
    assert_eq!(
        parse_config_v4(Some("  93.184.216.7 \n")),
        Some(Ipv4Addr::new(93, 184, 216, 7))
    );
    for bad in [
        "",
        "   ",
        "localhost",
        "example.com",
        "0.0.0.0",       // The wildcard address is not a publishable endpoint.
        "127.0.0.1",     // Loopback belongs to the local host alone.
        "10.1.2.3",      // A private address cannot be reached across the network.
        "192.168.1.10",  // Another private address, equally unreachable from outside.
        "169.254.1.1",   // A link-local address has meaning only on its own segment.
        "100.64.0.1",    // Carrier-grade NAT space is not globally routable.
        "::1",           // An IPv6 literal does not belong in the IPv4 configuration field.
    ] {
        assert_eq!(parse_config_v4(Some(bad)), None, "must reject {bad:?}");
    }
    assert_eq!(parse_config_v4(None), None);

    assert_eq!(
        parse_config_v6(Some("2a01:620:19ed:da00::1")),
        Some("2a01:620:19ed:da00::1".parse().unwrap())
    );
    for bad in ["", "fe80::1", "fd00::1", "::", "93.184.216.7", "not-an-ip"] {
        assert_eq!(parse_config_v6(Some(bad)), None, "must reject {bad:?}");
    }
}

/// The discovered UPnP address passes through the same routability gate as a configured
/// address: behind carrier-grade NAT the IGD reports a `100.64/10` or private WAN
/// literal that no peer can dial.
#[test]
fn upnp_address_uses_the_config_routability_gate() {
    assert!(publishable_external_v4(Ipv4Addr::new(93, 184, 216, 7)));
    for bad in [
        "0.0.0.0",
        "127.0.0.1",
        "10.1.2.3",
        "192.168.1.10",
        "169.254.1.1",
        "100.64.0.1",
    ] {
        let ip: Ipv4Addr = bad.parse().unwrap();
        assert!(!publishable_external_v4(ip), "must reject {bad}");
    }
}

/// Local IPv6 detection returns a globally routable address or nothing at all, never
/// loopback, link-local, or a unique-local address.
#[test]
fn local_ipv6_is_global_or_absent() {
    if let Some(v6) = local_ipv6() {
        assert!(
            i2p_core::router_info::is_globally_routable_host(&v6.to_string()),
            "local_ipv6 returned a non-global address {v6}"
        );
    }
}

#[test]
fn ssdp_location_parsing() {
    let resp = "HTTP/1.1 200 OK\r\nCACHE-CONTROL: max-age=1800\r\nlocation: http://192.168.1.1:5000/rootDesc.xml\r\nST: urn:schemas-upnp-org:device:InternetGatewayDevice:1\r\nUSN: uuid:xyz\r\n";
    assert_eq!(
        parse_ssdp_location(resp),
        Some("http://192.168.1.1:5000/rootDesc.xml".to_string())
    );
    let upper = resp.replace("location", "LOCATION");
    assert_eq!(
        parse_ssdp_location(&upper),
        Some("http://192.168.1.1:5000/rootDesc.xml".to_string())
    );
    assert_eq!(parse_ssdp_location("HTTP/1.1 200 OK\r\nST: foo\r\n"), None);
}

/// The datagram must carry the three headers a device needs to answer a scoped
/// M-SEARCH; a malformed request receives silence, which is indistinguishable from an
/// absent IGD.
#[test]
fn msearch_request_shape() {
    let req = msearch_request();
    assert!(req.starts_with("M-SEARCH * HTTP/1.1\r\n"));
    assert!(req.contains("HOST: 239.255.255.250:1900\r\n"));
    assert!(req.contains("MAN: \"ssdp:discover\"\r\n"));
    assert!(req.contains("MX: 2\r\n"));
    assert!(req.contains(&format!("ST: {IGD_DEVICE_ST}\r\n")));
    assert!(req.ends_with("\r\n\r\n"));
}

/// A probe on an interface without an IGD must give up on the deadline rather than
/// hang, because startup runs it before any transport exists; loopback can never carry
/// an IGD, which makes the test deterministic.
#[tokio::test]
async fn ssdp_probe_gives_up_on_an_interface_without_an_igd() {
    let started = std::time::Instant::now();
    let res = ssdp_search_on(ipv4(127, 0, 0, 1), Duration::from_millis(150)).await;
    assert!(res.is_err(), "loopback cannot answer SSDP: {res:?}");
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "probe overran its deadline: {:?}",
        started.elapsed()
    );
}

/// An SSDP reply is unauthenticated, so the `LOCATION` it carries may point back
/// only at the gateway that sent the datagram and must remain on a private or
/// link-local address; otherwise fetching the IGD description becomes an SSRF
/// primitive.
#[test]
fn ssdp_location_must_match_the_respondent() {
    let gateway = ipv4(192, 168, 31, 1);
    assert!(ssdp_location_allowed(
        "http://192.168.31.1:5000/rootDesc.xml",
        gateway
    ));
    // Any other host is refused, whether it lies on a private or a public address.
    assert!(!ssdp_location_allowed("http://192.168.31.2/x.xml", gateway));
    assert!(!ssdp_location_allowed(
        "http://203.0.113.7/x.xml",
        ipv4(203, 0, 113, 7)
    ));
    // Host names cannot be tied to the respondent, loopback is never a real IGD and is
    // the classic SSRF target, and non-HTTP schemes are refused.
    assert!(!ssdp_location_allowed("http://router.lan/x.xml", gateway));
    assert!(!ssdp_location_allowed(
        "http://127.0.0.1:7650/x.xml",
        ipv4(127, 0, 0, 1)
    ));
    assert!(!ssdp_location_allowed("https://192.168.31.1/x.xml", gateway));
    // Cloud metadata endpoints and IPv4 link-local (169.254.0.0/16) must never
    // be accepted as UPnP gateways, preventing spoofed-SSDP IMDS SSRF on shared
    // VM bridges.
    assert!(!ssdp_location_allowed(
        "http://169.254.169.254/latest/meta-data/",
        ipv4(169, 254, 169, 254)
    ));
    assert!(!ssdp_location_allowed(
        "http://169.254.170.2/v2/credentials",
        ipv4(169, 254, 170, 2)
    ));
    assert!(!ssdp_location_allowed(
        "http://[fd00:ec2::254]/latest/meta-data/",
        "fd00:ec2::254".parse().unwrap()
    ));
}

/// A UPnP action failure arrives as HTTP 500 with the real reason in the SOAP fault
/// `718 ConflictInMappingEntry`: the gateway already forwards this port, in practice
/// through an operator's static rule bound on purpose to a LAN address. Forwarding
/// works, and only the request to own the entry was refused, so the conflict is an
/// outcome rather than a failure; deleting the entry would destroy that rule, which is
/// why this code never does.
///
/// The state was verified benign on this network, where the healthy run of 2026-11-30
/// 00:32 logged `upnp_error=718` 106 times while tunnel tests reached 924 of 1,036 and
/// inbound tunnels established normally.
#[test]
fn a_718_conflict_means_already_forwarded() {
    let conflict: anyhow::Error = UpnpFault {
        code: Some("718".into()),
        status: "HTTP/1.1 500 Internal Server Error".into(),
    }
    .into();
    assert!(is_conflict(&conflict));
    assert!(conflict.to_string().contains("upnp_error=718"));

    let other: anyhow::Error = UpnpFault {
        code: Some("501".into()),
        status: "HTTP/1.1 500 Internal Server Error".into(),
    }
    .into();
    assert!(!is_conflict(&other), "only 718 means 'already mapped'");

    let no_code: anyhow::Error = UpnpFault {
        code: None,
        status: "HTTP/1.1 500 Internal Server Error".into(),
    }
    .into();
    assert!(!is_conflict(&no_code));
}

/// The SOAP fault body carries the reason, and logging only the status line hid
/// `718 ConflictInMappingEntry`, the answer an IGD gives when the operator already
/// forwards that port by hand, which is the expected case here.
#[test]
fn soap_fault_code_is_extracted() {
    let fault = "HTTP/1.1 500 Internal Server Error\r\nContent-Type: text/xml\r\n\r\n\
<?xml version=\"1.0\"?><s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\">\
<s:Body><s:Fault><faultcode>s:Client</faultcode><faultstring>UPnPError</faultstring>\
<detail><UPnPError xmlns=\"urn:schemas-upnp-org:control-1-0\"><errorCode>718</errorCode>\
<errorDescription>ConflictInMappingEntry</errorDescription></UPnPError></detail>\
</s:Fault></s:Body></s:Envelope>";
    assert_eq!(soap_fault_code(fault), Some("718"));
    assert_eq!(soap_fault_code("HTTP/1.1 200 OK\r\n\r\n<a>1</a>"), None);
}

#[test]
fn control_url_parsing_prefers_wanip() {
    let xml = "<root><device><serviceList>\
<service><serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</serviceType>\
<serviceId>urn:upnp-org:serviceId:WANIPConn1</serviceId>\
<controlURL>/upnp/control/WANIPConn1</controlURL></service>\
<service><serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>\
<controlURL>/upnp/control/WANPPPConn1</controlURL></service>\
</serviceList></device></root>";
    let (st, control) = parse_control_url(xml).unwrap();
    assert_eq!(st, "urn:schemas-upnp-org:service:WANIPConnection:1");
    assert_eq!(control, "/upnp/control/WANIPConn1");

    // With only the PPP connection service present, the parser falls back to it.
    let ppp = "<root><device><serviceList><service>\
<serviceType>urn:schemas-upnp-org:service:WANPPPConnection:1</serviceType>\
<controlURL>/ctl</controlURL></service></serviceList></device></root>";
    let (st, control) = parse_control_url(ppp).unwrap();
    assert_eq!(st, "urn:schemas-upnp-org:service:WANPPPConnection:1");
    assert_eq!(control, "/ctl");

    assert_eq!(parse_control_url("<root></root>"), None);
}

#[test]
fn url_splitting_and_resolution() {
    assert_eq!(
        split_url("http://192.168.1.1:5000/rootDesc.xml").unwrap(),
        ("192.168.1.1".to_string(), 5000, "/rootDesc.xml".to_string())
    );
    assert_eq!(
        split_url("http://checkip.amazonaws.com").unwrap(),
        ("checkip.amazonaws.com".to_string(), 80, "/".to_string())
    );
    assert_eq!(
        resolve_url(
            "http://192.168.1.1:5000/rootDesc.xml",
            "/upnp/control/WANIPConn1"
        )
        .unwrap(),
        "http://192.168.1.1:5000/upnp/control/WANIPConn1"
    );
    assert_eq!(
        resolve_url("http://192.168.1.1:5000/rootDesc.xml", "control").unwrap(),
        "http://192.168.1.1:5000/control"
    );
    assert_eq!(
        resolve_url("http://192.168.1.1/rootDesc.xml", "http://10.0.0.1/x").unwrap(),
        "http://10.0.0.1/x"
    );
}

#[test]
fn external_ip_from_soap_response() {
    let soap = "<s:Envelope><s:Body><u:GetExternalIPAddressResponse>\
<NewExternalIPAddress>203.0.113.7</NewExternalIPAddress>\
</u:GetExternalIPAddressResponse></s:Body></s:Envelope>";
    assert_eq!(parse_external_ip(soap), Some(ipv4(203, 0, 113, 7)));
    assert_eq!(parse_external_ip("<s:Envelope></s:Envelope>"), None);
}

#[test]
fn soap_bodies_are_well_formed() {
    let b = soap_get_external_ip_body("urn:schemas-upnp-org:service:WANIPConnection:1");
    assert!(b.contains("GetExternalIPAddress"));
    let m = soap_add_port_mapping_body(
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "UDP",
        2082,
        2082,
        "192.168.1.5",
        "i2p-rs SSU2",
        0,
    );
    assert!(m.contains("AddPortMapping"));
    assert!(m.contains("<NewProtocol>UDP</NewProtocol>"));
    assert!(m.contains("<NewInternalClient>192.168.1.5</NewInternalClient>"));
}

#[test]
fn upnp_url_blocks_crlf_injection_userinfo_and_loopback_ssrf() {
    let location = "http://192.168.1.1:5000/rootDesc.xml";

    // Legitimate relative and same-endpoint control URLs are allowed.
    let rel = resolve_url(location, "/upnp/control/WANIPConn1").expect("valid relative");
    assert!(control_url_allowed(location, &rel));
    assert!(control_url_allowed(
        location,
        "http://192.168.1.1:5000/ctl/IPConn"
    ));

    // Loopback SSRF (e.g. targeting the web console at 127.0.0.1:7650) is blocked.
    assert!(!control_url_allowed(
        location,
        "http://127.0.0.1:7650/api/shutdown"
    ));
    // Different LAN IP, different port, public IP, and DNS hostnames are blocked.
    assert!(!control_url_allowed(
        location,
        "http://192.168.1.2:5000/ctl/IPConn"
    ));
    assert!(!control_url_allowed(
        location,
        "http://192.168.1.1:80/admin"
    ));
    assert!(!control_url_allowed(
        location,
        "http://93.184.216.7:5000/ctl"
    ));
    assert!(!control_url_allowed(
        location,
        "http://localhost:7650/api/shutdown"
    ));

    // CRLF / space / control-character injection and userinfo are rejected by split_url & resolve_url.
    for evil in [
        "http://127.0.0.1:7650/api/shutdown HTTP/1.1\r\nHost: 127.0.0.1:7650\r\n\r\n{\"immediate\":true}",
        "http://192.168.1.1:5000/ctl\r\nX-Injected: 1",
        "http://192.168.1.1:5000/ctl\nX-Injected: 1",
        "http://192.168.1.1:5000/ctl with space",
        "http://user@192.168.1.1:5000/ctl",
        "http://192.168.1.1:5000/ctl#frag",
    ] {
        assert!(split_url(evil).is_err(), "split_url must reject {evil:?}");
        assert!(
            resolve_url(location, evil).is_err(),
            "resolve_url must reject {evil:?}"
        );
    }
    assert!(resolve_url(location, "/ctl\r\nHost: 127.0.0.1:7650").is_err());
}
