use super::*;

#[test]
fn each_protocol_maps_to_the_console_row() {
    let sam = sam_row(SamSessionSnapshot {
        id: "site".to_string(),
        style: "DATAGRAM",
        address: Some("abc.b32.i2p".to_string()),
        transient: false,
        age_secs: 120,
        idle_secs: 5,
    });
    assert_eq!(sam.id, "site");
    assert_eq!(sam.style, "DATAGRAM");
    assert_eq!(sam.address.as_deref(), Some("abc.b32.i2p"));
    assert_eq!(sam.transient, Some(false));
    assert_eq!((sam.age_secs, sam.idle_secs), (120, Some(5)));

    let i2cp = i2cp_row(I2cpSessionSnapshot {
        id: 7,
        address: None,
        transient: true,
        has_lease_set: true,
        age_secs: 30,
        idle_secs: 1,
    });
    assert_eq!(i2cp.id, "7");
    assert_eq!(i2cp.style, "I2CP");
    assert_eq!(i2cp.address, None);

    let bob = bob_row(BobTunnelSnapshot {
        nick: "mail".to_string(),
        style: "HTTP_PROXY",
        address: Some("xyz.b32.i2p".to_string()),
        running: true,
        age_secs: 9,
    });
    assert_eq!(bob.id, "mail");
    assert_eq!(bob.style, "HTTP_PROXY");
    assert_eq!(
        bob.idle_secs, None,
        "BOB has no last-activity timestamp to report"
    );
    assert_eq!(bob.transient, None);
}

#[tokio::test]
async fn an_empty_monitor_reports_every_bridge_as_absent() {
    let snapshot = BridgeMonitor::default().snapshot().await;
    assert_eq!(snapshot, BridgesSnapshot::default());
}
