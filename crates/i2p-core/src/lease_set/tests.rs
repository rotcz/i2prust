use super::*;

#[test]
fn test_tunnel_id() {
    let tid = TunnelId::new(0xDEADBEEF);
    assert_eq!(tid.to_be_bytes(), [0xDE, 0xAD, 0xBE, 0xEF]);
    assert_eq!(TunnelId::from_be_bytes([0xDE, 0xAD, 0xBE, 0xEF]), tid);
}

#[test]
fn test_lease_roundtrip() {
    let gw = [0x01u8; 32];
    let tid = TunnelId::new(42);
    let lease = Lease::new(gw, tid, Duration::from_secs(3600));
    let serialized = lease.serialize();
    let deserialized = Lease::deserialize(&serialized).unwrap();
    assert_eq!(deserialized.tunnel_gw, gw);
    assert_eq!(deserialized.tunnel_id, tid);
    assert_eq!(deserialized.start_ms, lease.start_ms);
    assert_eq!(deserialized.end_ms, lease.end_ms);
}

#[test]
fn test_lease_set_roundtrip() {
    let gw = [0x02u8; 32];
    let tid = TunnelId::new(100);
    let lease = Lease::new(gw, tid, Duration::from_secs(1800));
    let mut ls = LeaseSet::new([0xAAu8; 32], vec![lease]);
    ls.sign(vec![0xBBu8; 64]);
    let serialized = ls.serialize();
    let deserialized = LeaseSet::deserialize(&serialized).unwrap();
    assert_eq!(deserialized.dest_key, ls.dest_key);
    assert_eq!(deserialized.leases.len(), 1);
    assert_eq!(deserialized.leases[0].tunnel_id, tid);
    assert_eq!(deserialized.signature.len(), 64);
}

#[test]
fn test_lease_validity() {
    let gw = [0x03u8; 32];
    let tid = TunnelId::new(7);
    let lease = Lease::new(gw, tid, Duration::from_secs(3600));
    // A lease must be valid as soon as it has been created.
    assert!(lease.is_valid());
}
