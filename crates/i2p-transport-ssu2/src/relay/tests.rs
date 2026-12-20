use super::*;

#[test]
fn relay_conn_ids_match_i2pd_introduce() {
    // The source connID is htobe64((nonce << 32) | nonce) and the destination
    // is its bitwise complement. On little-endian hosts htobe64 is a byte
    // swap, and headers write connIDs as raw host words, so the wire bytes
    // are the little-endian form of the source, equal to the big-endian form
    // of nonce followed by nonce.
    let (src, dst) = relay_conn_ids(0x0102_0304);
    assert_eq!(src.to_le_bytes(), [1, 2, 3, 4, 1, 2, 3, 4]);
    assert_eq!(dst, !src);
}

#[test]
fn relay_request_data_round_trip() {
    let req = RelayRequestEvent {
        flag: 0,
        nonce: 0x11223344,
        relay_tag: 0x55667788,
        ts_secs: 0x090A0B0C,
        ver: 2,
        endpoint: vec![0x7f, 0, 0, 1, 0x12, 0x34],
        signature: vec![0xEE; 64],
    };
    let data = relay_request_data(&req);
    assert_eq!(&data[0..4], &0x11223344u32.to_be_bytes());
    assert_eq!(&data[4..8], &0x55667788u32.to_be_bytes());
    assert_eq!(&data[8..12], &0x090A0B0Cu32.to_be_bytes());
    assert_eq!(data[12], 2);
    assert_eq!(data[13], 6);
    assert_eq!(&data[14..20], &[0x7f, 0, 0, 1, 0x12, 0x34]);
    assert_eq!(data.len(), 14 + 6 + 64);
}
