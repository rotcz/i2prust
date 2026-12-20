use super::*;
#[test]
fn round_trip_stub_pack() {
    let mut lh = [0u8; 32];
    lh[0] = 1;
    let mut nh = [0u8; 32];
    nh[0] = 2;
    use x25519_dalek::StaticSecret;
    let clear =
        BuildRequestCleartext::random(0x11223344, lh, 0x55667788, nh, 0x80, 12345, 0xCAFEBABE);
    let hop_sk = StaticSecret::random();
    let hop_pk = PublicKey::from(&hop_sk);
    let (rec, _eph) = pack_request_record(&clear, &hop_pk);
    let out = unpack_request_record(&rec, &hop_sk).expect("unpack");
    assert_eq!(out.tunnel_id, clear.tunnel_id);
    assert_eq!(out.next_tunnel_id, clear.next_tunnel_id);
    assert_eq!(out.local_hash, clear.local_hash);
}
#[test]
fn reply_record_hash() {
    let r = build_reply_record(0);
    let mut hasher = Sha256::new();
    hasher.update(&r[32..528]);
    let h = hasher.finalize();
    assert_eq!(&r[0..32], &h[..]);
}
