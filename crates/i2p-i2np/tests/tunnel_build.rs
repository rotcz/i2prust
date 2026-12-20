use i2p_i2np::msg::{TunnelBuildMsg, TunnelBuildRecord, TunnelBuildReplyMsg};

#[test]
fn tunnel_build_roundtrip() {
    let mut r1 = [0u8; 528];
    r1[0..32].copy_from_slice(&[1u8; 32]);
    let mut r2 = [0u8; 528];
    r2[0..32].copy_from_slice(&[2u8; 32]);
    let empty = TunnelBuildRecord([0u8; 528]);
    let msg = TunnelBuildMsg {
        records: [
            TunnelBuildRecord(r1),
            TunnelBuildRecord(r2),
            empty.clone(),
            empty.clone(),
            empty.clone(),
            empty.clone(),
            empty.clone(),
            empty,
        ],
    };
    let enc = msg.encode();
    let dec = TunnelBuildMsg::decode(&enc).unwrap();
    assert_eq!(dec.records[0].0[0], 1);
    assert_eq!(dec.records[1].0[0], 2);
}

#[test]
fn tunnel_build_reply_roundtrip() {
    let mut r1 = [0u8; 528];
    r1[0..32].copy_from_slice(&[1u8; 32]);
    let mut r2 = [0u8; 528];
    r2[0..32].copy_from_slice(&[2u8; 32]);
    let empty = TunnelBuildRecord([0u8; 528]);
    let reply = TunnelBuildReplyMsg {
        records: [
            TunnelBuildRecord(r1),
            TunnelBuildRecord(r2),
            empty.clone(),
            empty.clone(),
            empty.clone(),
            empty.clone(),
            empty.clone(),
            empty,
        ],
    };
    let enc = reply.encode();
    let dec = TunnelBuildReplyMsg::decode(&enc).unwrap();
    assert_eq!(dec.records[0].0[0], 1);
    assert_eq!(dec.records[1].0[0], 2);
}
