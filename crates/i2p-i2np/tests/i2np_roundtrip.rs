use i2p_i2np::msg::{I2npMessage, I2npMessageType};

#[test]
fn i2np_roundtrip() {
    let msg = I2npMessage {
        msg_type: I2npMessageType::Garlic,
        payload: b"hello".to_vec(),
    };
    let id = 0xAABBCCDD;
    let exp = 1_700_000_000_000u64;
    let enc = msg.encode_full(id, exp);
    let (dec, id2, exp2) = I2npMessage::decode_full(&enc).unwrap();
    assert!(matches!(dec.msg_type, I2npMessageType::Garlic));
    assert_eq!(dec.payload, b"hello");
    assert_eq!(id2, id);
    assert_eq!(exp2, exp);
}
