#![no_main]
//! Fuzzes the full I2NP and NTCP2 message decoders; whenever the full
//! decoder succeeds, the result is encoded again with a fixed message
//! id and timestamp, while the NTCP2 result is simply discarded.

use i2p_i2np::msg::I2npMessage;
use libfuzzer_sys::fuzz_target;

const NOW_MS: u64 = 1_798_761_600_000;

fuzz_target!(|data: &[u8]| {
    if let Ok((msg, _, _)) = I2npMessage::decode_full(data) {
        let _ = msg.encode_full(0x1122_3344, NOW_MS);
    }
    let _ = I2npMessage::decode_ntcp2(data);
});
