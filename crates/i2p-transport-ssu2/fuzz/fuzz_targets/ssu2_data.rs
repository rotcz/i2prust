#![no_main]
use libfuzzer_sys::fuzz_target;
use i2p_transport_ssu2::data_phase::process_data;

// Exercises the data-phase AEAD decoder against arbitrary bytes, so that no
// malformed datagram can disturb it.
fuzz_target!(|data: &[u8]| {
    let recv_keys = [0x11u8; 64];
    let _ = process_data(0x0102030405060708, &recv_keys, data);
});
