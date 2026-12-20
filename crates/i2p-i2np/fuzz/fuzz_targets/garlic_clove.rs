#![no_main]
//! Fuzzes the ECIES garlic clove parser, offering it arbitrary bytes
//! and asking only that it decline them without panicking.

use i2p_i2np::garlic::parse_ecies_clove;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = parse_ecies_clove(data);
});
