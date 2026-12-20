#![no_main]
//! Exercises `RouterInfo::deserialize` and the re-serialization that follows
//! a successful parse, with arbitrary input bytes.

use i2p_core::router_info::RouterInfo;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(ri) = RouterInfo::deserialize(data) {
        let _ = ri.serialize();
    }
});
