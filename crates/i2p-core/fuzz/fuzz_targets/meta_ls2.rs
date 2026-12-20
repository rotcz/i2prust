#![no_main]
//! Exercises `MetaLeaseSet2::parse` and `parse_and_verify_at` with arbitrary
//! bytes, including a serialization round trip whenever a parse succeeds.

use i2p_core::ls2::MetaLeaseSet2;
use libfuzzer_sys::fuzz_target;

const NOW: u64 = 1_798_761_600_000;

fuzz_target!(|data: &[u8]| {
    let _ = MetaLeaseSet2::parse(data);
    let _ = MetaLeaseSet2::parse_and_verify_at(data, NOW);
    if let Ok(ls) = MetaLeaseSet2::parse(data) {
        if let Ok(bytes) = ls.serialize() {
            let _ = MetaLeaseSet2::parse(&bytes);
        }
    }
});
