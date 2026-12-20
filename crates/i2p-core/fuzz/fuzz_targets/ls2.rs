#![no_main]
//! Exercises `LeaseSet2::parse` and `parse_and_verify_at` with arbitrary
//! bytes, including a serialization round trip whenever a parse succeeds.

use i2p_core::ls2::LeaseSet2;
use libfuzzer_sys::fuzz_target;

/// A fixed clock at 2027-01-01 00:00:00 UTC, so that expiry checks are deterministic.
const NOW: u64 = 1_798_761_600_000;

fuzz_target!(|data: &[u8]| {
    let _ = LeaseSet2::parse(data);
    let _ = LeaseSet2::parse_and_verify_at(data, NOW);
    if let Ok(ls) = LeaseSet2::parse(data) {
        if let Ok(bytes) = ls.serialize() {
            let _ = LeaseSet2::parse(&bytes);
        }
    }
});
