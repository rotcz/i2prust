//! A constant-time comparison helper for secrets such as the web console
//! password and the I2PControl authentication token, written so that a
//! secret may be tested without the clock learning anything it should not.

/// Compares two byte slices without an early exit: each byte pair is folded
/// into a single accumulator by XOR, and only the finished accumulator is
/// consulted, so the running time never betrays how many leading bytes of a
/// secret happened to match. The lengths are checked apart, since the length
/// of a secret is not itself treated as a secret, whereas a plain `==`
/// short-circuits at the first differing byte and thus lets anything able to
/// send repeated requests read the shared prefix out of the timing.
pub(crate) fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

#[cfg(test)]
mod tests;
