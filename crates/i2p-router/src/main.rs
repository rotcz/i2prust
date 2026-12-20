//! The binary entry point of the I2P router keeps its own work as modest as a
//! door that opens onto a larger room: all of the router lives in the library
//! crate (`src/lib.rs`), where integration tests under `tests/` reach the
//! same code through the `test_api` facade, and a binary-only crate, however
//! convenient in principle, could not be linked in that way at all.

fn main() -> anyhow::Result<()> {
    i2p_router::run()
}
