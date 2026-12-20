//! Computes X25519 public keys from raw 32-byte private keys given in hex, a small
//! convenience for identifying session peers in interop logs:
//! `cargo run -p i2p-crypto --example x25519_pub -- <hex> [hex ...]`.

use x25519_dalek::{PublicKey, StaticSecret};

fn main() {
    for hex in std::env::args().skip(1) {
        let hex = hex.trim();
        if hex.len() != 64 {
            println!("{hex}: not 32 bytes");
            continue;
        }
        let mut arr = [0u8; 32];
        for i in 0..32 {
            arr[i] = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).expect("hex");
        }
        let sk = StaticSecret::from(arr);
        let pk = PublicKey::from(&sk);
        println!("{hex} -> {:?}", pk.to_bytes());
    }
}
