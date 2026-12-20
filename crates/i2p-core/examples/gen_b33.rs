//! A small development helper that prints a freshly generated b33 address,
//! with its `.b32.i2p` suffix, together with the destination hash it was
//! derived from, so that the router's b33 resolution path can be exercised
//! by hand:
//!
//! ```text
//! cargo run -p i2p-core --example gen_b33
//! ```

use i2p_core::blinding::BlindedPublicKey;
use i2p_core::ed25519_dalek::SigningKey;
use i2p_core::identity::IdentityEx;

fn main() {
    let signing = SigningKey::generate(&mut rand::rng());
    let dest = IdentityEx::new_ed25519_x25519(&[7u8; 32], &signing.verifying_key().to_bytes());
    let key = BlindedPublicKey::from_identity(&dest, false).expect("blinded key");
    println!("b33:  {}.b32.i2p", key.to_b33().expect("b33"));
    println!("b64:  {}", i2p_core::i2p_base64::encode(dest.ident_hash()));
}
