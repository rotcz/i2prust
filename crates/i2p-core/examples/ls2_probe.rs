//! An offline probe of a destination key file: it prints the identity hash in
//! hexadecimal, the ECIES public key, and the exact LS2 that a publication
//! would attach to New Session messages, including the key sections, the
//! lease count and the state of the signature.
//!
//! The probe mirrors the checks that the reference behaviour applies to the
//! lease set clove of an inbound New Session message: the lease count must be
//! greater than zero, the set must be current, the section key must equal the
//! static key of the New Session, and the signature must verify.
//!
//! The probe is invoked as `cargo run -p i2p-core --example ls2_probe -- <keys.json>`.

use std::path::Path;

use i2p_core::destination::LocalDestination;
use i2p_core::ls2::LeaseSet2;

fn main() -> anyhow::Result<()> {
    let path = std::env::args()
        .nth(1)
        .ok_or_else(|| anyhow::anyhow!("usage: ls2_probe <destination.keys.json>"))?;
    let dest = LocalDestination::load(Path::new(&path))?;
    let hash = dest.ident_hash();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();

    println!("== {path} ==");
    println!("identity hash : {}", hex::encode(hash));
    println!("crypto_type   : {}", dest.crypto_type);
    println!("enc public    : {}", hex::encode(dest.encryption_public()));

    for (label, leases) in [("empty", vec![]), ("one-synthetic", vec![synthetic_lease(now)])] {
        match dest.build_ls2(&leases, now as u32, 600) {
            Ok(bytes) => {
                println!("-- LS2 ({label}) len={} bytes", bytes.len());
                match LeaseSet2::parse(&bytes) {
                    Ok(parsed) => {
                        println!("   leases        : {}", parsed.leases.len());
                        println!("   published     : {} (now {})", parsed.published_secs, now);
                        println!("   expires_secs  : {}", parsed.expires_secs);
                        for (t, k) in &parsed.encryption_keys {
                            println!("   key section   : type={t} len={} key={}",
                                k.len(),
                                hex::encode(&k[..k.len().min(8)]));
                        }
                        if let Some((t, k)) = parsed.ratchet_key_section() {
                            println!("   ratchet sect  : type={t} key={}", hex::encode(&k[..8]));
                            let eq = k == dest.encryption_public();
                            println!("   equals enc pub: {eq}");
                        } else {
                            println!("   ratchet sect  : NONE");
                        }
                    }
                    Err(e) => println!("   PARSE FAIL: {e}"),
                }
                match LeaseSet2::parse_and_verify_at(&bytes, now) {
                    Ok(_) => println!("   verify        : OK"),
                    Err(e) => println!("   verify        : FAIL: {e}"),
                }
            }
            Err(e) => println!("-- LS2 ({label}) BUILD FAIL: {e}"),
        }
    }
    Ok(())
}

fn synthetic_lease(now: u64) -> i2p_core::ls2::Lease2 {
    i2p_core::ls2::Lease2::new([0x11u8; 32], 0x22334455, (now + 540) as u32)
}
