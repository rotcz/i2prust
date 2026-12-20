use criterion::{criterion_group, criterion_main, Criterion};
use std::hint::black_box;
use i2p_crypto::tunnel_crypto::{
    build_tunnel_inner_payload, tunnel_layer_decrypt, tunnel_layer_encrypt, LayerCipher,
    TUNNEL_DATA_BLOCK_SIZE,
};
use rand::Rng;

fn bench_tunnel_crypto(c: &mut Criterion) {
    let mut group = c.benchmark_group("tunnel_crypto");
    let mut rng = rand::rng();

    let mut layer_key = [0u8; 32];
    let mut layer_iv_key = [0u8; 32];
    rng.fill_bytes(&mut layer_key);
    rng.fill_bytes(&mut layer_iv_key);

    let region = build_tunnel_inner_payload(b"bench fragment", &mut rng);

    group.bench_function("layer_encrypt_1008B", |b| {
        b.iter(|| {
            tunnel_layer_encrypt(
                black_box(&layer_key),
                black_box(&layer_iv_key),
                black_box(&region),
            )
        })
    });

    let layered = tunnel_layer_encrypt(&layer_key, &layer_iv_key, &region).unwrap();
    group.bench_function("layer_decrypt_1008B", |b| {
        b.iter(|| {
            tunnel_layer_decrypt(
                black_box(&layer_key),
                black_box(&layer_iv_key),
                black_box(&layered),
            )
        })
    });

    // The whole outbound layering pass (`send_tunnel_data_with_delivery`): one cell
    // carried through three hops, the endpoint layer applied first in reverse hop
    // order.
    let mut ciphers = Vec::new();
    for _ in 0..3 {
        let mut k = [0u8; 32];
        let mut iv = [0u8; 32];
        rng.fill_bytes(&mut k);
        rng.fill_bytes(&mut iv);
        ciphers.push(LayerCipher::new(&k, &iv));
    }
    group.bench_function("layer_decrypt_3hops", |b| {
        b.iter(|| {
            let mut cur = black_box(region.to_vec());
            for cipher in ciphers.iter().rev() {
                cipher.decrypt_blocks(&mut cur).unwrap();
            }
            cur
        })
    });

    let mut frags = vec![0u8; 900];
    rng.fill_bytes(&mut frags);
    group.bench_function("build_inner_payload", |b| {
        b.iter(|| build_tunnel_inner_payload(black_box(&frags), black_box(&mut rng)))
    });

    let _ = TUNNEL_DATA_BLOCK_SIZE;
    group.finish();
}

criterion_group!(benches, bench_tunnel_crypto);
criterion_main!(benches);
