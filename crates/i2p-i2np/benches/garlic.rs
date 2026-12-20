//! This benchmark suite measures the encoding and decoding of garlic
//! containers, following the legacy clove and payload wire formats that
//! still serve the ElGamal/AES path and the test fixtures.

use criterion::{criterion_group, criterion_main, Criterion};
use std::hint::black_box;
use i2p_i2np::garlic::{DeliveryInstructions, GarlicClove, GarlicPayload};
use i2p_i2np::msg::{I2npMessage, I2npMessageType};

fn bench_garlic(c: &mut Criterion) {
    let mut group = c.benchmark_group("garlic");

    // A few I2NP messages are prepared as cloves so that the payload
    // benches have something compact and repeatable to wrap.
    let msgs = vec![
        GarlicClove::new(
            DeliveryInstructions::Local,
            I2npMessage {
                msg_type: I2npMessageType::TunnelData,
                payload: vec![0xAAu8; 1024],
            },
        ),
        GarlicClove::new(
            DeliveryInstructions::Local,
            I2npMessage {
                msg_type: I2npMessageType::DatabaseStore,
                payload: vec![0xBBu8; 512],
            },
        ),
    ];

    group.bench_function("clove_encode_decode", |b| {
        b.iter(|| {
            let clove = GarlicClove::new(
                DeliveryInstructions::Local,
                I2npMessage {
                    msg_type: I2npMessageType::DatabaseStore,
                    payload: vec![0xCCu8; 512],
                },
            );
            let enc = clove.encode();
            GarlicClove::decode(black_box(&enc)).unwrap()
        })
    });

    group.bench_function("payload_encode_decode", |b| {
        b.iter(|| {
            let payload = GarlicPayload::new(black_box(msgs.clone()));
            let enc = payload.encode();
            GarlicPayload::decode(black_box(&enc)).unwrap()
        })
    });

    group.finish();
}

criterion_group!(benches, bench_garlic);
criterion_main!(benches);
