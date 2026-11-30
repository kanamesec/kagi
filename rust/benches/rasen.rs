// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Criterion benchmarks: Rasen-768 and Rasen-Sign next to the bare
//! ML-KEM-768 / ML-DSA-65 strands, so the cost of the second strand and the
//! combiner is visible. Run with `cargo bench`.

use criterion::{Criterion, criterion_group, criterion_main};
use ml_dsa::{MlDsa65, SigningKey};
use ml_kem::{Decapsulate, Encapsulate, Generate, KeyExport, ml_kem_768::DecapsulationKey};
use rasen::{kem, sign};
use std::hint::black_box;

const CTX: &[u8] = b"bench/v1";
const MSG: &[u8] = b"Rasen benchmark message, 64 bytes long ......................!";

fn kem_benches(c: &mut Criterion) {
    let mut g = c.benchmark_group("kem");
    g.bench_function("ML-KEM-768/keygen", |b| {
        b.iter(|| black_box(DecapsulationKey::generate()))
    });
    let dk = DecapsulationKey::generate();
    let ek = dk.encapsulation_key().clone();
    g.bench_function("ML-KEM-768/encaps", |b| {
        b.iter(|| black_box(ek.encapsulate()))
    });
    let (ct, _) = ek.encapsulate();
    g.bench_function("ML-KEM-768/decaps", |b| {
        b.iter(|| black_box(dk.decapsulate(&ct)))
    });
    let _ = ek.to_bytes();

    g.bench_function("Rasen-768/keygen", |b| b.iter(|| black_box(kem::keygen())));
    let (pk, sk) = kem::keygen();
    g.bench_function("Rasen-768/encaps", |b| {
        b.iter(|| black_box(kem::encapsulate(&pk, CTX).unwrap()))
    });
    let (ct, _) = kem::encapsulate(&pk, CTX).unwrap();
    g.bench_function("Rasen-768/decaps", |b| {
        b.iter(|| black_box(kem::decapsulate(&sk, ct.as_bytes(), CTX).unwrap()))
    });
    g.finish();
}

fn sign_benches(c: &mut Criterion) {
    use ml_dsa::signature::{Keypair, Signer, Verifier};
    let mut g = c.benchmark_group("sign");
    g.bench_function("ML-DSA-65/keygen", |b| {
        b.iter(|| black_box(SigningKey::<MlDsa65>::generate()))
    });
    let dsk = SigningKey::<MlDsa65>::generate();
    let dvk = dsk.verifying_key();
    g.bench_function("ML-DSA-65/sign", |b| b.iter(|| black_box(dsk.sign(MSG))));
    let s = dsk.sign(MSG);
    g.bench_function("ML-DSA-65/verify", |b| {
        b.iter(|| black_box(dvk.verify(MSG, &s).is_ok()))
    });

    g.bench_function("Rasen-Sign/keygen", |b| {
        b.iter(|| black_box(sign::keygen()))
    });
    let (pk, sk) = sign::keygen();
    g.bench_function("Rasen-Sign/sign", |b| {
        b.iter(|| black_box(sign::sign(&sk, MSG, CTX).unwrap()))
    });
    let sig = sign::sign(&sk, MSG, CTX).unwrap();
    g.bench_function("Rasen-Sign/verify", |b| {
        b.iter(|| black_box(sign::verify(&pk, MSG, sig.as_bytes(), CTX)))
    });
    g.finish();
}

criterion_group!(benches, kem_benches, sign_benches);
criterion_main!(benches);
