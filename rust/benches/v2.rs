// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Criterion benchmarks for Rasen v2: HPKE at Level 3 and Level 5, and the
//! RFC 10073 composite signature. Run with `cargo bench --features v2 --bench v2`.

use criterion::{Criterion, criterion_group, criterion_main};
use rasen::v2::{hpke, kem, sign};
use std::hint::black_box;

const INFO: &[u8] = b"bench/v2";
const MSG: &[u8] = b"Rasen benchmark message, 64 bytes long ......................!";

fn hpke_benches(c: &mut Criterion) {
    let mut g = c.benchmark_group("v2-hpke");
    for (name, s) in [
        ("L3 X-Wing", hpke::LEVEL3),
        ("L5 MLKEM1024-P384", hpke::LEVEL5),
    ] {
        g.bench_function(format!("{name}/keygen"), |b| {
            b.iter(|| black_box(kem::keygen(s.kem)))
        });
        let (pk, sk) = kem::keygen(s.kem);
        g.bench_function(format!("{name}/seal"), |b| {
            b.iter(|| black_box(hpke::seal(&pk, MSG, INFO, b"", s).unwrap()))
        });
        let (enc, ct) = hpke::seal(&pk, MSG, INFO, b"", s).unwrap();
        g.bench_function(format!("{name}/open"), |b| {
            b.iter(|| black_box(hpke::open(&sk, &enc, &ct, INFO, b"", s).unwrap()))
        });
    }
    g.finish();
}

fn sign_benches(c: &mut Criterion) {
    let mut g = c.benchmark_group("v2-sign");
    g.bench_function("MLDSA65-Ed25519/keygen", |b| {
        b.iter(|| black_box(sign::keygen()))
    });
    let (pk, sk) = sign::keygen();
    g.bench_function("MLDSA65-Ed25519/sign", |b| {
        b.iter(|| black_box(sign::sign(&sk, MSG, INFO).unwrap()))
    });
    let sig = sign::sign(&sk, MSG, INFO).unwrap();
    g.bench_function("MLDSA65-Ed25519/verify", |b| {
        b.iter(|| black_box(sign::verify(&pk, MSG, &sig, INFO)))
    });
    g.finish();
}

criterion_group!(benches, hpke_benches, sign_benches);
criterion_main!(benches);
