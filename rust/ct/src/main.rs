// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! dudect-style timing-leakage tests (Reparaz, Balasch, Verbauwhede, 2017).
//!
//! Each test times an operation on two classes of secret-dependent input
//! and runs Welch's t-test on the timing distributions. |t| below 4.5 after
//! many samples means no leak was detected at that sample size; it is
//! evidence, not proof. |t| above 4.5 means the timing depends on the class
//! and needs investigating.
//!
//! Run: `cargo run --release -- --continuous <test>` or without arguments
//! for one fixed-size pass over every test.

use dudect_bencher::rand::{Rng, RngCore};
use dudect_bencher::{BenchRng, Class, CtRunner, ctbench_main};
use kagi::{hpke, kem};

const N: usize = 20_000;

fn decap(runner: &mut CtRunner, rng: &mut BenchRng, k: kem::Kem) {
    // Class Left: valid ciphertexts. Class Right: uniformly random
    // ciphertexts of the right length, which ML-KEM handles by implicit
    // rejection. A leak here would tell an attacker whether a forged
    // ciphertext decrypted correctly (the basis of chosen-ciphertext
    // attacks on KEMs).
    let sk = kem::SecretKey::from_seed(k, &[42u8; 32]).unwrap();
    let ek = sk.public_key().to_vec();
    let mut inputs = Vec::with_capacity(N);
    for _ in 0..N {
        if rng.gen_bool(0.5) {
            let (_, ct) = kem::encapsulate_raw(k, &ek).unwrap();
            inputs.push((Class::Left, ct));
        } else {
            // Keep the classical half valid so both classes take the same
            // path through X25519 / P-384; randomise the ML-KEM half.
            let (_, mut ct) = kem::encapsulate_raw(k, &ek).unwrap();
            let pq = ct.len() - if k == kem::Kem::XWing { 32 } else { 97 };
            rng.fill_bytes(&mut ct[..pq]);
            inputs.push((Class::Right, ct));
        }
    }
    for (class, ct) in inputs {
        runner.run_one(class, || {
            let _ = std::hint::black_box(sk.decapsulate(std::hint::black_box(&ct)));
        });
    }
}

fn decap_xwing(runner: &mut CtRunner, rng: &mut BenchRng) {
    decap(runner, rng, kem::Kem::XWing)
}

fn decap_mlkem1024_p384(runner: &mut CtRunner, rng: &mut BenchRng) {
    decap(runner, rng, kem::Kem::MlKem1024P384)
}

fn hpke_open_tag(runner: &mut CtRunner, rng: &mut BenchRng) {
    // Class Left: authentic ciphertexts. Class Right: the same with the
    // last tag byte flipped. AEAD tag checks must not stop early.
    let sk = kem::PrivateKey::from_seed(kem::Kem::XWing, &[5u8; 32]).unwrap();
    let pk = sk.public_key().clone();
    let (enc, tx_ct) = {
        let (enc, mut tx) = hpke::setup_sender(&pk, b"ct", hpke::LEVEL3).unwrap();
        (enc, tx.seal(&[0u8; 256], b"").unwrap())
    };
    let mut inputs = Vec::with_capacity(N);
    for _ in 0..N {
        let mut ct = tx_ct.clone();
        if rng.gen_bool(0.5) {
            inputs.push((Class::Left, ct));
        } else {
            let last = ct.len() - 1;
            ct[last] ^= 1 << rng.gen_range(0..8);
            inputs.push((Class::Right, ct));
        }
    }
    for (class, ct) in inputs {
        // A fresh receiver each time so the sequence number is always 0.
        let rx = std::cell::RefCell::new(
            hpke::setup_receiver(&sk, &enc, b"ct", hpke::LEVEL3).unwrap(),
        );
        runner.run_one(class, || {
            let _ = std::hint::black_box(rx.borrow_mut().open(std::hint::black_box(&ct), b""));
        });
    }
}

fn private_key_decode(runner: &mut CtRunner, rng: &mut BenchRng) {
    // Class Left: all-zero seed. Class Right: random seeds. Decoding a key
    // from storage must not leak its value through timing.
    let mut inputs = Vec::with_capacity(N / 4);
    let base = kem::PrivateKey::from_seed(kem::Kem::XWing, &[0u8; 32])
        .unwrap()
        .to_bytes()
        .to_vec();
    for _ in 0..N / 4 {
        let mut b = base.clone();
        let class = if rng.gen_bool(0.5) {
            Class::Left
        } else {
            let n = b.len();
            rng.fill_bytes(&mut b[n - 32..]);
            Class::Right
        };
        inputs.push((class, b));
    }
    for (class, b) in inputs {
        runner.run_one(class, || {
            let _ = std::hint::black_box(kem::PrivateKey::from_bytes(std::hint::black_box(&b)));
        });
    }
}

ctbench_main!(
    decap_xwing,
    decap_mlkem1024_p384,
    hpke_open_tag,
    private_key_decode
);
