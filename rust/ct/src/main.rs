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

const N: usize = 100_000;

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
    // Both classes are forgeries, so both take the reject path and the
    // only difference is where the tag is wrong. Class Left: first tag
    // byte flipped. Class Right: last tag byte flipped. An early-exit tag
    // comparison would make Left faster. (Comparing authentic against
    // forged ciphertexts is not a useful test: accept versus reject is
    // public, and the accept path does more work by design.)
    let sk = kem::PrivateKey::from_seed(kem::Kem::XWing, &[5u8; 32]).unwrap();
    let pk = sk.public_key().clone();
    let (enc, tx_ct) = {
        let (enc, mut tx) = hpke::setup_sender(&pk, b"ct", hpke::LEVEL3).unwrap();
        (enc, tx.seal(&[0u8; 256], b"").unwrap())
    };
    let tag_start = tx_ct.len() - 16;
    let mut inputs = Vec::with_capacity(N);
    for _ in 0..N {
        let mut ct = tx_ct.clone();
        let bit = 1u8 << rng.gen_range(0..8);
        if rng.gen_bool(0.5) {
            ct[tag_start] ^= bit;
            inputs.push((Class::Left, ct));
        } else {
            let last = ct.len() - 1;
            ct[last] ^= bit;
            inputs.push((Class::Right, ct));
        }
    }
    let rx = std::cell::RefCell::new(hpke::setup_receiver(&sk, &enc, b"ct", hpke::LEVEL3).unwrap());
    for (class, ct) in inputs {
        // A failed open does not advance the sequence number, so one
        // receiver serves every sample.
        runner.run_one(class, || {
            let _ = std::hint::black_box(rx.borrow_mut().open(std::hint::black_box(&ct), b""));
        });
    }
}

// Key decoding is deliberately not tested with fixed-versus-random seeds:
// ML-KEM key generation expands its matrix from the public seed rho by
// rejection sampling, so its run time varies with rho by design (FIPS 203,
// section 4.2.2). rho is part of the public key, so this variation reveals
// nothing secret, but it makes a fixed-versus-random test fail every time.
// docs/evals.md records the measurement.

ctbench_main!(decap_xwing, decap_mlkem1024_p384, hpke_open_tag);
