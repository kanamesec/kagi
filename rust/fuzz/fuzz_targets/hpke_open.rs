// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Opening attacker-controlled `enc`, ciphertext, info and aad must fail
//! cleanly: no panic, and no plaintext for inputs we did not seal.
//!
//! `enc` is cut to the suite's exact length (zero-padded) so the fuzzer
//! spends its time inside decapsulation and the AEAD, not in length checks.
#![no_main]

#[path = "common.rs"]
mod common;

use kagi::hpke;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&first, rest)) = data.split_first() else { return };
    let (sk, suite) = common::pick(first & 1 == 1);
    let n = suite.kem().ciphertext_len();
    let mut enc = vec![0u8; n];
    let take = n.min(rest.len());
    enc[..take].copy_from_slice(&rest[..take]);
    let p = common::split(&rest[take..], 3);
    let (ct, info, aad) = (p[0], p[1], p[2]);
    // Forging a valid ciphertext without the sender's randomness would be a
    // break of HPKE itself.
    assert!(hpke::open(sk, &enc, ct, info, aad, suite).is_err());
    let _ = hpke::receive_export(sk, &enc, info, aad, ct.len(), suite);
});
