// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Anything sealed opens to the same bytes, and a one-bit change anywhere
//! in `enc` or the ciphertext is rejected.
#![no_main]

#[path = "common.rs"]
mod common;

use kagi::hpke;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&first, rest)) = data.split_first() else { return };
    let (sk, suite) = common::pick(first & 1 == 1);
    let p = common::split(rest, 3);
    let (pt, info, aad) = (p[0], p[1], p[2]);
    let (enc, ct) = hpke::seal(sk.public_key(), pt, info, aad, suite).unwrap();
    assert_eq!(hpke::open(sk, &enc, &ct, info, aad, suite).unwrap(), pt);
    let total = enc.len() + ct.len();
    let i = (first as usize * 131 + pt.len()) % total;
    let (mut enc2, mut ct2) = (enc.clone(), ct.clone());
    if i < enc.len() {
        enc2[i] ^= 1 << (first % 8);
    } else {
        ct2[i - enc.len()] ^= 1 << (first % 8);
    }
    assert!(hpke::open(sk, &enc2, &ct2, info, aad, suite).is_err());
});
