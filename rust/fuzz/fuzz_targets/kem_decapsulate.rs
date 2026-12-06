// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Decapsulating arbitrary ciphertexts never panics. ML-KEM's implicit
//! rejection means a well-formed but wrong ciphertext yields a pseudorandom
//! secret, not an error, and that secret must be deterministic.
#![no_main]

use kagi::kem;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Some((&first, ct)) = data.split_first() else { return };
    let k = if first & 1 == 1 { kem::Kem::MlKem1024P384 } else { kem::Kem::XWing };
    let sk = kem::SecretKey::from_seed(k, &[first; 32]).unwrap();
    let a = sk.decapsulate(ct);
    let b = sk.decapsulate(ct);
    assert_eq!(a.is_ok(), b.is_ok());
    if let (Ok(a), Ok(b)) = (a, b) {
        assert_eq!(*a, *b);
    }
});
