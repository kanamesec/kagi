// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Every key decoder must reject or accept arbitrary bytes without
//! panicking, and anything accepted must re-encode to the same bytes.
#![no_main]

use kagi::{kem, sign};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(pk) = kem::PublicKey::from_bytes(data) {
        assert_eq!(pk.to_bytes(), data);
    }
    if let Ok(sk) = kem::PrivateKey::from_bytes(data) {
        assert_eq!(&sk.to_bytes()[..], data);
    }
    if let Ok(pk) = sign::PublicKey::from_bytes(data) {
        assert_eq!(pk.to_bytes(), data);
    }
    if let Ok(sk) = sign::PrivateKey::from_bytes(data) {
        assert_eq!(&sk.to_bytes()[..], data);
    }
    let _ = sign::PublicKey::from_raw(data);
    let _ = sign::PrivateKey::from_raw(data);
    for k in [kem::Kem::XWing, kem::Kem::MlKem1024P384] {
        let _ = kem::PublicKey::from_raw(k, data);
    }
});
