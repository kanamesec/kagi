// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! `lp` and `H` from the spec.

use sha3::{Digest, Sha3_256};

/// 4-byte big-endian length prefix.
pub(crate) fn lp_len(n: usize) -> [u8; 4] {
    u32::try_from(n)
        .expect("field longer than 2^32-1 bytes")
        .to_be_bytes()
}

/// `H(label, a, b, ...) = SHA3-256(label || lp(a) || lp(b) || ...)`.
/// The label is not length-prefixed.
pub(crate) fn h(label: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut d = Sha3_256::new();
    d.update(label);
    for p in parts {
        d.update(lp_len(p.len()));
        d.update(p);
    }
    d.finalize().into()
}

pub(crate) fn sha3_256(data: &[u8]) -> [u8; 32] {
    Sha3_256::digest(data).into()
}
