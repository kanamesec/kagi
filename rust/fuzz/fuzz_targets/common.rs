// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Shared helpers for the fuzz targets: fixed keys from fixed seeds, so a
//! crash always reproduces from its input file alone.
#![allow(dead_code)]

use std::sync::OnceLock;

use kagi::{hpke, kem, sign};

pub struct Keys {
    pub l3: kem::PrivateKey,
    pub l5: kem::PrivateKey,
    pub sig: sign::PrivateKey,
}

pub fn keys() -> &'static Keys {
    static K: OnceLock<Keys> = OnceLock::new();
    K.get_or_init(|| Keys {
        l3: kem::PrivateKey::from_seed(kem::Kem::XWing, &[7u8; 32]).unwrap(),
        l5: kem::PrivateKey::from_seed(kem::Kem::MlKem1024P384, &[9u8; 32]).unwrap(),
        sig: sign::PrivateKey::from_raw(&[3u8; 64]).unwrap(),
    })
}

pub fn pick(level5: bool) -> (&'static kem::PrivateKey, hpke::Suite) {
    if level5 {
        (&keys().l5, hpke::LEVEL5)
    } else {
        (&keys().l3, hpke::LEVEL3)
    }
}

/// Split `data` into `n` pieces using length bytes from the front.
pub fn split(data: &[u8], n: usize) -> Vec<&[u8]> {
    let (lens, mut rest) = data.split_at(n.min(data.len()));
    let mut out = Vec::with_capacity(n);
    for i in 0..n {
        let want = if i + 1 == n {
            rest.len()
        } else {
            // Scale each length byte to cover typical encoding sizes.
            let b = *lens.get(i).unwrap_or(&0) as usize;
            (b * 16).min(rest.len())
        };
        let (a, b) = rest.split_at(want);
        out.push(a);
        rest = b;
    }
    out
}
