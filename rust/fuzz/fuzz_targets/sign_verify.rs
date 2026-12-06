// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Verifying arbitrary signatures never panics and never accepts a
//! signature we did not make; signatures we make always verify, and only
//! for their own message and context.
#![no_main]

#[path = "common.rs"]
mod common;

use kagi::sign;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let sk = &common::keys().sig;
    let pk = sk.public_key();
    let p = common::split(data, 3);
    let (msg, ctx, sig) = (p[0], p[1], p[2]);
    assert!(!sign::verify(pk, msg, sig, ctx));
    assert!(!sign::verify_raw(pk, msg, sig, ctx));
    if ctx.len() <= 255 {
        let good = sign::sign(sk, msg, ctx).unwrap();
        assert!(sign::verify(pk, msg, &good, ctx));
        let mut other = msg.to_vec();
        other.push(0);
        assert!(!sign::verify(pk, &other, &good, ctx));
    } else {
        assert!(sign::sign(sk, msg, ctx).is_err());
    }
});
