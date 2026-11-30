// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Hex-in, JSON-out driver used by `bench/crosscheck_rust.py` to check the
//! Rust crate against the Python reference in both directions. Test tool
//! only: it prints private keys to stdout and writes nothing to disk.
//!
//! ```text
//! interop kem-keygen
//! interop kem-encap   <pk> <ctx>
//! interop kem-decap   <sk> <ct> <ctx>
//! interop sign-keygen
//! interop sign        <sk> <msg> <ctx>
//! interop verify      <pk> <msg> <sig> <ctx>
//! interop combiner
//! ```

use rasen::{kem, sign};

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("hex argument")
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    let out = match a.as_slice() {
        ["kem-keygen"] => {
            let (pk, sk) = kem::keygen();
            format!(
                r#"{{"pk":"{}","sk":"{}"}}"#,
                hex::encode(pk.to_bytes()),
                hex::encode(&sk.to_bytes()[..])
            )
        }
        ["kem-pk", sk] => {
            let sk = kem::PrivateKey::from_bytes(&h(sk)).expect("sk");
            format!(r#"{{"pk":"{}"}}"#, hex::encode(sk.public_key().to_bytes()))
        }
        ["kem-encap", pk, ctx] => {
            let pk = kem::PublicKey::from_bytes(&h(pk)).expect("pk");
            let (ct, ss) = kem::encapsulate(&pk, &h(ctx)).expect("encap");
            format!(
                r#"{{"ct":"{}","ss":"{}"}}"#,
                hex::encode(ct.as_bytes()),
                hex::encode(ss.as_bytes())
            )
        }
        ["kem-decap", sk, ct, ctx] => {
            let sk = kem::PrivateKey::from_bytes(&h(sk)).expect("sk");
            match kem::decapsulate(&sk, &h(ct), &h(ctx)) {
                Ok(ss) => format!(r#"{{"ss":"{}"}}"#, hex::encode(ss.as_bytes())),
                Err(_) => r#"{"error":"DecapsulationError"}"#.to_string(),
            }
        }
        ["sign-keygen"] => {
            let (pk, sk) = sign::keygen();
            format!(
                r#"{{"pk":"{}","sk":"{}"}}"#,
                hex::encode(pk.to_bytes()),
                hex::encode(&sk.to_bytes()[..])
            )
        }
        ["sign-pk", sk] => {
            let sk = sign::PrivateKey::from_bytes(&h(sk)).expect("sk");
            format!(r#"{{"pk":"{}"}}"#, hex::encode(sk.public_key().to_bytes()))
        }
        ["sign", sk, msg, ctx] => {
            let sk = sign::PrivateKey::from_bytes(&h(sk)).expect("sk");
            let sig = sign::sign(&sk, &h(msg), &h(ctx)).expect("sign");
            format!(r#"{{"sig":"{}"}}"#, hex::encode(sig.as_bytes()))
        }
        ["verify", pk, msg, sig, ctx] => {
            let pk = sign::PublicKey::from_bytes(&h(pk)).expect("pk");
            format!(
                r#"{{"ok":{}}}"#,
                sign::verify(&pk, &h(msg), &h(sig), &h(ctx))
            )
        }
        _ => {
            eprintln!("usage: see the module docs in rust/examples/interop.rs");
            std::process::exit(2);
        }
    };
    println!("{out}");
}
