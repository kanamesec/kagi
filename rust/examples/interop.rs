// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Hex-in, JSON-out driver for `bench/crosscheck_rust.py`.
//! Test tool only: it prints private keys to stdout and writes nothing to
//! disk.
//!
//! ```text
//! interop kem-keygen <level 3|5>
//! interop seal       <pk> <info> <aad> <pt>     (suite = LEVEL3/LEVEL5 for the key)
//! interop open       <sk> <enc> <ct> <info> <aad>
//! interop sign-keygen
//! interop sign       <sk> <msg> <ctx>
//! interop verify     <pk> <msg> <sig> <ctx>
//! ```

use kagi::{hpke, kem, sign};

fn h(s: &str) -> Vec<u8> {
    hex::decode(s).expect("hex argument")
}

fn suite(k: kem::Kem) -> hpke::Suite {
    if k == kem::Kem::XWing {
        hpke::LEVEL3
    } else {
        hpke::LEVEL5
    }
}

fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    let a: Vec<&str> = a.iter().map(String::as_str).collect();
    let out = match a.as_slice() {
        ["kem-keygen", level] => {
            let k = if *level == "5" {
                kem::Kem::MlKem1024P384
            } else {
                kem::Kem::XWing
            };
            let (pk, sk) = kem::keygen(k);
            format!(
                r#"{{"pk":"{}","sk":"{}"}}"#,
                hex::encode(pk.to_bytes()),
                hex::encode(&sk.to_bytes()[..])
            )
        }
        ["seal", pk, info, aad, pt] => {
            let pk = kem::PublicKey::from_bytes(&h(pk)).expect("pk");
            let (enc, ct) =
                hpke::seal(&pk, &h(pt), &h(info), &h(aad), suite(pk.kem())).expect("seal");
            format!(
                r#"{{"enc":"{}","ct":"{}"}}"#,
                hex::encode(enc),
                hex::encode(ct)
            )
        }
        ["open", sk, enc, ct, info, aad] => {
            let sk = kem::PrivateKey::from_bytes(&h(sk)).expect("sk");
            match hpke::open(&sk, &h(enc), &h(ct), &h(info), &h(aad), suite(sk.kem())) {
                Ok(pt) => format!(r#"{{"pt":"{}"}}"#, hex::encode(pt)),
                Err(_) => r#"{"error":"OpenError"}"#.to_string(),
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
        ["sign", sk, msg, ctx] => {
            let sk = sign::PrivateKey::from_bytes(&h(sk)).expect("sk");
            let sig = sign::sign(&sk, &h(msg), &h(ctx)).expect("sign");
            format!(r#"{{"sig":"{}"}}"#, hex::encode(sig))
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
