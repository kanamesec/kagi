// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Rasen v2: official X-Wing and RFC 10073 vectors, shared Python KATs, and
//! behaviour. Run with `cargo test --features v2`.
#![cfg(feature = "v2")]

use rasen::v2::{kem, sign, xwing};
use serde_json::Value;

fn load(name: &str) -> Value {
    let path = format!("{}/../tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn xwing_draft_vectors() {
    let v = load("xwing_draft.json");
    for t in v["vectors"].as_array().unwrap() {
        let seed: [u8; 32] = hx(&t["sk"]).try_into().unwrap();
        let sk = xwing::SecretKey::from_seed(&seed);
        assert_eq!(sk.public_key().to_vec(), hx(&t["pk"]));
        let ss = sk.decapsulate(&hx(&t["ct"])).unwrap();
        assert_eq!(ss.to_vec(), hx(&t["ss"]));
    }
}

#[test]
fn composite_rfc10073_vectors() {
    let v = load("composite_rfc10073.json");
    let m = hx(&v["message"]);
    let c = hx(&v["context"]);
    let mut n = 0;
    for t in v["vectors"].as_array().unwrap() {
        if t["suite"] != 1 {
            continue; // Level 5 (Ed448) is Python-only for now
        }
        n += 1;
        let pk = sign::PublicKey::from_raw(&hx(&t["pk"])).unwrap();
        let sk = sign::PrivateKey::from_raw(&hx(&t["sk"])).unwrap();
        assert_eq!(sk.public_key(), &pk);
        assert!(sign::verify_raw(&pk, &m, &hx(&t["s"]), b""));
        assert!(sign::verify_raw(&pk, &m, &hx(&t["sWithContext"]), &c));
        assert!(!sign::verify_raw(&pk, &m, &hx(&t["s"]), &c));
    }
    assert_eq!(n, 1);
}

#[test]
fn rasen_v2_kats_from_python() {
    let v = load("rasen_v2_kat.json");
    let k = v["kem"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["suite"] == 1)
        .unwrap();
    let sk = kem::PrivateKey::from_bytes(&hx(&k["private_key"])).unwrap();
    assert_eq!(sk.public_key().to_bytes(), hx(&k["public_key"]));
    assert_eq!(&sk.to_bytes()[..], &hx(&k["private_key"])[..]);
    let pk = kem::PublicKey::from_bytes(&hx(&k["public_key"])).unwrap();
    assert_eq!(&pk, sk.public_key());
    let ss = kem::decapsulate(&sk, &hx(&k["ciphertext"]), &hx(&k["context"])).unwrap();
    assert_eq!(ss.as_bytes().to_vec(), hx(&k["shared_secret"]));

    let s = v["sign"]
        .as_array()
        .unwrap()
        .iter()
        .find(|e| e["suite"] == 1)
        .unwrap();
    let sk = sign::PrivateKey::from_bytes(&hx(&s["private_key"])).unwrap();
    let pk = sign::PublicKey::from_bytes(&hx(&s["public_key"])).unwrap();
    assert_eq!(sk.public_key(), &pk);
    assert_eq!(&sk.to_bytes()[..], &hx(&s["private_key"])[..]);
    assert!(sign::verify(
        &pk,
        &hx(&s["message"]),
        &hx(&s["signature"]),
        &hx(&s["context"])
    ));
}

#[test]
fn kem_roundtrip_and_rejections() {
    let (pk, sk) = kem::keygen();
    let (_, other) = kem::keygen();
    let (ct, ss) = kem::encapsulate(&pk, b"ctx").unwrap();
    assert_eq!(ct.len(), kem::CIPHERTEXT_LEN);
    assert_eq!(kem::decapsulate(&sk, &ct, b"ctx").unwrap(), ss);
    for i in [
        0,
        4,
        5,
        600,
        kem::CIPHERTEXT_LEN - 33,
        kem::CIPHERTEXT_LEN - 1,
    ] {
        let mut bad = ct.clone();
        bad[i] ^= 1;
        assert!(kem::decapsulate(&sk, &bad, b"ctx").is_err(), "byte {i}");
    }
    assert!(kem::decapsulate(&sk, &ct[..ct.len() - 1], b"ctx").is_err());
    assert!(kem::decapsulate(&sk, &ct, b"other").is_err());
    assert!(kem::decapsulate(&other, &ct, b"ctx").is_err());
    let mut low = ct.clone();
    low[5 + 1088..5 + 1120].fill(0);
    assert!(kem::decapsulate(&sk, &low, b"ctx").is_err());
}

#[test]
fn sign_roundtrip_and_rejections() {
    let (pk, sk) = sign::keygen();
    let (other, _) = sign::keygen();
    let sig = sign::sign(&sk, b"msg", b"ctx").unwrap();
    assert!(sign::verify(&pk, b"msg", &sig, b"ctx"));
    assert!(!sign::verify(&pk, b"msg", &sig, b"other"));
    assert!(!sign::verify(&pk, b"msg2", &sig, b"ctx"));
    assert!(!sign::verify(&other, b"msg", &sig, b"ctx"));
    for i in [4, 5 + 10, 5 + 3309 + 10] {
        let mut bad = sig.clone();
        bad[i] ^= 1;
        assert!(!sign::verify(&pk, b"msg", &bad, b"ctx"), "byte {i}");
    }
    assert!(sign::sign(&sk, b"msg", &[0u8; 256]).is_err());
    assert!(!sign::verify(&pk, b"msg", &sig, &[0u8; 256]));
}

#[test]
fn v1_and_v2_do_not_cross_parse() {
    let (pk1, _) = rasen::kem::keygen();
    assert!(kem::PublicKey::from_bytes(&pk1.to_bytes()).is_err());
    let (pk2, _) = kem::keygen();
    assert!(rasen::kem::PublicKey::from_bytes(&pk2.to_bytes()).is_err());
}

#[test]
fn private_key_debug_is_redacted() {
    let (_, sk) = kem::keygen();
    assert_eq!(format!("{sk:?}"), "v2::kem::PrivateKey(<secret>)");
    let (_, sk) = sign::keygen();
    assert_eq!(format!("{sk:?}"), "v2::sign::PrivateKey(<secret>)");
}
