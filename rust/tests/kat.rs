// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Known-answer tests against tests/vectors/rasen_kat.json (shared with the
//! Python reference) and fixed combiner vectors (shared with C and Python).

use rasen::{kem, sign};
use serde_json::Value;

fn vectors() -> Value {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../tests/vectors/rasen_kat.json"
    );
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

#[test]
fn kem_kat() {
    let v = vectors();
    let k = &v["kem"];
    let sk = kem::PrivateKey::from_bytes(&hx(&k["private_key"])).unwrap();
    assert_eq!(sk.public_key().to_bytes(), hx(&k["public_key"]));
    assert_eq!(&sk.to_bytes()[..], &hx(&k["private_key"])[..]);
    let pk = kem::PublicKey::from_bytes(&hx(&k["public_key"])).unwrap();
    assert_eq!(&pk, sk.public_key());
    let ss = kem::decapsulate(&sk, &hx(&k["ciphertext"]), &hx(&k["context"])).unwrap();
    assert_eq!(ss.as_bytes().to_vec(), hx(&k["shared_secret"]));
}

#[test]
fn sign_kat() {
    let v = vectors();
    let s = &v["sign"];
    let sk = sign::PrivateKey::from_bytes(&hx(&s["private_key"])).unwrap();
    let pk = sign::PublicKey::from_bytes(&hx(&s["public_key"])).unwrap();
    assert_eq!(sk.public_key(), &pk);
    assert_eq!(&sk.to_bytes()[..], &hx(&s["private_key"])[..]);
    assert_eq!(pk.to_bytes(), hx(&s["public_key"]));
    let ctx = hx(&s["context"]);
    let msg = hx(&s["message"]);
    assert_eq!(
        sign::signed_message(pk.key_hash(), &ctx, &msg),
        hx(&s["signed_message"])
    );
    assert!(sign::verify(&pk, &msg, &hx(&s["signature"]), &ctx));
    assert!(!sign::verify(&pk, b"other", &hx(&s["signature"]), &ctx));
}

/// Same fixed inputs as c/combiner_vector.c and bench/crosscheck.py.
#[test]
fn combiner_vectors_match_c_and_python() {
    let ctx: Vec<u8> = (0..32).collect();
    let pk1: Vec<u8> = (0..1184u32).map(|i| (i * 7 + 3) as u8).collect();
    let pk2: Vec<u8> = (0..32).map(|i| 0x40 + i).collect();
    let ct1: Vec<u8> = (0..1088u32).map(|i| (i * 11 + 5) as u8).collect();
    let ct2: Vec<u8> = (0..32).map(|i| 0x80 + i).collect();
    let ss1: Vec<u8> = (0..32).map(|i| 0xC0 + i).collect();
    let ss2: Vec<u8> = (0..32).map(|i| 0x20 + i).collect();
    let spk1: Vec<u8> = (0..1952u32).map(|i| (i * 13 + 1) as u8).collect();
    let spk2: Vec<u8> = (0..32).map(|i| 0xA0 + i).collect();

    let tr = kem::transcript(&ctx, &pk1, &pk2, &ct1, &ct2);
    let (key, tag) = kem::combine(&ss1, &ss2, &tr);
    let ph = sign::pk_hash(&spk1, &spk2);
    let sm = sign::signed_message(&ph, &ctx, b"Rasen-test-message");

    // Pinned from `python3 bench/crosscheck.py` (Python == C).
    let expected: Value = serde_json::from_str(include_str!("combiner_vectors.json")).unwrap();
    assert_eq!(hex::encode(tr), expected["transcript"].as_str().unwrap());
    assert_eq!(
        hex::encode(key.as_bytes()),
        expected["shared_secret"].as_str().unwrap()
    );
    assert_eq!(hex::encode(tag), expected["confirmation"].as_str().unwrap());
    assert_eq!(hex::encode(ph), expected["sign_pk_hash"].as_str().unwrap());
    assert_eq!(
        hex::encode(sm),
        expected["signed_message"].as_str().unwrap()
    );
}
