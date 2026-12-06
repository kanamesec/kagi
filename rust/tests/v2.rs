// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Rasen v2: official X-Wing, HPKE-PQ and RFC 10073 vectors, shared Python
//! KATs, and behaviour. Run with `cargo test --features v2`.
#![cfg(feature = "v2")]

use rasen::v2::hpke::{self, Suite};
use rasen::v2::kem::{self, Kem};
use rasen::v2::sign;
use serde_json::Value;

fn load(name: &str) -> Value {
    let path = format!("{}/../tests/vectors/{name}", env!("CARGO_MANIFEST_DIR"));
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn hx(v: &Value) -> Vec<u8> {
    hex::decode(v.as_str().unwrap()).unwrap()
}

fn seed(v: &Value) -> [u8; 32] {
    hx(v).try_into().unwrap()
}

#[test]
fn xwing_draft_vectors() {
    for t in load("xwing_draft.json")["vectors"].as_array().unwrap() {
        let sk = kem::SecretKey::from_seed(Kem::XWing, &seed(&t["sk"])).unwrap();
        assert_eq!(sk.public_key(), &hx(&t["pk"])[..]);
        assert_eq!(
            sk.decapsulate(&hx(&t["ct"])).unwrap().to_vec(),
            hx(&t["ss"])
        );
    }
}

#[test]
fn hpke_pq_vectors() {
    let v = load("hpke_pq.json");
    let vs = v["vectors"].as_array().unwrap();
    assert_eq!(vs.len(), 2);
    for t in vs {
        let k = Kem::from_id(t["kem_id"].as_u64().unwrap() as u16).unwrap();
        let s = Suite::new(
            k,
            t["kdf_id"].as_u64().unwrap() as u16,
            t["aead_id"].as_u64().unwrap() as u16,
        )
        .unwrap();
        assert_eq!(s.suite_id().to_vec(), hx(&t["suite_id"]));
        let sk = kem::SecretKey::from_seed(k, &seed(&t["skRm"])).unwrap();
        assert_eq!(sk.public_key(), &hx(&t["pkRm"])[..]);
        let ss = sk.decapsulate(&hx(&t["enc"])).unwrap();
        assert_eq!(ss.to_vec(), hx(&t["shared_secret"]));
        let mut ctx = hpke::key_schedule(s, &ss[..], &hx(&t["info"]));
        assert_eq!(ctx.key(), &hx(&t["key"])[..]);
        assert_eq!(ctx.base_nonce(), &hx(&t["base_nonce"])[..]);
        assert_eq!(ctx.exporter_secret(), &hx(&t["exporter_secret"])[..]);
        for e in t["encryptions"].as_array().unwrap() {
            assert_eq!(
                ctx.open(&hx(&e["ct"]), &hx(&e["aad"])).unwrap(),
                hx(&e["pt"])
            );
        }
        for e in t["exports"].as_array().unwrap() {
            let l = e["L"].as_u64().unwrap() as usize;
            assert_eq!(
                ctx.export(&hx(&e["exporter_context"]), l).to_vec(),
                hx(&e["exported_value"])
            );
        }
        // Typed API, same vector.
        let psk = kem::PrivateKey::from_seed(k, &seed(&t["skRm"])).unwrap();
        let mut rx = hpke::setup_receiver(&psk, &hx(&t["enc"]), &hx(&t["info"]), s).unwrap();
        let e0 = &t["encryptions"][0];
        assert_eq!(
            rx.open(&hx(&e0["ct"]), &hx(&e0["aad"])).unwrap(),
            hx(&e0["pt"])
        );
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
    for k in v["kem"].as_array().unwrap() {
        let sk = kem::PrivateKey::from_bytes(&hx(&k["private_key"])).unwrap();
        assert_eq!(sk.public_key().to_bytes(), hx(&k["public_key"]));
        assert_eq!(&sk.to_bytes()[..], &hx(&k["private_key"])[..]);
        let pk = kem::PublicKey::from_bytes(&hx(&k["public_key"])).unwrap();
        assert_eq!(&pk, sk.public_key());
        let s = Suite::new(
            sk.kem(),
            k["kdf_id"].as_u64().unwrap() as u16,
            k["aead_id"].as_u64().unwrap() as u16,
        )
        .unwrap();
        let pt = hpke::open(
            &sk,
            &hx(&k["enc"]),
            &hx(&k["ciphertext"]),
            &hx(&k["info"]),
            &hx(&k["aad"]),
            s,
        )
        .unwrap();
        assert_eq!(pt, hx(&k["plaintext"]));
    }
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
fn hpke_roundtrip_and_rejections() {
    for s in [hpke::LEVEL3, hpke::LEVEL5] {
        let (pk, sk) = kem::keygen(s.kem);
        let (_, other) = kem::keygen(s.kem);
        let (enc, mut tx) = hpke::setup_sender(&pk, b"info", s).unwrap();
        assert_eq!(enc.len(), s.kem.ciphertext_len());
        let mut rx = hpke::setup_receiver(&sk, &enc, b"info", s).unwrap();
        for i in 0..3u8 {
            let ct = tx.seal(&[i], b"aad").unwrap();
            assert_eq!(rx.open(&ct, b"aad").unwrap(), vec![i]);
        }
        assert_eq!(tx.export(b"x", 32), rx.export(b"x", 32));

        let (enc, ct) = hpke::seal(&pk, b"secret", b"info", b"aad", s).unwrap();
        for i in [0, enc.len() / 2, enc.len() - 1] {
            let mut bad = enc.clone();
            bad[i] ^= 1;
            assert!(
                hpke::open(&sk, &bad, &ct, b"info", b"aad", s).is_err(),
                "{i}"
            );
        }
        let mut bad = ct.clone();
        bad[0] ^= 1;
        assert!(hpke::open(&sk, &enc, &bad, b"info", b"aad", s).is_err());
        assert!(hpke::open(&sk, &enc, &ct, b"other", b"aad", s).is_err());
        assert!(hpke::open(&sk, &enc, &ct, b"info", b"other", s).is_err());
        assert!(hpke::open(&sk, &enc[1..], &ct, b"info", b"aad", s).is_err());
        assert!(hpke::open(&other, &enc, &ct, b"info", b"aad", s).is_err());
    }
}

#[test]
fn bad_traditional_elements_are_rejected() {
    let (pk, sk) = kem::keygen(Kem::XWing);
    let (mut enc, ct) = hpke::seal(&pk, b"m", b"", b"", hpke::LEVEL3).unwrap();
    enc[1088..].fill(0);
    assert!(hpke::open(&sk, &enc, &ct, b"", b"", hpke::LEVEL3).is_err());

    let (pk, sk) = kem::keygen(Kem::MlKem1024P384);
    let (mut enc, ct) = hpke::seal(&pk, b"m", b"", b"", hpke::LEVEL5).unwrap();
    enc[1569..].fill(0);
    assert!(hpke::open(&sk, &enc, &ct, b"", b"", hpke::LEVEL5).is_err());
}

#[test]
fn suite_must_match_key_and_export_only_cannot_seal() {
    let (pk, sk) = kem::keygen(Kem::XWing);
    assert!(hpke::seal(&pk, b"m", b"", b"", hpke::LEVEL5).is_err());
    let s = Suite::new(Kem::XWing, hpke::HKDF_SHA256, hpke::EXPORT_ONLY).unwrap();
    let (enc, mut tx) = hpke::setup_sender(&pk, b"", s).unwrap();
    assert!(tx.seal(b"m", b"").is_err());
    let rx = hpke::setup_receiver(&sk, &enc, b"", s).unwrap();
    assert_eq!(tx.export(b"k", 16), rx.export(b"k", 16));
    assert!(Suite::new(Kem::XWing, 9, 1).is_err());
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
    let (pk2, _) = kem::keygen(Kem::XWing);
    assert!(rasen::kem::PublicKey::from_bytes(&pk2.to_bytes()).is_err());
}

#[test]
fn secrets_are_redacted_in_debug() {
    let (_, sk) = kem::keygen(Kem::XWing);
    assert_eq!(format!("{sk:?}"), "v2::kem::PrivateKey(XWing, <secret>)");
    let (_, sk) = sign::keygen();
    assert_eq!(format!("{sk:?}"), "v2::sign::PrivateKey(<secret>)");
}
