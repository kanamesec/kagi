// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Behaviour and security-property tests, mirroring the Python suite.

use rasen::{DecapsulationError, Error, kem, sign};

// ----------------------------------------------------------------------------- KEM

#[test]
fn kem_roundtrip_and_sizes() {
    let (pk, sk) = kem::keygen();
    assert_eq!(pk.to_bytes().len(), 1220);
    assert_eq!(sk.to_bytes().len(), 100);
    let (ct, ss) = kem::encapsulate(&pk, b"ctx").unwrap();
    assert_eq!(ct.as_bytes().len(), 1156);
    assert_eq!(&ct.as_bytes()[..4], b"RSC1");
    let ss2 = kem::decapsulate(&sk, ct.as_bytes(), b"ctx").unwrap();
    assert_eq!(ss, ss2);
}

#[test]
fn kem_encapsulates_from_public_bytes_only() {
    let (pk, sk) = kem::keygen();
    let wire = pk.to_bytes();
    drop(pk);
    let pk = kem::PublicKey::from_bytes(&wire).unwrap();
    let (ct, ss) = kem::encapsulate(&pk, b"").unwrap();
    assert_eq!(kem::decapsulate(&sk, ct.as_bytes(), b"").unwrap(), ss);
}

#[test]
fn kem_private_key_roundtrip() {
    let (pk, sk) = kem::keygen();
    let sk2 = kem::PrivateKey::from_bytes(&sk.to_bytes()).unwrap();
    assert_eq!(sk2.public_key(), &pk);
    let (ct, ss) = kem::encapsulate(&pk, b"x").unwrap();
    assert_eq!(kem::decapsulate(&sk2, ct.as_bytes(), b"x").unwrap(), ss);
}

#[test]
fn kem_fresh_ciphertexts() {
    let (pk, _) = kem::keygen();
    let (a, sa) = kem::encapsulate(&pk, b"").unwrap();
    let (b, sb) = kem::encapsulate(&pk, b"").unwrap();
    assert_ne!(a, b);
    assert_ne!(sa, sb);
}

#[test]
fn kem_wrong_context_rejected() {
    let (pk, sk) = kem::keygen();
    let (ct, _) = kem::encapsulate(&pk, b"a").unwrap();
    assert_eq!(
        kem::decapsulate(&sk, ct.as_bytes(), b"b"),
        Err(DecapsulationError)
    );
}

#[test]
fn kem_wrong_key_rejected() {
    let (pk, _) = kem::keygen();
    let (_, other) = kem::keygen();
    let (ct, _) = kem::encapsulate(&pk, b"").unwrap();
    assert!(kem::decapsulate(&other, ct.as_bytes(), b"").is_err());
}

#[test]
fn kem_every_region_tamper_rejected() {
    let (pk, sk) = kem::keygen();
    let (ct, _) = kem::encapsulate(&pk, b"").unwrap();
    // magic, ML-KEM ct (start/middle/end), ephemeral key, tag
    for i in [0usize, 4, 500, 1091, 1092, 1110, 1123, 1124, 1140, 1155] {
        let mut bad = ct.as_bytes().to_vec();
        bad[i] ^= 0x01;
        assert!(kem::decapsulate(&sk, &bad, b"").is_err(), "byte {i}");
    }
}

#[test]
fn kem_length_rejected() {
    let (pk, sk) = kem::keygen();
    let (ct, _) = kem::encapsulate(&pk, b"").unwrap();
    let b = ct.as_bytes();
    assert!(kem::decapsulate(&sk, &b[..1155], b"").is_err());
    let mut long = b.to_vec();
    long.push(0);
    assert!(kem::decapsulate(&sk, &long, b"").is_err());
    assert!(kem::decapsulate(&sk, b"", b"").is_err());
}

#[test]
fn kem_low_order_ephemeral_rejected() {
    let (pk, sk) = kem::keygen();
    let (ct, _) = kem::encapsulate(&pk, b"").unwrap();
    let mut bad = ct.as_bytes().to_vec();
    bad[1092..1124].fill(0); // the identity point
    assert!(kem::decapsulate(&sk, &bad, b"").is_err());
}

#[test]
fn kem_low_order_recipient_rejected() {
    let (pk, _) = kem::keygen();
    let mut wire = pk.to_bytes();
    wire[1188..].fill(0);
    let bad = kem::PublicKey::from_bytes(&wire).unwrap();
    assert_eq!(
        kem::encapsulate(&bad, b"").unwrap_err(),
        Error::InvalidRecipientKey
    );
}

#[test]
fn kem_bad_public_key_rejected() {
    let (pk, _) = kem::keygen();
    let wire = pk.to_bytes();
    assert!(kem::PublicKey::from_bytes(&wire[..1219]).is_err());
    let mut m = wire.clone();
    m[0] = b'X';
    assert!(kem::PublicKey::from_bytes(&m).is_err());
    // FIPS 203 modulus check: coefficients >= q are rejected.
    let mut q = wire.clone();
    q[4..7].copy_from_slice(&[0xff, 0xff, 0xff]);
    assert_eq!(
        kem::PublicKey::from_bytes(&q).unwrap_err(),
        Error::InvalidPublicKey
    );
}

#[test]
fn kem_bad_private_key_rejected() {
    let (_, sk) = kem::keygen();
    let b = sk.to_bytes();
    assert!(kem::PrivateKey::from_bytes(&b[..99]).is_err());
    let mut m = b.to_vec();
    m[0] = b'X';
    assert!(kem::PrivateKey::from_bytes(&m).is_err());
}

#[test]
fn kem_tag_is_not_key() {
    let (pk, _) = kem::keygen();
    let (ct, ss) = kem::encapsulate(&pk, b"").unwrap();
    assert_ne!(ct.tag(), &ss.as_bytes()[..]);
}

#[test]
fn kem_debug_does_not_leak() {
    let (_, sk) = kem::keygen();
    let hexsk = sk
        .to_bytes()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let dbg = format!("{sk:?}");
    assert!(dbg.contains("<secret>"));
    assert!(!dbg.contains(&hexsk[8..40]));
}

// ------------------------------------------------------------------------- Signing

#[test]
fn sign_roundtrip_and_sizes() {
    let (pk, sk) = sign::keygen();
    assert_eq!(pk.to_bytes().len(), 1988);
    assert_eq!(sk.to_bytes().len(), 68);
    let sig = sign::sign(&sk, b"hello", b"ctx").unwrap();
    assert_eq!(sig.as_bytes().len(), 3417);
    assert!(sign::verify(&pk, b"hello", sig.as_bytes(), b"ctx"));
}

#[test]
fn sign_verifies_from_public_bytes_only() {
    let (pk, sk) = sign::keygen();
    let pk = sign::PublicKey::from_bytes(&pk.to_bytes()).unwrap();
    let sig = sign::sign(&sk, b"m", b"").unwrap();
    assert!(sign::verify(&pk, b"m", sig.as_bytes(), b""));
}

#[test]
fn sign_private_key_roundtrip() {
    let (pk, sk) = sign::keygen();
    let sk2 = sign::PrivateKey::from_bytes(&sk.to_bytes()).unwrap();
    assert_eq!(sk2.public_key(), &pk);
    let sig = sign::sign(&sk2, b"m", b"").unwrap();
    assert!(sign::verify(&pk, b"m", sig.as_bytes(), b""));
}

#[test]
fn sign_is_hedged() {
    let (_, sk) = sign::keygen();
    let a = sign::sign(&sk, b"m", b"").unwrap();
    let b = sign::sign(&sk, b"m", b"").unwrap();
    assert_ne!(a, b);
}

#[test]
fn sign_rejects_wrong_message_context_key() {
    let (pk, sk) = sign::keygen();
    let (other, _) = sign::keygen();
    let sig = sign::sign(&sk, b"m", b"c").unwrap();
    assert!(!sign::verify(&pk, b"m2", sig.as_bytes(), b"c"));
    assert!(!sign::verify(&pk, b"m", sig.as_bytes(), b"c2"));
    assert!(!sign::verify(&other, b"m", sig.as_bytes(), b"c"));
}

#[test]
fn sign_every_region_tamper_rejected() {
    let (pk, sk) = sign::keygen();
    let sig = sign::sign(&sk, b"m", b"").unwrap();
    // magic, len, pk_hash, len, ML-DSA (start/end), len, Ed25519 (start/end)
    for i in [0usize, 5, 6, 37, 41, 42, 3350, 3352, 3353, 3416] {
        let mut bad = sig.as_bytes().to_vec();
        bad[i] ^= 0x01;
        assert!(!sign::verify(&pk, b"m", &bad, b""), "byte {i}");
    }
}

#[test]
fn sign_both_strands_required() {
    // A valid Ed25519 strand cannot rescue a broken ML-DSA strand, and vice versa.
    let (pk, sk) = sign::keygen();
    let a = sign::sign(&sk, b"m1", b"").unwrap();
    let b = sign::sign(&sk, b"m2", b"").unwrap();
    let mut mixed = a.as_bytes().to_vec();
    mixed[3353..].copy_from_slice(&b.as_bytes()[3353..]); // Ed25519 from m2
    assert!(!sign::verify(&pk, b"m1", &mixed, b""));
    assert!(!sign::verify(&pk, b"m2", &mixed, b""));
}

#[test]
fn sign_length_rejected() {
    let (pk, sk) = sign::keygen();
    let sig = sign::sign(&sk, b"m", b"").unwrap();
    let b = sig.as_bytes();
    assert!(!sign::verify(&pk, b"m", &b[..3416], b""));
    let mut long = b.to_vec();
    long.push(0);
    assert!(!sign::verify(&pk, b"m", &long, b""));
    assert!(!sign::verify(&pk, b"m", b"", b""));
}

#[test]
fn sign_bad_keys_rejected() {
    let (pk, sk) = sign::keygen();
    assert!(sign::PublicKey::from_bytes(&pk.to_bytes()[..1987]).is_err());
    assert!(sign::PrivateKey::from_bytes(&sk.to_bytes()[..67]).is_err());
    let mut m = pk.to_bytes();
    m[0] = b'X';
    assert!(sign::PublicKey::from_bytes(&m).is_err());
}

#[test]
fn sign_debug_does_not_leak() {
    let (_, sk) = sign::keygen();
    assert_eq!(format!("{sk:?}"), "sign::PrivateKey(<secret>)");
}

#[test]
fn key_separation_kem_vs_sign_encodings() {
    // A KEM private key encoding is not a signing key, and vice versa.
    let (_, ksk) = kem::keygen();
    let (_, ssk) = sign::keygen();
    assert!(sign::PrivateKey::from_bytes(&ksk.to_bytes()).is_err());
    assert!(kem::PrivateKey::from_bytes(&ssk.to_bytes()).is_err());
    let (kpk, _) = kem::keygen();
    assert!(sign::PublicKey::from_bytes(&kpk.to_bytes()).is_err());
}
