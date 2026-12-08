// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! The `fips` feature: self-tests, approved-service indicator, DRBG-backed
//! operations. The error state is tested in `fips_error_state.rs`, a
//! separate process, because it cannot be left.
#![cfg(feature = "fips")]

use kagi::{fips, hpke, kem, sign};

#[test]
fn self_tests_pass_and_services_work() {
    assert_eq!(fips::self_test(), Ok(()));
    assert!(!fips::in_error_state());
}

#[test]
fn indicator_tracks_approved_services() {
    // Level 5: MLKEM1024-P384, HKDF-SHA384, AES-256-GCM: approved.
    let (pk, sk) = kem::try_keygen(kem::Kem::MlKem1024P384).unwrap();
    assert!(fips::last_service_approved());
    let (enc, ct) = hpke::seal(&pk, b"m", b"info", b"", hpke::LEVEL5).unwrap();
    assert!(fips::last_service_approved());
    assert_eq!(
        hpke::open(&sk, &enc, &ct, b"info", b"", hpke::LEVEL5).unwrap(),
        b"m"
    );
    assert!(fips::last_service_approved());

    // Level 3: X-Wing and ChaCha20-Poly1305: not approved.
    let (pk3, sk3) = kem::try_keygen(kem::Kem::XWing).unwrap();
    assert!(!fips::last_service_approved());
    let (enc, ct) = hpke::seal(&pk3, b"m", b"info", b"", hpke::LEVEL3).unwrap();
    assert!(!fips::last_service_approved());
    assert_eq!(
        hpke::open(&sk3, &enc, &ct, b"info", b"", hpke::LEVEL3).unwrap(),
        b"m"
    );
    assert!(!fips::last_service_approved());

    // Composite ML-DSA-65 + Ed25519: approved.
    let (spk, ssk) = sign::try_keygen().unwrap();
    let sig = sign::sign(&ssk, b"m", b"ctx").unwrap();
    assert!(fips::last_service_approved());
    assert!(sign::verify(&spk, b"m", &sig, b"ctx"));
    assert!(fips::last_service_approved());
}

#[test]
fn suite_approval_rules() {
    assert!(hpke::LEVEL5.is_approved());
    assert!(!hpke::LEVEL3.is_approved());
    let x_gcm = hpke::Suite::new(kem::Kem::XWing, hpke::HKDF_SHA256, hpke::AES_256_GCM).unwrap();
    assert!(!x_gcm.is_approved(), "X25519 is not an approved algorithm");
    let p_chacha = hpke::Suite::new(
        kem::Kem::MlKem1024P384,
        hpke::HKDF_SHA384,
        hpke::CHACHA20_POLY1305,
    )
    .unwrap();
    assert!(!p_chacha.is_approved());
}
