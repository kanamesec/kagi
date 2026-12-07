// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! In the FIPS error state every service refuses. One test per process,
//! because the error state cannot be left.
#![cfg(all(feature = "fips", feature = "hazmat"))]

use kagi::provider::Decapsulator;
use kagi::{Error, fips, hpke, kem, sign};

#[test]
fn error_state_refuses_every_service() {
    let (pk, sk) = kem::try_keygen(kem::Kem::MlKem1024P384).unwrap();
    let (spk, ssk) = sign::try_keygen().unwrap();
    let sig = sign::sign(&ssk, b"m", b"").unwrap();
    let (enc, ct) = hpke::seal(&pk, b"m", b"", b"", hpke::LEVEL5).unwrap();
    let (_, kem_ct) = kem::encapsulate_raw(pk.kem(), pk.raw()).unwrap();

    fips::hazmat_enter_error_state();
    assert!(fips::in_error_state());

    assert_eq!(
        kem::try_keygen(kem::Kem::MlKem1024P384).err(),
        Some(Error::SelfTestFailed)
    );
    assert_eq!(sign::try_keygen().err(), Some(Error::SelfTestFailed));
    assert_eq!(
        sign::sign(&ssk, b"m", b"").err(),
        Some(Error::SelfTestFailed)
    );
    assert!(
        !sign::verify(&spk, b"m", &sig, b""),
        "nothing verifies in the error state"
    );
    assert!(hpke::seal(&pk, b"m", b"", b"", hpke::LEVEL5).is_err());
    assert!(hpke::open(&sk, &enc, &ct, b"", b"", hpke::LEVEL5).is_err());
    assert_eq!(sk.decapsulate(&kem_ct).err(), Some(Error::SelfTestFailed));
    assert_eq!(
        kem::encapsulate_raw(pk.kem(), pk.raw()).err(),
        Some(Error::SelfTestFailed)
    );
    // A self-test run cannot clear the error state.
    assert!(fips::self_test().is_err());
    assert!(fips::in_error_state());
}
