// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Key-provider interfaces: split device keys behave exactly like software
//! keys, and broken or malicious devices are caught.

use kagi::provider::{
    CompositeSigner, Decapsulator, Ed25519Signer, KeyAgreement, MuSigner, PqDecapsulator,
    SplitDecapsulator, SplitSigner, software,
};
use kagi::{Error, hpke, kem, sign};
use zeroize::Zeroizing;

#[test]
fn split_decapsulator_matches_software_key() {
    for (k, s) in [
        (kem::Kem::XWing, hpke::LEVEL3),
        (kem::Kem::MlKem1024P384, hpke::LEVEL5),
    ] {
        let (pk, sk) = kem::keygen(k);
        let (pq, ecdh) = software::split_kem(kem::PrivateKey::from_bytes(&sk.to_bytes()).unwrap());
        let dev = SplitDecapsulator::new(pk.clone(), pq, ecdh);
        for _ in 0..5 {
            let (enc, ct) = hpke::seal(&pk, b"payload", b"info", b"aad", s).unwrap();
            let mut rx = hpke::setup_receiver_with(&dev, &enc, b"info", s).unwrap();
            assert_eq!(rx.open(&ct, b"aad").unwrap(), b"payload");
            assert_eq!(
                dev.decapsulate(&enc).unwrap().to_vec(),
                Decapsulator::decapsulate(&sk, &enc).unwrap().to_vec()
            );
        }
        assert!(hpke::setup_receiver_with(&dev, &[0u8; 10], b"info", s).is_err());
    }
}

struct ZeroEcdh;
impl KeyAgreement for ZeroEcdh {
    fn agree(&self, _peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        Ok(Zeroizing::new(vec![0u8; 32]))
    }
}

struct ShortEcdh;
impl KeyAgreement for ShortEcdh {
    fn agree(&self, _peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        Ok(Zeroizing::new(vec![1u8; 16]))
    }
}

#[test]
fn misbehaving_ecdh_device_is_rejected() {
    let (pk, sk) = kem::keygen(kem::Kem::XWing);
    let (enc, _) = hpke::seal(&pk, b"x", b"", b"", hpke::LEVEL3).unwrap();
    let (pq, _) = software::split_kem(sk);
    // A device returning the all-zero X25519 output (low-order point) or a
    // wrong-length secret must not yield a key.
    let zero = SplitDecapsulator::new(pk.clone(), pq.clone(), ZeroEcdh);
    assert!(zero.decapsulate(&enc).is_err());
    let short = SplitDecapsulator::new(pk, pq, ShortEcdh);
    assert!(short.decapsulate(&enc).is_err());
}

#[test]
fn split_signer_produces_standard_signatures() {
    let (pk, sk) = sign::keygen();
    let (m, e) = software::split_sign(sign::PrivateKey::from_bytes(&sk.to_bytes()).unwrap());
    let dev = SplitSigner::new(pk.clone(), m, e);
    for ctx in [&b""[..], b"app/v1", &[7u8; 255]] {
        let sig = sign::sign_with(&dev, b"release.tar.gz", ctx).unwrap();
        assert!(sign::verify(&pk, b"release.tar.gz", &sig, ctx));
        // The software key through the same generic path.
        let sig2 = sign::sign_with(&sk, b"release.tar.gz", ctx).unwrap();
        assert!(sign::verify(&pk, b"release.tar.gz", &sig2, ctx));
    }
    assert_eq!(
        sign::sign_with(&dev, b"m", &[0u8; 256]).unwrap_err(),
        Error::InvalidLength
    );
}

#[test]
fn mismatched_or_faulty_signer_is_caught() {
    let (pk, _) = sign::keygen();
    let (_, other) = sign::keygen();
    let (m, e) = software::split_sign(other);
    // Device keys that don't match the public key: never released.
    let wrong = SplitSigner::new(pk, m, e);
    assert_eq!(
        sign::sign_with(&wrong, b"m", b"").unwrap_err(),
        Error::FaultDetected
    );

    // A device that flips a bit (a glitch) is caught too.
    struct Glitchy(software::SoftMlDsa);
    impl MuSigner for Glitchy {
        fn sign_mu(&self, mu: &[u8; 64]) -> Result<Vec<u8>, Error> {
            let mut s = self.0.sign_mu(mu)?;
            s[100] ^= 4;
            Ok(s)
        }
    }
    let (pk, sk) = sign::keygen();
    let (m, e) = software::split_sign(sk);
    let glitchy = SplitSigner::new(pk, Glitchy(m), e);
    assert_eq!(
        sign::sign_with(&glitchy, b"m", b"").unwrap_err(),
        Error::FaultDetected
    );

    // And one that returns the wrong length.
    struct Short;
    impl MuSigner for Short {
        fn sign_mu(&self, _mu: &[u8; 64]) -> Result<Vec<u8>, Error> {
            Ok(vec![0u8; 10])
        }
    }
    struct Ed(software::SoftEd25519);
    impl Ed25519Signer for Ed {
        fn sign(&self, m: &[u8]) -> Result<[u8; 64], Error> {
            self.0.sign(m)
        }
    }
    let (pk, sk) = sign::keygen();
    let (_, e) = software::split_sign(sk);
    let short = SplitSigner::new(pk, Short, Ed(e));
    assert!(sign::sign_with(&short, b"m", b"").is_err());
}

#[test]
fn external_mu_is_deterministic_and_context_bound() {
    let (pk, sk) = sign::keygen();
    let a = sign::external_mu(&pk, b"m", b"c").unwrap();
    assert_eq!(a, sign::external_mu(&pk, b"m", b"c").unwrap());
    assert_ne!(a, sign::external_mu(&pk, b"m", b"d").unwrap());
    assert_ne!(a, sign::external_mu(&pk, b"n", b"c").unwrap());
    let sig = CompositeSigner::sign_mldsa_mu(&sk, &a).unwrap();
    assert_eq!(sig.len(), 3309);
}

#[allow(dead_code)]
fn assert_object_safe(_: &dyn Decapsulator, _: &dyn CompositeSigner, _: &dyn PqDecapsulator) {}
