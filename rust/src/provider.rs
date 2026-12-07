// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Key providers: use private keys that live outside this process.
//!
//! Banks keep keys in HSMs and cloud KMSs. These traits let Kagi do the
//! public-key work (HPKE, framing, the RFC 10073 message representative,
//! verification) while the private-key operation happens on the device.
//!
//! | Operation | Whole-hybrid trait | Split traits (one key per half) |
//! |---|---|---|
//! | Decapsulate | [`Decapsulator`] (e.g. Google Cloud KMS `KEM_XWING`) | [`PqDecapsulator`] + [`KeyAgreement`] via [`SplitDecapsulator`] (e.g. AWS KMS `ML_KEM_1024` + `ECC_NIST_P384` key agreement; PKCS#11 3.2 `CKM_ML_KEM` + `CKM_ECDH1_DERIVE`) |
//! | Sign | [`CompositeSigner`] | [`MuSigner`] + [`Ed25519Signer`] via [`SplitSigner`] (e.g. AWS KMS `ML_DSA_65` with `EXTERNAL_MU` + `ED25519`) |
//!
//! The software keys in [`crate::kem`] and [`crate::sign`] implement the
//! whole-hybrid traits, and [`software`] has split implementations that
//! backend authors can test against.
//!
//! Whatever the backend, [`crate::sign::sign_with`] verifies every
//! signature before returning it, and [`crate::hpke::setup_receiver_with`]
//! runs the same combiner and key schedule as the software path.

use zeroize::Zeroizing;

use crate::Error;
use crate::kem::{self, Kem};
use crate::sign;

/// Decapsulates a whole hybrid ciphertext (`ct_PQ || ct_T`) to the 32-byte
/// hybrid shared secret.
pub trait Decapsulator {
    /// The matching public key.
    fn public_key(&self) -> &kem::PublicKey;
    /// `Decaps(sk, ct)` for the hybrid KEM. Must use implicit rejection for
    /// the ML-KEM half and reject low-order X25519 points.
    fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error>;
}

/// The ML-KEM half of a hybrid key, held by a device.
pub trait PqDecapsulator {
    /// `ML-KEM.Decaps(dk, ct_PQ)` (FIPS 203), 32 bytes.
    fn decapsulate_pq(&self, ct_pq: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error>;
}

/// The classical half of a hybrid key, held by a device.
pub trait KeyAgreement {
    /// The shared secret with the peer's ephemeral element: the 32-byte
    /// X25519 output, or the 48-byte P-384 x-coordinate. An X25519
    /// implementation must reject an all-zero result.
    fn agree(&self, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error>;
}

/// A hybrid decapsulator built from two device keys and the public key.
pub struct SplitDecapsulator<P, T> {
    pk: kem::PublicKey,
    pq: P,
    t: T,
}

impl<P: PqDecapsulator, T: KeyAgreement> SplitDecapsulator<P, T> {
    /// Combine an ML-KEM key and an ECDH key whose public halves make up
    /// `pk` (`ek_PQ || ek_T`). The pairing is checked on first use: a
    /// mismatched pair simply fails to decrypt.
    pub fn new(pk: kem::PublicKey, pq: P, t: T) -> Self {
        Self { pk, pq, t }
    }
}

impl<P: PqDecapsulator, T: KeyAgreement> Decapsulator for SplitDecapsulator<P, T> {
    fn public_key(&self) -> &kem::PublicKey {
        &self.pk
    }

    fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
        crate::rng::ensure()?;
        let k: Kem = self.pk.kem();
        crate::rng::indicate(k.is_approved());
        if ct.len() != k.ciphertext_len() {
            return Err(Error::InvalidEncoding);
        }
        let (npk, nct) = k.pq_lens();
        let (ct_pq, ct_t) = ct.split_at(nct);
        let ss_pq = self.pq.decapsulate_pq(ct_pq)?;
        let ss_t = self.t.agree(ct_t)?;
        let want = if k == Kem::XWing { 32 } else { 48 };
        if ss_t.len() != want || (k == Kem::XWing && ss_t.iter().all(|&b| b == 0)) {
            return Err(Error::InvalidEncoding);
        }
        Ok(kem::combiner(
            k,
            &ss_pq[..],
            &ss_t,
            ct_t,
            &self.pk.raw()[npk..],
        ))
    }
}

impl Decapsulator for kem::PrivateKey {
    fn public_key(&self) -> &kem::PublicKey {
        kem::PrivateKey::public_key(self)
    }
    fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
        self.sk.decapsulate(ct)
    }
}

/// Produces both halves of an RFC 10073 composite signature.
pub trait CompositeSigner {
    /// The composite public key.
    fn public_key(&self) -> &sign::PublicKey;
    /// ML-DSA-65 signature (3309 bytes) over the external μ from
    /// [`sign::external_mu`] (FIPS 204 Algorithm 7 with μ supplied).
    fn sign_mldsa_mu(&self, mu: &[u8; 64]) -> Result<Vec<u8>, Error>;
    /// Pure Ed25519 signature over the RFC 10073 message representative.
    fn sign_ed25519(&self, m_prime: &[u8]) -> Result<[u8; 64], Error>;
}

/// The ML-DSA-65 half of a composite key, held by a device that signs a
/// caller-supplied μ.
pub trait MuSigner {
    /// ML-DSA-65 signature over `mu` (3309 bytes).
    fn sign_mu(&self, mu: &[u8; 64]) -> Result<Vec<u8>, Error>;
}

/// The Ed25519 half of a composite key, held by a device.
pub trait Ed25519Signer {
    /// Pure Ed25519 (RFC 8032) signature over `message`.
    fn sign(&self, message: &[u8]) -> Result<[u8; 64], Error>;
}

/// A composite signer built from two device keys and the public key.
pub struct SplitSigner<M, E> {
    pk: sign::PublicKey,
    mldsa: M,
    ed: E,
}

impl<M: MuSigner, E: Ed25519Signer> SplitSigner<M, E> {
    /// Combine an ML-DSA-65 key and an Ed25519 key whose public halves make
    /// up `pk`. A mismatched pair is caught by verify-before-release.
    pub fn new(pk: sign::PublicKey, mldsa: M, ed: E) -> Self {
        Self { pk, mldsa, ed }
    }
}

impl<M: MuSigner, E: Ed25519Signer> CompositeSigner for SplitSigner<M, E> {
    fn public_key(&self) -> &sign::PublicKey {
        &self.pk
    }
    fn sign_mldsa_mu(&self, mu: &[u8; 64]) -> Result<Vec<u8>, Error> {
        self.mldsa.sign_mu(mu)
    }
    fn sign_ed25519(&self, m_prime: &[u8]) -> Result<[u8; 64], Error> {
        self.ed.sign(m_prime)
    }
}

impl CompositeSigner for sign::PrivateKey {
    fn public_key(&self) -> &sign::PublicKey {
        sign::PrivateKey::public_key(self)
    }
    fn sign_mldsa_mu(&self, mu: &[u8; 64]) -> Result<Vec<u8>, Error> {
        software::mldsa_sign_mu(self, mu)
    }
    fn sign_ed25519(&self, m_prime: &[u8]) -> Result<[u8; 64], Error> {
        use ed25519_dalek::Signer as _;
        Ok(self.ed.sign(m_prime).to_bytes())
    }
}

/// Software implementations of the split traits. They exist so backend
/// authors can test a device adapter against a known-good reference; in an
/// application, use the whole keys directly.
pub mod software {
    use std::sync::Arc;

    use zeroize::Zeroizing;

    use super::{Ed25519Signer, KeyAgreement, MuSigner, PqDecapsulator};
    use crate::{Error, kem, sign};

    pub(crate) fn mldsa_sign_mu(sk: &sign::PrivateKey, mu: &[u8; 64]) -> Result<Vec<u8>, Error> {
        crate::rng::ensure()?;
        let mut rng = crate::rng::KagiRng;
        let mu = (*mu).into();
        let sig = sk
            .mldsa
            .sign_mu_randomized(&mu, &mut rng)
            .map_err(|_| Error::Rng)?;
        Ok(sig.encode().to_vec())
    }

    /// The ML-KEM half of a software hybrid key.
    #[derive(Clone)]
    pub struct SoftPq(Arc<kem::PrivateKey>);
    /// The classical half of a software hybrid key.
    #[derive(Clone)]
    pub struct SoftEcdh(Arc<kem::PrivateKey>);

    /// Split a software hybrid key into its two halves.
    pub fn split_kem(sk: kem::PrivateKey) -> (SoftPq, SoftEcdh) {
        let a = Arc::new(sk);
        (SoftPq(a.clone()), SoftEcdh(a))
    }

    impl PqDecapsulator for SoftPq {
        fn decapsulate_pq(&self, ct_pq: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
            self.0.sk.decapsulate_pq(ct_pq)
        }
    }

    impl KeyAgreement for SoftEcdh {
        fn agree(&self, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
            self.0.sk.agree_t(peer)
        }
    }

    /// The ML-DSA-65 half of a software composite key.
    #[derive(Clone)]
    pub struct SoftMlDsa(Arc<sign::PrivateKey>);
    /// The Ed25519 half of a software composite key.
    #[derive(Clone)]
    pub struct SoftEd25519(Arc<sign::PrivateKey>);

    /// Split a software composite key into its two halves.
    pub fn split_sign(sk: sign::PrivateKey) -> (SoftMlDsa, SoftEd25519) {
        let a = Arc::new(sk);
        (SoftMlDsa(a.clone()), SoftEd25519(a))
    }

    impl MuSigner for SoftMlDsa {
        fn sign_mu(&self, mu: &[u8; 64]) -> Result<Vec<u8>, Error> {
            mldsa_sign_mu(&self.0, mu)
        }
    }

    impl Ed25519Signer for SoftEd25519 {
        fn sign(&self, message: &[u8]) -> Result<[u8; 64], Error> {
            use ed25519_dalek::Signer as _;
            Ok(self.0.ed.sign(message).to_bytes())
        }
    }
}
