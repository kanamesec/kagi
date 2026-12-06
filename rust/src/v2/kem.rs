// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Rasen v2 KEM, suite 1 (`XWING-768`).
//!
//! ```text
//! ss_xw = X-Wing(pk, ct)
//! tr    = H("RASEN/v2/kem/transcript", sid, context, pk, ct)
//! key   = H("RASEN/v2/kem/key",     ss_xw, tr)
//! tag   = H("RASEN/v2/kem/confirm", ss_xw, tr)
//!
//! public key  = "R2PK" || sid || pk (1216)          1221 B
//! private key = "R2SK" || sid || seed (32)          37 B, secret
//! ciphertext  = "R2CT" || sid || ct (1120) || tag   1157 B
//! ```
//!
//! Every decapsulation failure is the same [`DecapsulationError`].

use core::fmt;

use subtle::ConstantTimeEq;
use zeroize::Zeroizing;

use super::xwing;
use crate::common::h;
use crate::kem::SharedSecret;
use crate::{DecapsulationError, Error, dna};

/// Suite ID.
pub const SUITE: u8 = super::KEM_SUITE_XWING768;
/// Public key magic.
pub const PK_MAGIC: &[u8; 4] = b"R2PK";
/// Private key magic.
pub const SK_MAGIC: &[u8; 4] = b"R2SK";
/// Ciphertext magic.
pub const CT_MAGIC: &[u8; 4] = b"R2CT";
/// Confirmation tag length.
pub const TAG_LEN: usize = 32;
/// Encoded public key length (1221).
pub const PUBLIC_KEY_LEN: usize = 5 + xwing::PUBLIC_KEY_LEN;
/// Encoded private key length (37).
pub const PRIVATE_KEY_LEN: usize = 5 + xwing::SEED_LEN;
/// Encoded ciphertext length (1157).
pub const CIPHERTEXT_LEN: usize = 5 + xwing::CIPHERTEXT_LEN + TAG_LEN;

const L_TR: &[u8] = b"RASEN/v2/kem/transcript";
const L_KEY: &[u8] = b"RASEN/v2/kem/key";
const L_CONFIRM: &[u8] = b"RASEN/v2/kem/confirm";

/// The transcript hash `tr`.
pub fn transcript(context: &[u8], pk: &[u8], ct: &[u8]) -> [u8; 32] {
    h(L_TR, &[&[SUITE], context, pk, ct])
}

fn derive(ss_xw: &[u8], tr: &[u8]) -> (SharedSecret, [u8; 32]) {
    (
        SharedSecret::from_bytes(h(L_KEY, &[ss_xw, tr])),
        h(L_CONFIRM, &[ss_xw, tr]),
    )
}

/// Rasen v2 KEM public key.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey(Box<[u8; xwing::PUBLIC_KEY_LEN]>);

impl PublicKey {
    /// Decode `"R2PK" || 1 || pk`. Runs the FIPS 203 key check.
    pub fn from_bytes(blob: &[u8]) -> Result<Self, Error> {
        if blob.len() != PUBLIC_KEY_LEN || &blob[..4] != PK_MAGIC || blob[4] != SUITE {
            return Err(Error::InvalidPublicKey);
        }
        let raw: [u8; xwing::PUBLIC_KEY_LEN] =
            blob[5..].try_into().map_err(|_| Error::InvalidPublicKey)?;
        let ek: [u8; 1184] = raw[..1184]
            .try_into()
            .map_err(|_| Error::InvalidPublicKey)?;
        ml_kem::ml_kem_768::EncapsulationKey::new(&ek.into())
            .map_err(|_| Error::InvalidPublicKey)?;
        Ok(Self(Box::new(raw)))
    }

    /// Raw X-Wing public key.
    pub fn xwing(&self) -> &[u8; xwing::PUBLIC_KEY_LEN] {
        &self.0
    }

    /// Wire encoding (1221 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(PUBLIC_KEY_LEN);
        v.extend_from_slice(PK_MAGIC);
        v.push(SUITE);
        v.extend_from_slice(&self.0[..]);
        v
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "v2::kem::PublicKey({})",
            dna::fingerprint(&self.to_bytes(), 8).replace('\n', " ")
        )
    }
}

/// Rasen v2 KEM private key. Zeroized on drop.
pub struct PrivateKey {
    sk: xwing::SecretKey,
    pk: PublicKey,
}

impl PrivateKey {
    /// Decode `"R2SK" || 1 || seed`.
    pub fn from_bytes(blob: &[u8]) -> Result<Self, Error> {
        if blob.len() != PRIVATE_KEY_LEN || &blob[..4] != SK_MAGIC || blob[4] != SUITE {
            return Err(Error::InvalidPrivateKey);
        }
        let mut seed = Zeroizing::new([0u8; xwing::SEED_LEN]);
        seed.copy_from_slice(&blob[5..]);
        Ok(Self::from_seed(&seed))
    }

    fn from_seed(seed: &[u8; xwing::SEED_LEN]) -> Self {
        let sk = xwing::SecretKey::from_seed(seed);
        let pk = PublicKey(Box::new(*sk.public_key()));
        Self { sk, pk }
    }

    /// The matching public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.pk
    }

    /// Secret encoding (37 bytes), zeroized on drop.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(PRIVATE_KEY_LEN));
        v.extend_from_slice(SK_MAGIC);
        v.push(SUITE);
        v.extend_from_slice(self.sk.seed());
        v
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("v2::kem::PrivateKey(<secret>)")
    }
}

/// Generate a key pair from the OS RNG.
pub fn keygen() -> (PublicKey, PrivateKey) {
    let mut seed = Zeroizing::new([0u8; xwing::SEED_LEN]);
    getrandom::fill(&mut seed[..]).expect("OS RNG failure");
    let sk = PrivateKey::from_seed(&seed);
    (sk.pk.clone(), sk)
}

/// Encapsulate to `pk` under `context`. Returns the 1157-byte ciphertext.
pub fn encapsulate(pk: &PublicKey, context: &[u8]) -> Result<(Vec<u8>, SharedSecret), Error> {
    let (ss_xw, ct) = xwing::encapsulate(&pk.0[..])?;
    let (key, tag) = derive(&ss_xw[..], &transcript(context, &pk.0[..], &ct));
    let mut out = Vec::with_capacity(CIPHERTEXT_LEN);
    out.extend_from_slice(CT_MAGIC);
    out.push(SUITE);
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag);
    Ok((out, key))
}

/// Recover the shared secret, or fail with [`DecapsulationError`].
pub fn decapsulate(
    sk: &PrivateKey,
    ct: &[u8],
    context: &[u8],
) -> Result<SharedSecret, DecapsulationError> {
    if ct.len() != CIPHERTEXT_LEN || &ct[..4] != CT_MAGIC || ct[4] != SUITE {
        return Err(DecapsulationError);
    }
    let inner = &ct[5..5 + xwing::CIPHERTEXT_LEN];
    let ss_xw = sk.sk.decapsulate(inner).map_err(|_| DecapsulationError)?;
    let (key, tag) = derive(&ss_xw[..], &transcript(context, &sk.pk.0[..], inner));
    if bool::from(tag.ct_eq(&ct[CIPHERTEXT_LEN - TAG_LEN..])) {
        Ok(key)
    } else {
        Err(DecapsulationError)
    }
}
