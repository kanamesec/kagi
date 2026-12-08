// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! RFC 10073 composite ML-DSA-65 + Ed25519 + SHA-512 (Kagi signature suite 1).
//!
//! ```text
//! M'  = "CompositeAlgorithmSignatures2025" || Label || u8(len(ctx)) || ctx || SHA-512(M)
//! sig = ML-DSA-65.Sign(sk, M', ctx = Label) || Ed25519.Sign(sk, M')    3373 B
//! pk  = mldsaPK (1952) || ed25519PK (32)                               1984 B
//! sk  = mldsaSeed (32) || ed25519 seed (32)                            64 B
//! Label = "COMPSIG-MLDSA65-Ed25519-SHA512"
//!
//! Kagi framing (magics kept from the Rasen v2 preview): "R2SP" / "R2SS" / "R2SG" || sid || raw value
//! ```
//!
//! [`verify_raw`] and [`sign_raw`] speak the bare RFC 10073 encoding for
//! interop. `ctx` is at most 255 bytes.

use core::fmt;

use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    ExpandedSigningKey, MlDsa65, Signature as DsaSignature, VerifyingKey as DsaVerifyingKey,
};
use sha2::{Digest, Sha512};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{Error, dna};

/// Suite ID.
pub const SUITE: u8 = super::SIGN_SUITE_MLDSA65_ED25519;
/// RFC 10073 prefix.
pub const PREFIX: &[u8] = b"CompositeAlgorithmSignatures2025";
/// RFC 10073 label for this algorithm.
pub const LABEL: &[u8] = b"COMPSIG-MLDSA65-Ed25519-SHA512";
/// Raw public key length.
pub const RAW_PUBLIC_KEY_LEN: usize = 1952 + 32;
/// Raw private key length.
pub const RAW_PRIVATE_KEY_LEN: usize = 32 + 32;
/// Raw signature length.
pub const RAW_SIGNATURE_LEN: usize = 3309 + 64;
/// Public key magic.
pub const PK_MAGIC: &[u8; 4] = b"R2SP";
/// Private key magic.
pub const SK_MAGIC: &[u8; 4] = b"R2SS";
/// Signature magic.
pub const SIG_MAGIC: &[u8; 4] = b"R2SG";

/// RFC 10073 message representative `M'`. `None` if `ctx` exceeds 255 bytes.
pub fn message_representative(message: &[u8], ctx: &[u8]) -> Option<Vec<u8>> {
    message_representative_from_digest(&prehash(message), ctx)
}

/// `SHA-512(M)`, the RFC 10073 pre-hash for this suite. Hash a large file
/// in pieces with any SHA-512 implementation and pass the digest to
/// [`sign_digest_with`] / [`verify_digest`].
pub fn prehash(message: &[u8]) -> [u8; 64] {
    Sha512::digest(message).into()
}

/// `M'` from a pre-computed `SHA-512(M)`.
pub fn message_representative_from_digest(digest: &[u8; 64], ctx: &[u8]) -> Option<Vec<u8>> {
    let n = u8::try_from(ctx.len()).ok()?;
    let mut m = Vec::with_capacity(PREFIX.len() + LABEL.len() + 1 + ctx.len() + 64);
    m.extend_from_slice(PREFIX);
    m.extend_from_slice(LABEL);
    m.push(n);
    m.extend_from_slice(ctx);
    m.extend_from_slice(digest);
    Some(m)
}

/// Composite public key.
#[derive(Clone)]
pub struct PublicKey {
    pub(crate) mldsa: DsaVerifyingKey<MlDsa65>,
    ed: EdVerifyingKey,
    raw: Box<[u8; RAW_PUBLIC_KEY_LEN]>,
}

impl PublicKey {
    /// Parse the raw RFC 10073 public key.
    pub fn from_raw(raw: &[u8]) -> Result<Self, Error> {
        let raw: [u8; RAW_PUBLIC_KEY_LEN] = raw.try_into().map_err(|_| Error::InvalidPublicKey)?;
        let m: [u8; 1952] = raw[..1952]
            .try_into()
            .map_err(|_| Error::InvalidPublicKey)?;
        let e: [u8; 32] = raw[1952..]
            .try_into()
            .map_err(|_| Error::InvalidPublicKey)?;
        let ed = EdVerifyingKey::from_bytes(&e).map_err(|_| Error::InvalidPublicKey)?;
        Ok(Self {
            mldsa: DsaVerifyingKey::<MlDsa65>::decode(&m.into()),
            ed,
            raw: Box::new(raw),
        })
    }

    /// Decode `"R2SP" || 1 || raw`.
    pub fn from_bytes(blob: &[u8]) -> Result<Self, Error> {
        if blob.len() != 5 + RAW_PUBLIC_KEY_LEN || &blob[..4] != PK_MAGIC || blob[4] != SUITE {
            return Err(Error::InvalidPublicKey);
        }
        Self::from_raw(&blob[5..])
    }

    /// Raw RFC 10073 public key.
    pub fn raw(&self) -> &[u8; RAW_PUBLIC_KEY_LEN] {
        &self.raw
    }

    /// Wire encoding (1989 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(5 + RAW_PUBLIC_KEY_LEN);
        v.extend_from_slice(PK_MAGIC);
        v.push(SUITE);
        v.extend_from_slice(&self.raw[..]);
        v
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, o: &Self) -> bool {
        self.raw == o.raw
    }
}
impl Eq for PublicKey {}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "kagi::sign::PublicKey({})",
            dna::fingerprint(&self.to_bytes(), 8).replace('\n', " ")
        )
    }
}

/// Composite private key. Zeroized on drop.
pub struct PrivateKey {
    pub(crate) mldsa: ExpandedSigningKey<MlDsa65>,
    seed: Zeroizing<[u8; 32]>,
    pub(crate) ed: EdSigningKey,
    pk: PublicKey,
}

impl PrivateKey {
    /// Parse the raw RFC 10073 private key `mldsaSeed || ed25519 seed`.
    pub fn from_raw(raw: &[u8]) -> Result<Self, Error> {
        if raw.len() != RAW_PRIVATE_KEY_LEN {
            return Err(Error::InvalidPrivateKey);
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        let mut ed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&raw[..32]);
        ed.copy_from_slice(&raw[32..]);
        Ok(Self::from_seeds(seed, &ed))
    }

    fn from_seeds(seed: Zeroizing<[u8; 32]>, ed: &[u8; 32]) -> Self {
        let mldsa = ExpandedSigningKey::<MlDsa65>::from_seed(&(*seed).into());
        let ed = EdSigningKey::from_bytes(ed);
        let mut raw = [0u8; RAW_PUBLIC_KEY_LEN];
        raw[..1952].copy_from_slice(&mldsa.verifying_key().encode());
        raw[1952..].copy_from_slice(ed.verifying_key().as_bytes());
        let pk = PublicKey {
            mldsa: mldsa.verifying_key(),
            ed: ed.verifying_key(),
            raw: Box::new(raw),
        };
        Self {
            mldsa,
            seed,
            ed,
            pk,
        }
    }

    /// Decode `"R2SS" || 1 || raw`.
    pub fn from_bytes(blob: &[u8]) -> Result<Self, Error> {
        if blob.len() != 5 + RAW_PRIVATE_KEY_LEN || &blob[..4] != SK_MAGIC || blob[4] != SUITE {
            return Err(Error::InvalidPrivateKey);
        }
        Self::from_raw(&blob[5..])
    }

    /// The matching public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.pk
    }

    /// Secret wire encoding (69 bytes), zeroized on drop.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(5 + RAW_PRIVATE_KEY_LEN));
        v.extend_from_slice(SK_MAGIC);
        v.push(SUITE);
        v.extend_from_slice(&self.seed[..]);
        v.extend_from_slice(self.ed.as_bytes());
        v
    }
}

impl ZeroizeOnDrop for PrivateKey {}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("kagi::sign::PrivateKey(<secret>)")
    }
}

/// Generate a key pair from the OS RNG.
///
/// # Panics
///
/// If the operating system RNG fails. Use [`try_keygen`] to handle that as
/// an error instead.
#[allow(clippy::expect_used)]
pub fn keygen() -> (PublicKey, PrivateKey) {
    try_keygen().expect("OS RNG failure")
}

/// Generate a key pair from the OS RNG, returning [`Error::Rng`] if the RNG
/// fails.
pub fn try_keygen() -> Result<(PublicKey, PrivateKey), Error> {
    crate::rng::ensure()?;
    let mut seed = Zeroizing::new([0u8; 32]);
    let mut ed = Zeroizing::new([0u8; 32]);
    crate::rng::fill(&mut seed[..])?;
    crate::rng::fill(&mut ed[..])?;
    let sk = PrivateKey::from_seeds(seed, &ed);
    // FIPS 140-3 pairwise consistency test.
    #[cfg(feature = "fips")]
    {
        let probe = b"kagi pairwise consistency test";
        let ok = sign_raw(&sk, probe, b"")
            .map(|sig| verify_raw(&sk.pk, probe, &sig, b""))
            .unwrap_or(false);
        if !ok {
            return Err(crate::fips::pct_failed());
        }
    }
    crate::rng::indicate(true);
    Ok((sk.pk.clone(), sk))
}

/// Raw RFC 10073 signature (3373 bytes). ML-DSA signing is hedged.
///
/// Every signature is verified against the public key before it is
/// returned. A signature corrupted by a fault (glitch, rowhammer, bad RAM)
/// is never released, which blocks the fault attacks that recover keys from
/// faulty deterministic signatures.
pub fn sign_raw(sk: &PrivateKey, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
    crate::rng::ensure()?;
    let m = message_representative(message, ctx).ok_or(Error::InvalidEncoding)?;
    let mut rng = crate::rng::KagiRng;
    let pq: DsaSignature<MlDsa65> = sk
        .mldsa
        .sign_randomized(&m, LABEL, &mut rng)
        .map_err(|_| Error::Rng)?;
    let cl: EdSignature = sk.ed.sign(&m);
    let mut out = Vec::with_capacity(RAW_SIGNATURE_LEN);
    out.extend_from_slice(&pq.encode());
    out.extend_from_slice(&cl.to_bytes());
    if !verify_raw(&sk.pk, message, &out, ctx) {
        out.zeroize();
        return Err(Error::FaultDetected);
    }
    crate::rng::indicate(true);
    Ok(out)
}

/// Verify a raw RFC 10073 signature. Both components must verify.
#[must_use = "a signature check whose result is ignored checks nothing"]
pub fn verify_raw(pk: &PublicKey, message: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    verify_raw_digest(pk, &prehash(message), sig, ctx)
}

fn verify_raw_digest(pk: &PublicKey, digest: &[u8; 64], sig: &[u8], ctx: &[u8]) -> bool {
    // In the FIPS error state nothing verifies.
    if crate::rng::ensure().is_err() {
        return false;
    }
    crate::rng::indicate(true);
    if sig.len() != RAW_SIGNATURE_LEN {
        return false;
    }
    let Some(m) = message_representative_from_digest(digest, ctx) else {
        return false;
    };
    let Some(pq) = DsaSignature::<MlDsa65>::try_from(&sig[..3309]).ok() else {
        return false;
    };
    let Ok(cl) = EdSignature::from_slice(&sig[3309..]) else {
        return false;
    };
    let pq_ok = pk.mldsa.verify_with_context(&m, LABEL, &pq);
    let cl_ok = pk.ed.verify_strict(&m, &cl).is_ok();
    pq_ok & cl_ok
}

/// FIPS 204 external μ for the ML-DSA half of an RFC 10073 signature:
/// `μ = SHAKE256(SHAKE256(pk_mldsa, 64) || 0x00 || u8(len(Label)) || Label || M', 64)`.
///
/// This is what an HSM or KMS that signs "external μ" (for example AWS KMS
/// `MessageType=EXTERNAL_MU`) needs, so the RFC 10073 label goes in as the
/// ML-DSA context and the private key never leaves the device.
pub fn external_mu(pk: &PublicKey, message: &[u8], ctx: &[u8]) -> Result<[u8; 64], Error> {
    external_mu_from_digest(pk, &prehash(message), ctx)
}

/// [`external_mu`] from a pre-computed `SHA-512(M)`.
pub fn external_mu_from_digest(
    pk: &PublicKey,
    digest: &[u8; 64],
    ctx: &[u8],
) -> Result<[u8; 64], Error> {
    let m = message_representative_from_digest(digest, ctx).ok_or(Error::InvalidLength)?;
    let mu = pk
        .mldsa
        .compute_mu(
            |h| {
                shake::Update::update(h, &m);
                Ok(())
            },
            LABEL,
        )
        .map_err(|_| Error::InvalidLength)?;
    let mut out = [0u8; 64];
    out.copy_from_slice(&mu);
    Ok(out)
}

/// Sign with any [`crate::provider::CompositeSigner`] (a software key, an
/// HSM, a KMS) and frame the result. The signature is verified against the
/// signer's public key before it is returned.
pub fn sign_with<S: crate::provider::CompositeSigner + ?Sized>(
    signer: &S,
    message: &[u8],
    ctx: &[u8],
) -> Result<Vec<u8>, Error> {
    sign_digest_with(signer, &prehash(message), ctx)
}

/// [`sign_with`] over a pre-computed `SHA-512(M)`, for messages too large
/// to hold in memory. The result verifies with [`verify`] over `M`.
pub fn sign_digest_with<S: crate::provider::CompositeSigner + ?Sized>(
    signer: &S,
    digest: &[u8; 64],
    ctx: &[u8],
) -> Result<Vec<u8>, Error> {
    crate::rng::ensure()?;
    let pk = signer.public_key();
    let m = message_representative_from_digest(digest, ctx).ok_or(Error::InvalidLength)?;
    let mu = external_mu_from_digest(pk, digest, ctx)?;
    let pq = signer.sign_mldsa_mu(&mu)?;
    let cl = signer.sign_ed25519(&m)?;
    if pq.len() != 3309 {
        return Err(Error::InvalidEncoding);
    }
    let mut raw = Vec::with_capacity(RAW_SIGNATURE_LEN);
    raw.extend_from_slice(&pq);
    raw.extend_from_slice(&cl);
    if !verify_raw_digest(pk, digest, &raw, ctx) {
        raw.zeroize();
        return Err(Error::FaultDetected);
    }
    let mut out = Vec::with_capacity(5 + RAW_SIGNATURE_LEN);
    out.extend_from_slice(SIG_MAGIC);
    out.push(SUITE);
    out.extend_from_slice(&raw);
    Ok(out)
}

/// Sign and frame: `"R2SG" || 1 || raw signature` (3378 bytes).
pub fn sign(sk: &PrivateKey, message: &[u8], ctx: &[u8]) -> Result<Vec<u8>, Error> {
    let mut out = Vec::with_capacity(5 + RAW_SIGNATURE_LEN);
    out.extend_from_slice(SIG_MAGIC);
    out.push(SUITE);
    out.extend_from_slice(&sign_raw(sk, message, ctx)?);
    Ok(out)
}

/// Verify a framed signature. Never panics on bad input.
#[must_use = "a signature check whose result is ignored checks nothing"]
pub fn verify(pk: &PublicKey, message: &[u8], sig: &[u8], ctx: &[u8]) -> bool {
    verify_digest(pk, &prehash(message), sig, ctx)
}

/// [`verify`] over a pre-computed `SHA-512(M)`.
#[must_use = "a signature check whose result is ignored checks nothing"]
pub fn verify_digest(pk: &PublicKey, digest: &[u8; 64], sig: &[u8], ctx: &[u8]) -> bool {
    sig.len() == 5 + RAW_SIGNATURE_LEN
        && &sig[..4] == SIG_MAGIC
        && sig[4] == SUITE
        && verify_raw_digest(pk, digest, &sig[5..], ctx)
}
