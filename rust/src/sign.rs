// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Rasen-Sign v1: ML-DSA-65 + Ed25519 dual signature.
//!
//! ```text
//! pk_hash = H("RASEN-SIGN/v1/pk", pk_mldsa, pk_ed25519)
//! M       = "RASEN-SIGN/v1/msg" || lp(pk_hash) || lp(context) || message
//! sig_pq  = ML-DSA-65.Sign(sk_mldsa, M)     ; FIPS 204, empty ctx, hedged
//! sig_cl  = Ed25519.Sign(sk_ed25519, M)
//!
//! signature   = "RSG1" || u16(32) || pk_hash || u32(3309) || sig_pq || u16(64) || sig_cl   3417 B
//! public key  = "RSP1" || pk_mldsa (1952) || pk_ed25519 (32)                               1988 B
//! private key = "RSS1" || mldsa_seed (32) || ed25519_seed (32)                             68 B, secret
//! ```
//!
//! Verification accepts only if the encoding is exact, `pk_hash` matches the
//! verifier's key and **both** signatures verify over the same `M`.

use core::fmt;

use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use ml_dsa::{
    ExpandedSigningKey, MlDsa65, Signature as DsaSignature, VerifyingKey as DsaVerifyingKey,
};
use subtle::ConstantTimeEq;
use zeroize::{ZeroizeOnDrop, Zeroizing};

use crate::common::{h, lp_len};
use crate::{Error, dna};

/// ML-DSA-65 public key length.
pub const MLDSA65_PK: usize = 1952;
/// ML-DSA-65 signature length.
pub const MLDSA65_SIG: usize = 3309;
/// ML-DSA seed length.
pub const MLDSA65_SEED: usize = 32;
/// Ed25519 public key length.
pub const ED25519_PK: usize = 32;
/// Ed25519 signature length.
pub const ED25519_SIG: usize = 64;

/// Signature version magic.
pub const VERSION: &[u8; 4] = b"RSG1";
/// Public key magic.
pub const PK_MAGIC: &[u8; 4] = b"RSP1";
/// Private key magic.
pub const SK_MAGIC: &[u8; 4] = b"RSS1";

/// Encoded public key length (1988).
pub const PUBLIC_KEY_LEN: usize = 4 + MLDSA65_PK + ED25519_PK;
/// Encoded private key length (68).
pub const PRIVATE_KEY_LEN: usize = 4 + MLDSA65_SEED + 32;
/// Encoded signature length (3417).
pub const SIGNATURE_LEN: usize = 4 + 2 + 32 + 4 + MLDSA65_SIG + 2 + ED25519_SIG;

const L_PK: &[u8] = b"RASEN-SIGN/v1/pk";
const L_MSG: &[u8] = b"RASEN-SIGN/v1/msg";

/// `pk_hash = H("RASEN-SIGN/v1/pk", pk_mldsa, pk_ed25519)`.
pub fn pk_hash(pk_mldsa: &[u8], pk_ed25519: &[u8]) -> [u8; 32] {
    h(L_PK, &[pk_mldsa, pk_ed25519])
}

/// `M = "RASEN-SIGN/v1/msg" || lp(pk_hash) || lp(context) || message`.
pub fn signed_message(pk_hash: &[u8], context: &[u8], message: &[u8]) -> Vec<u8> {
    let mut m = Vec::with_capacity(L_MSG.len() + 8 + pk_hash.len() + context.len() + message.len());
    m.extend_from_slice(L_MSG);
    m.extend_from_slice(&lp_len(pk_hash.len()));
    m.extend_from_slice(pk_hash);
    m.extend_from_slice(&lp_len(context.len()));
    m.extend_from_slice(context);
    m.extend_from_slice(message);
    m
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// Rasen-Sign public key. Holds only public bytes; safe to share or log.
#[derive(Clone)]
pub struct PublicKey {
    mldsa: DsaVerifyingKey<MlDsa65>,
    mldsa_raw: Box<[u8; MLDSA65_PK]>,
    ed25519: EdVerifyingKey,
    hash: [u8; 32],
}

impl PublicKey {
    /// Decode `"RSP1" || pk_mldsa || pk_ed25519`.
    pub fn from_bytes(blob: &[u8]) -> Result<Self, Error> {
        if blob.len() != PUBLIC_KEY_LEN || &blob[..4] != PK_MAGIC {
            return Err(Error::InvalidPublicKey);
        }
        Self::from_parts(&blob[4..4 + MLDSA65_PK], &blob[4 + MLDSA65_PK..])
    }

    /// Build from the raw ML-DSA-65 and Ed25519 public keys.
    pub fn from_parts(mldsa: &[u8], ed25519: &[u8]) -> Result<Self, Error> {
        let raw: [u8; MLDSA65_PK] = mldsa.try_into().map_err(|_| Error::InvalidPublicKey)?;
        let ed: [u8; ED25519_PK] = ed25519.try_into().map_err(|_| Error::InvalidPublicKey)?;
        let ed = EdVerifyingKey::from_bytes(&ed).map_err(|_| Error::InvalidPublicKey)?;
        let vk = DsaVerifyingKey::<MlDsa65>::decode(&raw.into());
        Ok(Self::assemble(vk, raw, ed))
    }

    fn assemble(
        mldsa: DsaVerifyingKey<MlDsa65>,
        raw: [u8; MLDSA65_PK],
        ed25519: EdVerifyingKey,
    ) -> Self {
        let hash = pk_hash(&raw, ed25519.as_bytes());
        Self {
            mldsa,
            mldsa_raw: Box::new(raw),
            ed25519,
            hash,
        }
    }

    /// `pk_hash` for this key.
    pub fn key_hash(&self) -> &[u8; 32] {
        &self.hash
    }

    /// Raw ML-DSA-65 public key.
    pub fn mldsa(&self) -> &[u8; MLDSA65_PK] {
        &self.mldsa_raw
    }

    /// Raw Ed25519 public key.
    pub fn ed25519(&self) -> &[u8; ED25519_PK] {
        self.ed25519.as_bytes()
    }

    /// `"RSP1" || pk_mldsa || pk_ed25519` (1988 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(PUBLIC_KEY_LEN);
        v.extend_from_slice(PK_MAGIC);
        v.extend_from_slice(&self.mldsa_raw[..]);
        v.extend_from_slice(self.ed25519.as_bytes());
        v
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.mldsa_raw == other.mldsa_raw && self.ed25519 == other.ed25519
    }
}
impl Eq for PublicKey {}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "sign::PublicKey({})",
            dna::fingerprint(&self.hash, 8).replace('\n', " ")
        )
    }
}

/// Rasen-Sign private key. Zeroized on drop. Never send this to anyone; use
/// [`PrivateKey::public_key`].
pub struct PrivateKey {
    mldsa: ExpandedSigningKey<MlDsa65>,
    mldsa_seed: Zeroizing<[u8; MLDSA65_SEED]>,
    ed25519: EdSigningKey,
    pk: PublicKey,
}

impl PrivateKey {
    /// Decode `"RSS1" || mldsa_seed (32) || ed25519_seed (32)`.
    pub fn from_bytes(blob: &[u8]) -> Result<Self, Error> {
        if blob.len() != PRIVATE_KEY_LEN || &blob[..4] != SK_MAGIC {
            return Err(Error::InvalidPrivateKey);
        }
        let mut xi = Zeroizing::new([0u8; 32]);
        let mut ed = Zeroizing::new([0u8; 32]);
        xi.copy_from_slice(&blob[4..36]);
        ed.copy_from_slice(&blob[36..]);
        Ok(Self::from_seeds(xi, &ed))
    }

    fn from_seeds(xi: Zeroizing<[u8; 32]>, ed_seed: &[u8; 32]) -> Self {
        let mldsa = ExpandedSigningKey::<MlDsa65>::from_seed(&(*xi).into());
        let vk = mldsa.verifying_key();
        let raw: [u8; MLDSA65_PK] = vk.encode().into();
        let ed25519 = EdSigningKey::from_bytes(ed_seed);
        let pk = PublicKey::assemble(vk, raw, ed25519.verifying_key());
        Self {
            mldsa,
            mldsa_seed: xi,
            ed25519,
            pk,
        }
    }

    /// The matching public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.pk
    }

    /// Secret seed encoding (68 bytes), zeroized when dropped.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(PRIVATE_KEY_LEN));
        v.extend_from_slice(SK_MAGIC);
        v.extend_from_slice(&self.mldsa_seed[..]);
        v.extend_from_slice(self.ed25519.as_bytes());
        v
    }
}

impl ZeroizeOnDrop for PrivateKey {}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("sign::PrivateKey(<secret>)")
    }
}

/// Generate a fresh key pair from the operating system RNG.
pub fn keygen() -> (PublicKey, PrivateKey) {
    let mut xi = Zeroizing::new([0u8; 32]);
    let mut ed = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut xi[..]).expect("OS RNG failure");
    getrandom::fill(&mut ed[..]).expect("OS RNG failure");
    let sk = PrivateKey::from_seeds(xi, &ed);
    (sk.pk.clone(), sk)
}

// ---------------------------------------------------------------------------
// Signatures
// ---------------------------------------------------------------------------

/// Encoded Rasen-Sign signature (3417 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct Signature(Box<[u8; SIGNATURE_LEN]>);

impl Signature {
    /// The wire encoding.
    pub fn as_bytes(&self) -> &[u8; SIGNATURE_LEN] {
        &self.0
    }

    /// Display fingerprint of the signature.
    pub fn fingerprint(&self) -> String {
        dna::fingerprint(&self.0[..], 8)
    }
}

impl fmt::Debug for Signature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "sign::Signature({} bytes)", SIGNATURE_LEN)
    }
}

const OFF_PH: usize = 4 + 2;
const OFF_DSA: usize = OFF_PH + 32 + 4;
const OFF_ED: usize = OFF_DSA + MLDSA65_SIG + 2;

/// Sign `message` under `context`. ML-DSA signing is hedged (fresh
/// randomness from the OS), so signatures differ between calls.
pub fn sign(sk: &PrivateKey, message: &[u8], context: &[u8]) -> Result<Signature, Error> {
    let ph = sk.pk.hash;
    let m = signed_message(&ph, context, message);
    let mut rng = getrandom::SysRng;
    let sig_pq: DsaSignature<MlDsa65> = sk
        .mldsa
        .sign_randomized(&m, &[], &mut rng)
        .map_err(|_| Error::Rng)?;
    let sig_cl: EdSignature = sk.ed25519.sign(&m);

    let mut out = Box::new([0u8; SIGNATURE_LEN]);
    out[..4].copy_from_slice(VERSION);
    out[4..6].copy_from_slice(&32u16.to_be_bytes());
    out[OFF_PH..OFF_PH + 32].copy_from_slice(&ph);
    out[OFF_PH + 32..OFF_DSA].copy_from_slice(&(MLDSA65_SIG as u32).to_be_bytes());
    out[OFF_DSA..OFF_DSA + MLDSA65_SIG].copy_from_slice(&sig_pq.encode());
    out[OFF_DSA + MLDSA65_SIG..OFF_ED].copy_from_slice(&(ED25519_SIG as u16).to_be_bytes());
    out[OFF_ED..].copy_from_slice(&sig_cl.to_bytes());
    Ok(Signature(out))
}

/// `true` only if the encoding is exact, `pk_hash` matches `pk`, and both
/// signatures verify over the same message. Never panics on bad input.
///
/// Ed25519 is checked with `verify_strict` (rejects small-order keys and
/// non-canonical encodings), which is at least as strict as OpenSSL.
pub fn verify(pk: &PublicKey, message: &[u8], sig: &[u8], context: &[u8]) -> bool {
    if sig.len() != SIGNATURE_LEN
        || &sig[..4] != VERSION
        || sig[4..6] != 32u16.to_be_bytes()
        || sig[OFF_PH + 32..OFF_DSA] != (MLDSA65_SIG as u32).to_be_bytes()
        || sig[OFF_DSA + MLDSA65_SIG..OFF_ED] != (ED25519_SIG as u16).to_be_bytes()
    {
        return false;
    }
    if !bool::from(pk.hash.ct_eq(&sig[OFF_PH..OFF_PH + 32])) {
        return false;
    }
    let Ok(sig_pq) = DsaSignature::<MlDsa65>::try_from(&sig[OFF_DSA..OFF_DSA + MLDSA65_SIG]) else {
        return false;
    };
    let Ok(sig_cl) = EdSignature::from_slice(&sig[OFF_ED..]) else {
        return false;
    };
    let m = signed_message(&pk.hash, context, message);
    let pq_ok = pk.mldsa.verify_with_context(&m, &[], &sig_pq);
    let cl_ok = pk.ed25519.verify_strict(&m, &sig_cl).is_ok();
    pq_ok & cl_ok
}
