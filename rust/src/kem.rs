// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Rasen-768 v1: ML-KEM-768 + X25519 hybrid KEM.
//!
//! ```text
//! tr  = H("RASEN-768/v1/transcript", context, pk_mlkem, pk_x25519, ct_mlkem, pk_eph)
//! prk = H("RASEN-768/v1/combine",    ss_mlkem, ss_x25519, tr)
//! key = H("RASEN-768/v1/key",        prk)
//! tag = H("RASEN-768/v1/confirm",    prk)
//!
//! public key  = "RPK1" || pk_mlkem (1184) || pk_x25519 (32)            1220 B
//! private key = "RSK1" || mlkem_seed (64) || x25519 (32)               100 B, secret
//! ciphertext  = "RSC1" || ct_mlkem (1088) || pk_eph (32) || tag (32)   1156 B
//! ```
//!
//! Decapsulation recomputes `tag` and compares it in constant time. Every
//! failure is the same [`DecapsulationError`].

use core::fmt;

use ml_kem::{
    Decapsulate, Encapsulate, KeyExport, Seed,
    array::Array,
    ml_kem_768::{Ciphertext as MlKemCiphertext, DecapsulationKey, EncapsulationKey},
};
use subtle::ConstantTimeEq;
use x25519_dalek::{EphemeralSecret, PublicKey as XPublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::common::h;
use crate::{DecapsulationError, Error, dna};

/// Length of ML-KEM-768 public key.
pub const MLKEM768_PK: usize = 1184;
/// Length of ML-KEM-768 ciphertext.
pub const MLKEM768_CT: usize = 1088;
/// Length of an ML-KEM seed (d || z).
pub const MLKEM768_SEED: usize = 64;
/// X25519 key length.
pub const X25519_LEN: usize = 32;
/// Confirmation tag length.
pub const TAG_LEN: usize = 32;
/// Shared secret length.
pub const SHARED_SECRET_LEN: usize = 32;

/// Public key magic.
pub const PK_MAGIC: &[u8; 4] = b"RPK1";
/// Private key magic.
pub const SK_MAGIC: &[u8; 4] = b"RSK1";
/// Ciphertext magic.
pub const CT_MAGIC: &[u8; 4] = b"RSC1";

/// Encoded public key length (1220).
pub const PUBLIC_KEY_LEN: usize = 4 + MLKEM768_PK + X25519_LEN;
/// Encoded private key length (100).
pub const PRIVATE_KEY_LEN: usize = 4 + MLKEM768_SEED + X25519_LEN;
/// Encoded ciphertext length (1156).
pub const CIPHERTEXT_LEN: usize = 4 + MLKEM768_CT + X25519_LEN + TAG_LEN;

const L_TRANSCRIPT: &[u8] = b"RASEN-768/v1/transcript";
const L_COMBINE: &[u8] = b"RASEN-768/v1/combine";
const L_KEY: &[u8] = b"RASEN-768/v1/key";
const L_CONFIRM: &[u8] = b"RASEN-768/v1/confirm";

/// The transcript hash `tr`.
pub fn transcript(
    context: &[u8],
    pk_mlkem: &[u8],
    pk_x25519: &[u8],
    ct_mlkem: &[u8],
    pk_eph: &[u8],
) -> [u8; 32] {
    h(
        L_TRANSCRIPT,
        &[context, pk_mlkem, pk_x25519, ct_mlkem, pk_eph],
    )
}

/// Returns `(key, tag)`: independent outputs of `prk`.
pub fn combine(ss_mlkem: &[u8], ss_x25519: &[u8], tr: &[u8]) -> (SharedSecret, [u8; 32]) {
    let prk = Zeroizing::new(h(L_COMBINE, &[ss_mlkem, ss_x25519, tr]));
    let key = SharedSecret(h(L_KEY, &[&prk[..]]));
    let tag = h(L_CONFIRM, &[&prk[..]]);
    (key, tag)
}

// ---------------------------------------------------------------------------
// Keys
// ---------------------------------------------------------------------------

/// Rasen-768 public key. Holds only public bytes; safe to share or log.
#[derive(Clone)]
pub struct PublicKey {
    ek: EncapsulationKey,
    mlkem: Box<[u8; MLKEM768_PK]>,
    x25519: XPublicKey,
}

impl PublicKey {
    /// Decode `"RPK1" || pk_mlkem || pk_x25519`. Runs the FIPS 203
    /// encapsulation-key check on the ML-KEM part.
    pub fn from_bytes(blob: &[u8]) -> Result<Self, Error> {
        if blob.len() != PUBLIC_KEY_LEN || &blob[..4] != PK_MAGIC {
            return Err(Error::InvalidPublicKey);
        }
        Self::from_parts(&blob[4..4 + MLKEM768_PK], &blob[4 + MLKEM768_PK..])
    }

    /// Build from the raw ML-KEM-768 and X25519 public keys.
    pub fn from_parts(mlkem: &[u8], x25519: &[u8]) -> Result<Self, Error> {
        let mlkem: [u8; MLKEM768_PK] = mlkem.try_into().map_err(|_| Error::InvalidPublicKey)?;
        let x: [u8; X25519_LEN] = x25519.try_into().map_err(|_| Error::InvalidPublicKey)?;
        let ek = EncapsulationKey::new(&Array::from(mlkem)).map_err(|_| Error::InvalidPublicKey)?;
        Ok(Self {
            ek,
            mlkem: Box::new(mlkem),
            x25519: XPublicKey::from(x),
        })
    }

    /// Raw ML-KEM-768 public key.
    pub fn mlkem(&self) -> &[u8; MLKEM768_PK] {
        &self.mlkem
    }

    /// Raw X25519 public key.
    pub fn x25519(&self) -> &[u8; X25519_LEN] {
        self.x25519.as_bytes()
    }

    /// `"RPK1" || pk_mlkem || pk_x25519` (1220 bytes).
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = Vec::with_capacity(PUBLIC_KEY_LEN);
        v.extend_from_slice(PK_MAGIC);
        v.extend_from_slice(&self.mlkem[..]);
        v.extend_from_slice(self.x25519.as_bytes());
        v
    }
}

impl PartialEq for PublicKey {
    fn eq(&self, other: &Self) -> bool {
        self.mlkem == other.mlkem && self.x25519 == other.x25519
    }
}
impl Eq for PublicKey {}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "kem::PublicKey({})",
            dna::fingerprint(&self.to_bytes(), 8).replace('\n', " ")
        )
    }
}

/// Rasen-768 private key. Zeroized on drop. Never send this to anyone; use
/// [`PrivateKey::public_key`].
pub struct PrivateKey {
    dk: DecapsulationKey,
    x25519: StaticSecret,
    pk: PublicKey,
}

impl PrivateKey {
    /// Decode `"RSK1" || mlkem_seed (64) || x25519 (32)`.
    pub fn from_bytes(blob: &[u8]) -> Result<Self, Error> {
        if blob.len() != PRIVATE_KEY_LEN || &blob[..4] != SK_MAGIC {
            return Err(Error::InvalidPrivateKey);
        }
        let mut seed = Seed::default();
        seed.copy_from_slice(&blob[4..4 + MLKEM768_SEED]);
        let mut x = Zeroizing::new([0u8; X25519_LEN]);
        x.copy_from_slice(&blob[4 + MLKEM768_SEED..]);
        let sk = Self::from_secrets(seed, *x);
        seed.zeroize();
        Ok(sk)
    }

    fn from_secrets(seed: Seed, x: [u8; 32]) -> Self {
        let dk = DecapsulationKey::from_seed(seed);
        let x25519 = StaticSecret::from(x);
        let mlkem: [u8; MLKEM768_PK] = dk.encapsulation_key().to_bytes().into();
        let pk = PublicKey {
            ek: dk.encapsulation_key().clone(),
            mlkem: Box::new(mlkem),
            x25519: XPublicKey::from(&x25519),
        };
        Self { dk, x25519, pk }
    }

    /// The matching public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.pk
    }

    /// Secret seed encoding (100 bytes), zeroized when dropped. Store it like
    /// any other private key.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(Vec::with_capacity(PRIVATE_KEY_LEN));
        v.extend_from_slice(SK_MAGIC);
        let seed = Zeroizing::new(self.dk.to_bytes());
        v.extend_from_slice(&seed[..]);
        v.extend_from_slice(self.x25519.as_bytes());
        v
    }
}

impl ZeroizeOnDrop for PrivateKey {}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("kem::PrivateKey(<secret>)")
    }
}

/// Generate a fresh key pair from the operating system RNG.
pub fn keygen() -> (PublicKey, PrivateKey) {
    let mut seed = Seed::default();
    let mut x = Zeroizing::new([0u8; 32]);
    getrandom::fill(&mut seed).expect("OS RNG failure");
    getrandom::fill(&mut x[..]).expect("OS RNG failure");
    let sk = PrivateKey::from_secrets(seed, *x);
    seed.zeroize();
    (sk.pk.clone(), sk)
}

// ---------------------------------------------------------------------------
// Ciphertext and shared secret
// ---------------------------------------------------------------------------

/// Encoded Rasen-768 ciphertext (1156 bytes).
#[derive(Clone, PartialEq, Eq)]
pub struct Ciphertext(Box<[u8; CIPHERTEXT_LEN]>);

impl Ciphertext {
    /// The wire encoding.
    pub fn as_bytes(&self) -> &[u8; CIPHERTEXT_LEN] {
        &self.0
    }
    /// The ML-KEM-768 ciphertext.
    pub fn mlkem_ct(&self) -> &[u8] {
        &self.0[4..4 + MLKEM768_CT]
    }
    /// The ephemeral X25519 public key.
    pub fn eph_pub(&self) -> &[u8] {
        &self.0[4 + MLKEM768_CT..4 + MLKEM768_CT + X25519_LEN]
    }
    /// The confirmation tag.
    pub fn tag(&self) -> &[u8] {
        &self.0[CIPHERTEXT_LEN - TAG_LEN..]
    }
}

impl fmt::Debug for Ciphertext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "kem::Ciphertext({} bytes)", CIPHERTEXT_LEN)
    }
}

/// A 32-byte shared secret, zeroized on drop. Equality is constant-time.
pub struct SharedSecret([u8; SHARED_SECRET_LEN]);

impl SharedSecret {
    #[cfg_attr(not(feature = "v2"), allow(dead_code))]
    pub(crate) fn from_bytes(b: [u8; SHARED_SECRET_LEN]) -> Self {
        Self(b)
    }

    /// The secret bytes.
    pub fn as_bytes(&self) -> &[u8; SHARED_SECRET_LEN] {
        &self.0
    }
}

impl PartialEq for SharedSecret {
    fn eq(&self, other: &Self) -> bool {
        self.0.ct_eq(&other.0).into()
    }
}
impl Eq for SharedSecret {}

impl Drop for SharedSecret {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}
impl ZeroizeOnDrop for SharedSecret {}

impl fmt::Debug for SharedSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SharedSecret(<secret>)")
    }
}

/// A transcript fingerprint for display (DNA codons of `SHA3-256(tr)`).
pub fn transcript_fingerprint(tr: &[u8; 32]) -> String {
    dna::fingerprint(tr, 8)
}

// ---------------------------------------------------------------------------
// KEM
// ---------------------------------------------------------------------------

/// Encapsulate to `pk` under `context`. Needs only the public key.
pub fn encapsulate(pk: &PublicKey, context: &[u8]) -> Result<(Ciphertext, SharedSecret), Error> {
    let (ct_mlkem, ss_mlkem) = pk.ek.encapsulate();
    let ss_mlkem = Zeroizing::new(ss_mlkem);

    let eph = EphemeralSecret::random();
    let pk_eph = XPublicKey::from(&eph);
    let ss_x = eph.diffie_hellman(&pk.x25519);
    if !ss_x.was_contributory() {
        return Err(Error::InvalidRecipientKey);
    }

    let tr = transcript(
        context,
        &pk.mlkem[..],
        pk.x25519.as_bytes(),
        &ct_mlkem,
        pk_eph.as_bytes(),
    );
    let (key, tag) = combine(&ss_mlkem[..], ss_x.as_bytes(), &tr);

    let mut out = Box::new([0u8; CIPHERTEXT_LEN]);
    out[..4].copy_from_slice(CT_MAGIC);
    out[4..4 + MLKEM768_CT].copy_from_slice(&ct_mlkem);
    out[4 + MLKEM768_CT..4 + MLKEM768_CT + X25519_LEN].copy_from_slice(pk_eph.as_bytes());
    out[CIPHERTEXT_LEN - TAG_LEN..].copy_from_slice(&tag);
    Ok((Ciphertext(out), key))
}

/// Recover the shared secret, or fail with [`DecapsulationError`].
///
/// Rejects unless `ct` is exactly 1156 bytes starting with `RSC1`, the X25519
/// result is not all-zero, and the confirmation tag matches (constant-time).
pub fn decapsulate(
    sk: &PrivateKey,
    ct: &[u8],
    context: &[u8],
) -> Result<SharedSecret, DecapsulationError> {
    if ct.len() != CIPHERTEXT_LEN || &ct[..4] != CT_MAGIC {
        return Err(DecapsulationError);
    }
    let ct_mlkem = &ct[4..4 + MLKEM768_CT];
    let eph: [u8; 32] = ct[4 + MLKEM768_CT..4 + MLKEM768_CT + X25519_LEN]
        .try_into()
        .map_err(|_| DecapsulationError)?;
    let tag_in = &ct[CIPHERTEXT_LEN - TAG_LEN..];

    let c = MlKemCiphertext::try_from(ct_mlkem).map_err(|_| DecapsulationError)?;
    let ss_mlkem = Zeroizing::new(sk.dk.decapsulate(&c));
    let ss_x = sk.x25519.diffie_hellman(&XPublicKey::from(eph));
    if !ss_x.was_contributory() {
        return Err(DecapsulationError);
    }

    let pk = &sk.pk;
    let tr = transcript(context, &pk.mlkem[..], pk.x25519.as_bytes(), ct_mlkem, &eph);
    let (key, tag) = combine(&ss_mlkem[..], ss_x.as_bytes(), &tr);
    if bool::from(tag.ct_eq(tag_in)) {
        Ok(key)
    } else {
        Err(DecapsulationError)
    }
}
