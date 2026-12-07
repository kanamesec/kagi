// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Standard hybrid KEMs (draft-irtf-cfrg-concrete-hybrid-kems, CG framework).
//!
//! ```text
//! seed_full         = SHAKE256(seed, 64 + Nseed_T)        seed: 32 B, the private key
//! (dk_PQ, ek_PQ)    = ML-KEM.KeyGen_internal(seed_full[0..32], seed_full[32..64])
//! dk_T              = RandomScalar(seed_full[64..]);  ek_T = g^dk_T
//! ek = ek_PQ || ek_T          ct = ct_PQ || g^eph
//! ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || Label)
//! ```
//!
//! | KEM | HPKE ID | Group | Level | ek | ct |
//! |---|---|---|---|---|---|
//! | MLKEM768-X25519 (X-Wing) | `0x647a` | X25519 | 3 | 1216 | 1120 |
//! | MLKEM1024-P384 | `0x0051` | P-384 (uncompressed SEC1) | 5 | 1665 | 1665 |
//!
//! An all-zero X25519 output (low-order point) is rejected; honest inputs
//! never produce it. Typed keys are framed `"R2PK" / "R2SK" || u16(kem_id) ||
//! raw`, byte-compatible with Python `kagi.kem`.

use core::fmt;

use ml_kem::{
    Decapsulate, KeyExport, MlKem768, MlKem1024, Seed, array::Array, kem::Ciphertext as KemCt,
};
use p384::elliptic_curve::sec1::ToSec1Point;
use p384::{FieldBytes, PublicKey as P384Public, SecretKey as P384Secret};
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use x25519_dalek::{PublicKey as XPublic, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::{Error, dna};

/// HPKE KEM ID of MLKEM768-X25519 (X-Wing).
pub const XWING: u16 = 0x647a;
/// HPKE KEM ID of MLKEM1024-P384.
pub const MLKEM1024_P384: u16 = 0x0051;
/// Private key (seed) length for both KEMs.
pub const SEED_LEN: usize = 32;
/// Public key magic.
pub const PK_MAGIC: &[u8; 4] = b"R2PK";
/// Private key magic.
pub const SK_MAGIC: &[u8; 4] = b"R2SK";

const XWING_LABEL: &[u8] = b"\\.//^\\";
const P384_LABEL: &[u8] = b"MLKEM1024-P384";

/// A supported hybrid KEM.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Kem {
    /// MLKEM768-X25519 (X-Wing), NIST Level 3.
    XWing,
    /// MLKEM1024-P384, NIST Level 5.
    MlKem1024P384,
}

impl Kem {
    /// Whether this KEM counts as an approved service for the FIPS
    /// indicator: MLKEM1024-P384 (both components approved). X-Wing is
    /// reported as not approved because X25519 is not an approved
    /// algorithm; a testing laboratory may decide otherwise.
    pub fn is_approved(self) -> bool {
        self == Kem::MlKem1024P384
    }

    /// Look up by HPKE KEM ID.
    pub fn from_id(id: u16) -> Option<Self> {
        match id {
            XWING => Some(Kem::XWing),
            MLKEM1024_P384 => Some(Kem::MlKem1024P384),
            _ => None,
        }
    }
    /// HPKE KEM ID.
    pub fn id(self) -> u16 {
        match self {
            Kem::XWing => XWING,
            Kem::MlKem1024P384 => MLKEM1024_P384,
        }
    }
    /// NIST security category.
    pub fn nist_level(self) -> u8 {
        match self {
            Kem::XWing => 3,
            Kem::MlKem1024P384 => 5,
        }
    }
    fn label(self) -> &'static [u8] {
        match self {
            Kem::XWing => XWING_LABEL,
            Kem::MlKem1024P384 => P384_LABEL,
        }
    }
    pub(crate) fn pq_lens(self) -> (usize, usize) {
        match self {
            Kem::XWing => (1184, 1088),
            Kem::MlKem1024P384 => (1568, 1568),
        }
    }
    fn t_len(self) -> usize {
        match self {
            Kem::XWing => 32,
            Kem::MlKem1024P384 => 97,
        }
    }
    /// Encapsulation key length (`Nek`).
    pub fn public_key_len(self) -> usize {
        self.pq_lens().0 + self.t_len()
    }
    /// Ciphertext length (`Nct`, HPKE `Nenc`).
    pub fn ciphertext_len(self) -> usize {
        self.pq_lens().1 + self.t_len()
    }
}

pub(crate) fn combiner(
    kem: Kem,
    ss_pq: &[u8],
    ss_t: &[u8],
    ct_t: &[u8],
    ek_t: &[u8],
) -> Zeroizing<[u8; 32]> {
    let mut d = Sha3_256::new();
    for part in [ss_pq, ss_t, ct_t, ek_t, kem.label()] {
        Digest::update(&mut d, part);
    }
    Zeroizing::new(d.finalize().into())
}

fn p384_element(pk: &P384Public) -> Vec<u8> {
    pk.as_affine().to_sec1_point(false).as_bytes().to_vec()
}

fn p384_parse(b: &[u8]) -> Result<P384Public, Error> {
    if b.len() != 97 || b[0] != 4 {
        return Err(Error::InvalidEncoding);
    }
    P384Public::from_sec1_bytes(b).map_err(|_| Error::InvalidEncoding)
}

fn p384_dh(sk: &P384Secret, pk: &P384Public) -> Zeroizing<Vec<u8>> {
    let ss = p384::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine());
    Zeroizing::new(ss.raw_secret_bytes().to_vec())
}

enum Inner {
    XWing(Box<ml_kem::DecapsulationKey<MlKem768>>, StaticSecret),
    P384(Box<ml_kem::DecapsulationKey<MlKem1024>>, P384Secret),
}

/// An expanded hybrid decapsulation key. Zeroized on drop.
pub struct SecretKey {
    kem: Kem,
    seed: Zeroizing<[u8; SEED_LEN]>,
    inner: Inner,
    ek: Vec<u8>,
}

impl SecretKey {
    /// Expand a 32-byte seed. Fails only if P-384 rejection sampling fails
    /// (probability < 2^-192).
    pub fn from_seed(kem: Kem, seed: &[u8; SEED_LEN]) -> Result<Self, Error> {
        crate::rng::ensure()?;
        let mut h = Shake256::default();
        h.update(seed);
        let mut full = Zeroizing::new(vec![0u8; 64 + if kem == Kem::XWing { 32 } else { 48 }]);
        h.finalize_xof().read(&mut full[..]);
        let mut s = Seed::default();
        s.copy_from_slice(&full[..64]);
        let (inner, ek) = match kem {
            Kem::XWing => {
                let dk = ml_kem::DecapsulationKey::<MlKem768>::from_seed(s);
                let mut xb = Zeroizing::new([0u8; 32]);
                xb.copy_from_slice(&full[64..]);
                let x = StaticSecret::from(*xb);
                let mut ek = dk.encapsulation_key().to_bytes().to_vec();
                ek.extend_from_slice(XPublic::from(&x).as_bytes());
                (Inner::XWing(Box::new(dk), x), ek)
            }
            Kem::MlKem1024P384 => {
                let dk = ml_kem::DecapsulationKey::<MlKem1024>::from_seed(s);
                let fb = FieldBytes::try_from(&full[64..]).map_err(|_| Error::InvalidPrivateKey)?;
                let t = P384Secret::from_bytes(&fb).map_err(|_| Error::InvalidPrivateKey)?;
                let mut ek = dk.encapsulation_key().to_bytes().to_vec();
                ek.extend_from_slice(&p384_element(&t.public_key()));
                (Inner::P384(Box::new(dk), t), ek)
            }
        };
        s.zeroize();
        Ok(Self {
            kem,
            seed: Zeroizing::new(*seed),
            inner,
            ek,
        })
    }

    /// Which KEM this key is for.
    pub fn kem(&self) -> Kem {
        self.kem
    }

    /// The raw encapsulation key `ek_PQ || ek_T`.
    pub fn public_key(&self) -> &[u8] {
        &self.ek
    }

    /// The seed (the serialized private key).
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// Decapsulate a raw ciphertext.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
        crate::rng::ensure()?;
        let kem = self.kem;
        crate::rng::indicate(kem.is_approved());
        if ct.len() != kem.ciphertext_len() {
            return Err(Error::InvalidEncoding);
        }
        let (npk, nct) = kem.pq_lens();
        let (ct_pq, ct_t) = ct.split_at(nct);
        let ss_pq = self.decapsulate_pq(ct_pq)?;
        let ss_t = self.agree_t(ct_t)?;
        Ok(combiner(kem, &ss_pq[..], &ss_t, ct_t, &self.ek[npk..]))
    }

    /// The ML-KEM half alone: `ML-KEM.Decaps(dk_PQ, ct_PQ)`.
    pub(crate) fn decapsulate_pq(&self, ct_pq: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
        let mut out = Zeroizing::new([0u8; 32]);
        match &self.inner {
            Inner::XWing(dk, _) => {
                let c = KemCt::<MlKem768>::try_from(ct_pq).map_err(|_| Error::InvalidEncoding)?;
                out.copy_from_slice(&Zeroizing::new(dk.decapsulate(&c))[..]);
            }
            Inner::P384(dk, _) => {
                let c = KemCt::<MlKem1024>::try_from(ct_pq).map_err(|_| Error::InvalidEncoding)?;
                out.copy_from_slice(&Zeroizing::new(dk.decapsulate(&c))[..]);
            }
        }
        Ok(out)
    }

    /// The classical half alone: X25519 (rejecting low-order points) or the
    /// P-384 ECDH x-coordinate.
    pub(crate) fn agree_t(&self, ct_t: &[u8]) -> Result<Zeroizing<Vec<u8>>, Error> {
        match &self.inner {
            Inner::XWing(_, x) => {
                let e: [u8; 32] = ct_t.try_into().map_err(|_| Error::InvalidEncoding)?;
                let ss_t = x.diffie_hellman(&XPublic::from(e));
                if !ss_t.was_contributory() {
                    return Err(Error::InvalidEncoding);
                }
                Ok(Zeroizing::new(ss_t.as_bytes().to_vec()))
            }
            Inner::P384(_, t) => Ok(p384_dh(t, &p384_parse(ct_t)?)),
        }
    }
}

impl ZeroizeOnDrop for SecretKey {}

/// The 32-byte message `m` of FIPS 203 `ML-KEM.Encaps`, drawn from Kagi's
/// RNG (the approved DRBG under `fips`) and passed to `Encaps_internal`.
fn random_m() -> Result<Zeroizing<Array<u8, ml_kem::array::sizes::U32>>, Error> {
    let mut m = Zeroizing::new(Array::default());
    crate::rng::fill(&mut m[..])?;
    Ok(m)
}

/// Encapsulate to a raw encapsulation key. Returns `(ss, ct)`.
pub fn encapsulate_raw(kem: Kem, ek: &[u8]) -> Result<(Zeroizing<[u8; 32]>, Vec<u8>), Error> {
    crate::rng::ensure()?;
    crate::rng::indicate(kem.is_approved());
    if ek.len() != kem.public_key_len() {
        return Err(Error::InvalidPublicKey);
    }
    let (npk, _) = kem.pq_lens();
    let (ek_pq, ek_t) = ek.split_at(npk);
    match kem {
        Kem::XWing => {
            let a: [u8; 1184] = ek_pq.try_into().map_err(|_| Error::InvalidPublicKey)?;
            let pq = ml_kem::EncapsulationKey::<MlKem768>::new(&Array::from(a))
                .map_err(|_| Error::InvalidPublicKey)?;
            let pk_t: [u8; 32] = ek_t.try_into().map_err(|_| Error::InvalidPublicKey)?;
            let mut eb = Zeroizing::new([0u8; 32]);
            crate::rng::fill(&mut eb[..])?;
            let eph = StaticSecret::from(*eb); // zeroized on drop
            let ct_t = XPublic::from(&eph);
            let ss_t = eph.diffie_hellman(&XPublic::from(pk_t));
            if !ss_t.was_contributory() {
                return Err(Error::InvalidRecipientKey);
            }
            let (ct_pq, ss_pq) = pq.encapsulate_deterministic(&*random_m()?);
            let ss_pq = Zeroizing::new(ss_pq);
            let mut ct = ct_pq.to_vec();
            ct.extend_from_slice(ct_t.as_bytes());
            Ok((
                combiner(kem, &ss_pq[..], ss_t.as_bytes(), ct_t.as_bytes(), ek_t),
                ct,
            ))
        }
        Kem::MlKem1024P384 => {
            let a: [u8; 1568] = ek_pq.try_into().map_err(|_| Error::InvalidPublicKey)?;
            let pq = ml_kem::EncapsulationKey::<MlKem1024>::new(&Array::from(a))
                .map_err(|_| Error::InvalidPublicKey)?;
            let pk_t = p384_parse(ek_t).map_err(|_| Error::InvalidPublicKey)?;
            let mut eph = None;
            for _ in 0..8 {
                let mut b = Zeroizing::new(FieldBytes::default());
                crate::rng::fill(&mut b[..])?;
                if let Ok(k) = P384Secret::from_bytes(&b) {
                    eph = Some(k);
                    break;
                }
            }
            let eph = eph.ok_or(Error::Rng)?;
            let ct_t = p384_element(&eph.public_key());
            let ss_t = p384_dh(&eph, &pk_t);
            let (ct_pq, ss_pq) = pq.encapsulate_deterministic(&*random_m()?);
            let ss_pq = Zeroizing::new(ss_pq);
            let mut ct = ct_pq.to_vec();
            ct.extend_from_slice(&ct_t);
            Ok((combiner(kem, &ss_pq[..], &ss_t, &ct_t, ek_t), ct))
        }
    }
}

// ---------------------------------------------------------------------------
// Typed keys
// ---------------------------------------------------------------------------

fn unframe<'a>(blob: &'a [u8], magic: &[u8; 4]) -> Option<(Kem, &'a [u8])> {
    if blob.len() < 6 || &blob[..4] != magic {
        return None;
    }
    Some((
        Kem::from_id(u16::from_be_bytes([blob[4], blob[5]]))?,
        &blob[6..],
    ))
}

/// A hybrid encapsulation key, validated on decode.
#[derive(Clone, PartialEq, Eq)]
pub struct PublicKey {
    kem: Kem,
    raw: Vec<u8>,
}

impl PublicKey {
    /// Validate a raw encapsulation key.
    pub fn from_raw(kem: Kem, raw: &[u8]) -> Result<Self, Error> {
        if raw.len() != kem.public_key_len() {
            return Err(Error::InvalidPublicKey);
        }
        let (npk, _) = kem.pq_lens();
        match kem {
            Kem::XWing => {
                let a: [u8; 1184] = raw[..npk].try_into().map_err(|_| Error::InvalidPublicKey)?;
                ml_kem::EncapsulationKey::<MlKem768>::new(&Array::from(a))
                    .map_err(|_| Error::InvalidPublicKey)?;
            }
            Kem::MlKem1024P384 => {
                let a: [u8; 1568] = raw[..npk].try_into().map_err(|_| Error::InvalidPublicKey)?;
                ml_kem::EncapsulationKey::<MlKem1024>::new(&Array::from(a))
                    .map_err(|_| Error::InvalidPublicKey)?;
                p384_parse(&raw[npk..]).map_err(|_| Error::InvalidPublicKey)?;
            }
        }
        Ok(Self {
            kem,
            raw: raw.to_vec(),
        })
    }

    /// Decode `"R2PK" || u16(kem_id) || raw`.
    pub fn from_bytes(blob: &[u8]) -> Result<Self, Error> {
        let (kem, raw) = unframe(blob, PK_MAGIC).ok_or(Error::InvalidPublicKey)?;
        Self::from_raw(kem, raw)
    }

    /// Which KEM this key is for.
    pub fn kem(&self) -> Kem {
        self.kem
    }

    /// The raw encapsulation key.
    pub fn raw(&self) -> &[u8] {
        &self.raw
    }

    /// Wire encoding.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut v = PK_MAGIC.to_vec();
        v.extend_from_slice(&self.kem.id().to_be_bytes());
        v.extend_from_slice(&self.raw);
        v
    }
}

impl fmt::Debug for PublicKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "kagi::kem::PublicKey({:?}, {})",
            self.kem,
            dna::fingerprint(&self.to_bytes(), 8).replace('\n', " ")
        )
    }
}

/// A hybrid decapsulation key. Zeroized on drop.
pub struct PrivateKey {
    pub(crate) sk: SecretKey,
    pk: PublicKey,
}

impl PrivateKey {
    /// Build from a 32-byte seed.
    pub fn from_seed(kem: Kem, seed: &[u8; SEED_LEN]) -> Result<Self, Error> {
        let sk = SecretKey::from_seed(kem, seed)?;
        let pk = PublicKey {
            kem,
            raw: sk.ek.clone(),
        };
        Ok(Self { sk, pk })
    }

    /// Decode `"R2SK" || u16(kem_id) || seed`.
    pub fn from_bytes(blob: &[u8]) -> Result<Self, Error> {
        let (kem, raw) = unframe(blob, SK_MAGIC).ok_or(Error::InvalidPrivateKey)?;
        let seed: Zeroizing<[u8; SEED_LEN]> =
            Zeroizing::new(raw.try_into().map_err(|_| Error::InvalidPrivateKey)?);
        Self::from_seed(kem, &seed)
    }

    /// The matching public key.
    pub fn public_key(&self) -> &PublicKey {
        &self.pk
    }

    /// Which KEM this key is for.
    pub fn kem(&self) -> Kem {
        self.pk.kem
    }

    /// Secret wire encoding, zeroized on drop.
    pub fn to_bytes(&self) -> Zeroizing<Vec<u8>> {
        let mut v = Zeroizing::new(SK_MAGIC.to_vec());
        v.extend_from_slice(&self.kem().id().to_be_bytes());
        v.extend_from_slice(self.sk.seed());
        v
    }
}

impl fmt::Debug for PrivateKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "kagi::kem::PrivateKey({:?}, <secret>)", self.kem())
    }
}

/// Generate a key pair from the OS RNG.
///
/// # Panics
///
/// If the operating system RNG fails. Use [`try_keygen`] to handle that as
/// an error instead.
#[allow(clippy::expect_used)]
pub fn keygen(kem: Kem) -> (PublicKey, PrivateKey) {
    try_keygen(kem).expect("OS RNG failure")
}

/// FIPS 140-3 pairwise consistency test: encapsulate to the new public key
/// and check that the private key decapsulates to the same secret.
#[cfg(feature = "fips")]
fn pairwise_consistency(sk: &PrivateKey) -> Result<(), Error> {
    let (ss, ct) = encapsulate_raw(sk.kem(), sk.pk.raw())?;
    let ss2 = sk.sk.decapsulate(&ct)?;
    if bool::from(subtle::ConstantTimeEq::ct_eq(&ss[..], &ss2[..])) {
        Ok(())
    } else {
        Err(crate::fips::pct_failed())
    }
}

/// Generate a key pair from the OS RNG, returning [`Error::Rng`] if the RNG
/// fails.
pub fn try_keygen(kem: Kem) -> Result<(PublicKey, PrivateKey), Error> {
    // P-384 rejection sampling fails with probability < 2^-192 per seed, so
    // more than a few attempts means something is wrong with the RNG.
    for _ in 0..8 {
        let mut seed = Zeroizing::new([0u8; SEED_LEN]);
        crate::rng::fill(&mut seed[..])?;
        if let Ok(sk) = PrivateKey::from_seed(kem, &seed) {
            #[cfg(feature = "fips")]
            pairwise_consistency(&sk)?;
            crate::rng::indicate(kem.is_approved());
            return Ok((sk.pk.clone(), sk));
        }
    }
    Err(Error::Rng)
}
