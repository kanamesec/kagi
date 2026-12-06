// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! X-Wing KEM (ML-KEM-768 + X25519), draft-connolly-cfrg-xwing-kem.
//!
//! ```text
//! expanded     = SHAKE256(seed, 96)
//! (pk_M, sk_M) = ML-KEM-768.KeyGen_internal(expanded[0..32], expanded[32..64])
//! sk_X         = expanded[64..96]; pk_X = X25519(sk_X, 9)
//! pk = pk_M || pk_X (1216 B)     ct = ct_M || ct_X (1120 B)
//! ss = SHA3-256(ss_M || ss_X || ct_X || pk_X || "\./" "/^\")
//! ```
//!
//! One deliberate difference from the draft: an all-zero X25519 output (a
//! low-order point from a malicious peer) is rejected. Honest inputs never
//! produce it.

use ml_kem::{
    Decapsulate, Encapsulate, KeyExport, Seed,
    array::Array,
    ml_kem_768::{Ciphertext as MlKemCiphertext, DecapsulationKey, EncapsulationKey},
};
use sha3::{Digest, Sha3_256};
use shake::{ExtendableOutput, Shake256, Update, XofReader};
use x25519_dalek::{EphemeralSecret, PublicKey as XPublicKey, StaticSecret};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use crate::Error;

/// `XWingLabel` = ASCII `\./` `/^\`.
pub const LABEL: [u8; 6] = [0x5c, 0x2e, 0x2f, 0x2f, 0x5e, 0x5c];
/// Private key (seed) length.
pub const SEED_LEN: usize = 32;
/// Public key length.
pub const PUBLIC_KEY_LEN: usize = 1216;
/// Ciphertext length.
pub const CIPHERTEXT_LEN: usize = 1120;
const PK_M: usize = 1184;
const CT_M: usize = 1088;

/// `SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)`.
pub fn combiner(ss_m: &[u8], ss_x: &[u8], ct_x: &[u8], pk_x: &[u8]) -> Zeroizing<[u8; 32]> {
    let mut d = Sha3_256::new();
    Digest::update(&mut d, ss_m);
    Digest::update(&mut d, ss_x);
    Digest::update(&mut d, ct_x);
    Digest::update(&mut d, pk_x);
    Digest::update(&mut d, LABEL);
    Zeroizing::new(d.finalize().into())
}

/// Expanded X-Wing decapsulation key. Zeroized on drop.
pub struct SecretKey {
    seed: Zeroizing<[u8; SEED_LEN]>,
    dk: DecapsulationKey,
    x: StaticSecret,
    pk: [u8; PUBLIC_KEY_LEN],
}

impl SecretKey {
    /// Expand a 32-byte seed.
    pub fn from_seed(seed: &[u8; SEED_LEN]) -> Self {
        let mut h = Shake256::default();
        h.update(seed);
        let mut ex = Zeroizing::new([0u8; 96]);
        h.finalize_xof().read(&mut ex[..]);
        let mut s = Seed::default();
        s.copy_from_slice(&ex[..64]);
        let dk = DecapsulationKey::from_seed(s);
        s.zeroize();
        let mut xb = Zeroizing::new([0u8; 32]);
        xb.copy_from_slice(&ex[64..]);
        let x = StaticSecret::from(*xb);
        let mut pk = [0u8; PUBLIC_KEY_LEN];
        pk[..PK_M].copy_from_slice(&dk.encapsulation_key().to_bytes());
        pk[PK_M..].copy_from_slice(XPublicKey::from(&x).as_bytes());
        Self {
            seed: Zeroizing::new(*seed),
            dk,
            x,
            pk,
        }
    }

    /// The seed (the serialized private key).
    pub fn seed(&self) -> &[u8; SEED_LEN] {
        &self.seed
    }

    /// The raw public key `pk_M || pk_X`.
    pub fn public_key(&self) -> &[u8; PUBLIC_KEY_LEN] {
        &self.pk
    }

    /// Decapsulate a 1120-byte ciphertext.
    pub fn decapsulate(&self, ct: &[u8]) -> Result<Zeroizing<[u8; 32]>, Error> {
        if ct.len() != CIPHERTEXT_LEN {
            return Err(Error::InvalidEncoding);
        }
        let c = MlKemCiphertext::try_from(&ct[..CT_M]).map_err(|_| Error::InvalidEncoding)?;
        let ss_m = Zeroizing::new(self.dk.decapsulate(&c));
        let ct_x: [u8; 32] = ct[CT_M..].try_into().map_err(|_| Error::InvalidEncoding)?;
        let ss_x = self.x.diffie_hellman(&XPublicKey::from(ct_x));
        if !ss_x.was_contributory() {
            return Err(Error::InvalidEncoding);
        }
        Ok(combiner(
            &ss_m[..],
            ss_x.as_bytes(),
            &ct_x,
            &self.pk[PK_M..],
        ))
    }
}

impl ZeroizeOnDrop for SecretKey {}

/// Generate `(public key, secret key)` from the OS RNG.
pub fn keygen() -> ([u8; PUBLIC_KEY_LEN], SecretKey) {
    let mut seed = Zeroizing::new([0u8; SEED_LEN]);
    getrandom::fill(&mut seed[..]).expect("OS RNG failure");
    let sk = SecretKey::from_seed(&seed);
    (sk.pk, sk)
}

/// Encapsulate to a raw 1216-byte X-Wing public key. Returns `(ss, ct)`.
pub fn encapsulate(pk: &[u8]) -> Result<(Zeroizing<[u8; 32]>, [u8; CIPHERTEXT_LEN]), Error> {
    if pk.len() != PUBLIC_KEY_LEN {
        return Err(Error::InvalidPublicKey);
    }
    let pkm: [u8; PK_M] = pk[..PK_M].try_into().map_err(|_| Error::InvalidPublicKey)?;
    let ek = EncapsulationKey::new(&Array::from(pkm)).map_err(|_| Error::InvalidPublicKey)?;
    let pk_x: [u8; 32] = pk[PK_M..].try_into().map_err(|_| Error::InvalidPublicKey)?;
    let eph = EphemeralSecret::random();
    let ct_x = XPublicKey::from(&eph);
    let ss_x = eph.diffie_hellman(&XPublicKey::from(pk_x));
    if !ss_x.was_contributory() {
        return Err(Error::InvalidRecipientKey);
    }
    let (ct_m, ss_m) = ek.encapsulate();
    let ss_m = Zeroizing::new(ss_m);
    let mut ct = [0u8; CIPHERTEXT_LEN];
    ct[..CT_M].copy_from_slice(&ct_m);
    ct[CT_M..].copy_from_slice(ct_x.as_bytes());
    Ok((
        combiner(&ss_m[..], ss_x.as_bytes(), ct_x.as_bytes(), &pk_x),
        ct,
    ))
}
