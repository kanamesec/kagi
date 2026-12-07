// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! HMAC_DRBG with SHA-512, NIST SP 800-90A Rev. 1, section 10.1.2.
//!
//! Kagi uses this internally for all randomness under the `fips` feature;
//! it is public so it can be tested against NIST vectors.
//!
//! Security strength 256 bits, no derivation function (HMAC_DRBG has
//! none), prediction resistance on request. Tested against the ACVP
//! `hmacDRBG` vectors in the start-up self-test and in `rust/acvp`.

use hmac::{Hmac, KeyInit, Mac};
use sha2::Sha512;
use zeroize::{Zeroize, ZeroizeOnDrop};

const OUTLEN: usize = 64;
/// SP 800-90A Table 2: at most 2^19 bits per request.
pub const MAX_REQUEST: usize = 1 << 16;
/// Reseed after this many generate calls (SP 800-90A allows up to 2^48).
pub const RESEED_INTERVAL: u64 = 1 << 20;
/// Minimum entropy input: the 256-bit security strength.
pub const MIN_ENTROPY: usize = 32;

/// The DRBG's internal state. Zeroized on drop.
pub struct HmacDrbg {
    k: [u8; OUTLEN],
    v: [u8; OUTLEN],
    reseed_counter: u64,
}

/// Why a DRBG call was refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DrbgError {
    /// Entropy input shorter than the security strength.
    InsufficientEntropy,
    /// More than [`MAX_REQUEST`] bytes in one generate call.
    RequestTooLarge,
    /// The reseed interval has been reached; reseed before generating.
    ReseedRequired,
    /// HMAC could not be keyed. Never expected; treated as a self-test
    /// failure.
    Internal,
}

fn hmac(key: &[u8], parts: &[&[u8]]) -> Result<[u8; OUTLEN], DrbgError> {
    // HMAC accepts keys of any length; an error here means a broken build.
    let mut m = <Hmac<Sha512> as KeyInit>::new_from_slice(key).map_err(|_| DrbgError::Internal)?;
    for p in parts {
        Mac::update(&mut m, p);
    }
    let mut out = [0u8; OUTLEN];
    out.copy_from_slice(&m.finalize().into_bytes());
    Ok(out)
}

impl Drop for HmacDrbg {
    fn drop(&mut self) {
        self.k.zeroize();
        self.v.zeroize();
        self.reseed_counter.zeroize();
    }
}

impl ZeroizeOnDrop for HmacDrbg {}

impl HmacDrbg {
    fn update(&mut self, provided: &[&[u8]]) -> Result<(), DrbgError> {
        let mut data = zeroize::Zeroizing::new(provided.concat());
        self.k = hmac(&self.k, &[&self.v, &[0x00], &data])?;
        self.v = hmac(&self.k, &[&self.v])?;
        if !data.is_empty() {
            self.k = hmac(&self.k, &[&self.v, &[0x01], &data])?;
            self.v = hmac(&self.k, &[&self.v])?;
        }
        data.zeroize();
        Ok(())
    }

    /// HMAC_DRBG_Instantiate_algorithm (section 10.1.2.3).
    pub fn instantiate(entropy: &[u8], nonce: &[u8], pers: &[u8]) -> Result<Self, DrbgError> {
        if entropy.len() < MIN_ENTROPY {
            return Err(DrbgError::InsufficientEntropy);
        }
        let mut d = HmacDrbg {
            k: [0x00; OUTLEN],
            v: [0x01; OUTLEN],
            reseed_counter: 1,
        };
        d.update(&[entropy, nonce, pers])?;
        Ok(d)
    }

    /// HMAC_DRBG_Reseed_algorithm (section 10.1.2.4).
    pub fn reseed(&mut self, entropy: &[u8], additional: &[u8]) -> Result<(), DrbgError> {
        if entropy.len() < MIN_ENTROPY {
            return Err(DrbgError::InsufficientEntropy);
        }
        self.update(&[entropy, additional])?;
        self.reseed_counter = 1;
        Ok(())
    }

    /// HMAC_DRBG_Generate_algorithm (section 10.1.2.5).
    pub fn generate(&mut self, out: &mut [u8], additional: &[u8]) -> Result<(), DrbgError> {
        if out.len() > MAX_REQUEST {
            return Err(DrbgError::RequestTooLarge);
        }
        if self.reseed_counter > RESEED_INTERVAL {
            return Err(DrbgError::ReseedRequired);
        }
        if !additional.is_empty() {
            self.update(&[additional])?;
        }
        for chunk in out.chunks_mut(OUTLEN) {
            self.v = hmac(&self.k, &[&self.v])?;
            chunk.copy_from_slice(&self.v[..chunk.len()]);
        }
        self.update(&[additional])?;
        self.reseed_counter += 1;
        Ok(())
    }

    /// Whether the next generate call needs a reseed first.
    pub fn needs_reseed(&self) -> bool {
        self.reseed_counter > RESEED_INTERVAL
    }
}
