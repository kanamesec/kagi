// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! The single source of randomness for every Kagi operation.
//!
//! Without the `fips` feature this is the operating system RNG. With it,
//! it is the SP 800-90A HMAC_DRBG in [`crate::fips`], seeded from the OS.

use crate::Error;

/// Fill `buf` with random bytes.
#[cfg(not(feature = "fips"))]
pub(crate) fn fill(buf: &mut [u8]) -> Result<(), Error> {
    getrandom::fill(buf).map_err(|_| Error::Rng)
}

/// Fill `buf` with random bytes from the approved DRBG.
#[cfg(feature = "fips")]
pub(crate) fn fill(buf: &mut [u8]) -> Result<(), Error> {
    crate::fips::drbg_fill(buf)
}

/// [`fill`] as a `rand_core` RNG, for ML-DSA's hedged signing.
pub(crate) struct KagiRng;

impl ml_dsa::signature::rand_core::TryRng for KagiRng {
    type Error = Error;
    fn try_next_u32(&mut self) -> Result<u32, Error> {
        let mut b = [0u8; 4];
        fill(&mut b)?;
        Ok(u32::from_le_bytes(b))
    }
    fn try_next_u64(&mut self) -> Result<u64, Error> {
        let mut b = [0u8; 8];
        fill(&mut b)?;
        Ok(u64::from_le_bytes(b))
    }
    fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Error> {
        fill(dst)
    }
}

impl ml_dsa::signature::rand_core::TryCryptoRng for KagiRng {}

/// Service gate: with `fips`, runs the start-up self-tests once and refuses
/// service in the error state. Without it, does nothing.
#[inline(always)]
pub(crate) fn ensure() -> Result<(), Error> {
    #[cfg(feature = "fips")]
    {
        crate::fips::ensure()
    }
    #[cfg(not(feature = "fips"))]
    {
        Ok(())
    }
}

/// Set the approved-service indicator (`fips` only).
#[inline(always)]
pub(crate) fn indicate(_approved: bool) {
    #[cfg(feature = "fips")]
    crate::fips::indicate(_approved);
}
