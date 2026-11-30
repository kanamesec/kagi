// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
use core::fmt;

/// Errors from decoding keys or encodings, or from the system RNG.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A public key encoding was malformed or failed validation.
    InvalidPublicKey,
    /// A private key encoding was malformed.
    InvalidPrivateKey,
    /// A ciphertext or signature encoding was malformed.
    InvalidEncoding,
    /// The recipient's X25519 key produced an all-zero shared secret.
    InvalidRecipientKey,
    /// The operating system RNG failed, or ML-DSA signing failed.
    Rng,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::InvalidPublicKey => "bad Rasen public key",
            Error::InvalidPrivateKey => "bad Rasen private key",
            Error::InvalidEncoding => "bad Rasen encoding",
            Error::InvalidRecipientKey => "invalid recipient X25519 public key",
            Error::Rng => "randomness or signing failure",
        })
    }
}

impl std::error::Error for Error {}

/// Every Rasen-768 decapsulation failure, with no further detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct DecapsulationError;

impl fmt::Display for DecapsulationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Rasen-768 decapsulation failed")
    }
}

impl std::error::Error for DecapsulationError {}
