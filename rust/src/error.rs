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
    /// A requested output length or input length is out of range.
    InvalidLength,
    /// A freshly made signature failed its own verification, so it was
    /// withheld. Treat this as a hardware fault or an attack in progress.
    FaultDetected,
    /// A FIPS self-test or pairwise consistency test failed, so the module
    /// is in its error state and refuses service (`fips` feature only).
    SelfTestFailed,
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Error::InvalidPublicKey => "bad Kagi public key",
            Error::InvalidPrivateKey => "bad Kagi private key",
            Error::InvalidEncoding => "bad Kagi encoding",
            Error::InvalidRecipientKey => "invalid recipient X25519 public key",
            Error::Rng => "randomness or signing failure",
            Error::InvalidLength => "length out of range",
            Error::FaultDetected => "fault detected: signature withheld",
            Error::SelfTestFailed => "self-test failed: cryptographic module in error state",
        })
    }
}

impl std::error::Error for Error {}
