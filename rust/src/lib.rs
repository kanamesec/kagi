// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! # Kagi 鍵
//!
//! Kaname's standards-only post-quantum hybrid library.
//!
//! No custom cryptography: every construction is published by the IETF or
//! IRTF and checked against its official test vectors. Byte-compatible with
//! the Python `kagi` package.
//!
//! - [`kem`]: hybrid KEMs from draft-irtf-cfrg-concrete-hybrid-kems:
//!   MLKEM768-X25519 (X-Wing, Level 3) and MLKEM1024-P384 (Level 5).
//! - [`hpke`]: HPKE (RFC 9180) base mode over those KEMs, with the KEM IDs
//!   from draft-ietf-hpke-pq.
//! - [`sign`]: RFC 10073 composite ML-DSA-65 + Ed25519. The Level 5
//!   composite (ML-DSA-87 + Ed448) is Python-only until the Rust Ed448 crate
//!   is stable.
//!
//! ```
//! use kagi::{hpke, kem, sign};
//!
//! let (pk, sk) = kem::keygen(kem::Kem::XWing);
//! let pk = kem::PublicKey::from_bytes(&pk.to_bytes()).unwrap();
//! let (enc, ct) = hpke::seal(&pk, b"hello", b"app/v1", b"", hpke::LEVEL3).unwrap();
//! let pt = hpke::open(&sk, &enc, &ct, b"app/v1", b"", hpke::LEVEL3).unwrap();
//! assert_eq!(pt, b"hello");
//!
//! let (pk, sk) = sign::keygen();
//! let sig = sign::sign(&sk, b"hello", b"app/v1").unwrap();
//! assert!(sign::verify(&pk, b"hello", &sig, b"app/v1"));
//! ```

//!
//! Primitives come from RustCrypto and dalek. There is no OpenSSL dependency,
//! no `unsafe` code in this crate and no file or network I/O. Private key
//! material is zeroized on drop.
//!
//! **Pre-release.** The constructions are IETF/IRTF standards, but this
//! implementation has not been audited or evaluated for side channels.

#![forbid(unsafe_code)]
#![warn(missing_docs)]
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::todo,
        clippy::unimplemented,
        clippy::dbg_macro,
        clippy::print_stdout,
        clippy::print_stderr
    )
)]

mod common;
pub mod dna;
mod error;
#[cfg(feature = "fips")]
pub mod fips;
pub mod hpke;
pub mod kem;
pub mod provider;
mod rng;
pub mod sign;

pub use error::Error;

/// Signature suite 1: RFC 10073 ML-DSA-65 + Ed25519 + SHA-512, Level 3.
pub const SIGN_SUITE_MLDSA65_ED25519: u8 = 1;
