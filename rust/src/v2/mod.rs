// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Rasen v2 profiles (cargo feature `v2`).
//!
//! Standard hybrids with stable suite IDs, byte-compatible with the Python
//! `rasen.v2` package:
//!
//! - [`xwing`]: X-Wing (ML-KEM-768 + X25519), byte-exact with
//!   draft-connolly-cfrg-xwing-kem and checked against its official vectors.
//! - [`kem`]: Rasen v2 KEM, suite 1 (`XWING-768`): X-Wing plus Rasen's
//!   context binding and confirmation tag.
//! - [`sign`]: RFC 10073 composite ML-DSA-65 + Ed25519 (suite 1), checked
//!   against the LAMPS WG vectors.
//!
//! The Level 5 suites (`XWING-1024-X448`, `MLDSA87-Ed448-SHAKE256`) are in
//! the Python reference only for now: the Rust X448/Ed448 crates are still
//! pre-releases.
//!
//! ```
//! use rasen::v2::{kem, sign};
//!
//! let (pk, sk) = kem::keygen();
//! let pk = kem::PublicKey::from_bytes(&pk.to_bytes()).unwrap();
//! let (ct, ss) = kem::encapsulate(&pk, b"app/v1").unwrap();
//! assert_eq!(kem::decapsulate(&sk, &ct, b"app/v1").unwrap(), ss);
//!
//! let (pk, sk) = sign::keygen();
//! let sig = sign::sign(&sk, b"hello", b"app/v1").unwrap();
//! assert!(sign::verify(&pk, b"hello", &sig, b"app/v1"));
//! ```

pub mod kem;
pub mod sign;
pub mod xwing;

/// KEM suite 1: X-Wing (ML-KEM-768 + X25519), NIST Level 3.
pub const KEM_SUITE_XWING768: u8 = 1;
/// Signature suite 1: RFC 10073 ML-DSA-65 + Ed25519 + SHA-512, Level 3.
pub const SIGN_SUITE_MLDSA65_ED25519: u8 = 1;
