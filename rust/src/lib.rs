// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! # Rasen 螺旋
//!
//! An experimental two-strand ("double helix") hybrid post-quantum suite.
//! This crate is a Rust implementation of the wire formats in
//! [`docs/design.md`](https://github.com/kanamesec/rasen/blob/main/docs/design.md),
//! byte-compatible with the Python reference.
//!
//! - [`kem`]: **Rasen-768 v1**, ML-KEM-768 + X25519, SHA3-256 combiner and a
//!   key-confirmation tag.
//! - [`sign`]: **Rasen-Sign v1**, ML-DSA-65 + Ed25519 over one
//!   domain-separated message. Both must verify.
//! - `v2` (cargo feature `v2`): standard X-Wing KEM and RFC 10073
//!   composite ML-DSA-65 + Ed25519 with stable suite IDs.
//! - [`dna`]: cosmetic A/C/G/T fingerprints (display only, not a security
//!   control).
//!
//! Primitives come from RustCrypto (`ml-kem`, `ml-dsa`, `sha3`) and dalek
//! (`x25519-dalek`, `ed25519-dalek`). There is no OpenSSL dependency, no
//! `unsafe` code in this crate, and no file or network I/O: keys live only in
//! memory and private material is zeroized on drop.
//!
//! **Research code.** No proof, no audit, no side-channel evaluation. Use
//! ML-KEM (FIPS 203) and ML-DSA (FIPS 204) from a validated module for
//! anything that matters.
//!
//! ```
//! use rasen::{kem, sign};
//!
//! // KEM
//! let (pk, sk) = kem::keygen();
//! let wire_pk = pk.to_bytes();                       // 1,220 bytes, public
//! let pk = kem::PublicKey::from_bytes(&wire_pk).unwrap();
//! let (ct, ss_alice) = kem::encapsulate(&pk, b"my-protocol/v1").unwrap();
//! let ss_bob = kem::decapsulate(&sk, ct.as_bytes(), b"my-protocol/v1").unwrap();
//! assert_eq!(ss_alice.as_bytes(), ss_bob.as_bytes());
//!
//! // Signatures
//! let (pk, sk) = sign::keygen();
//! let sig = sign::sign(&sk, b"hello", b"my-protocol/v1").unwrap();
//! assert!(sign::verify(&pk, b"hello", sig.as_bytes(), b"my-protocol/v1"));
//! ```
//!
//! A public key cannot be used where a private key is needed; this is a type
//! error, not a runtime check:
//!
//! ```compile_fail
//! let (pk, _sk) = rasen::kem::keygen();
//! let (ct, _) = rasen::kem::encapsulate(&pk, b"").unwrap();
//! rasen::kem::decapsulate(&pk, ct.as_bytes(), b"");
//! ```
//!
//! ```compile_fail
//! let (pk, _sk) = rasen::sign::keygen();
//! rasen::sign::sign(&pk, b"msg", b"");
//! ```

#![forbid(unsafe_code)]
#![warn(missing_docs)]

mod common;
pub mod dna;
mod error;
pub mod kem;
pub mod sign;
#[cfg(feature = "v2")]
pub mod v2;

pub use error::{DecapsulationError, Error};
