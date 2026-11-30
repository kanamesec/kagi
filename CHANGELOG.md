# Changelog

All notable changes to Rasen are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/) with pre-release tags while
experimental. Wire-format versions (`RASEN-768/v1`, `RASEN-SIGN/v1`) are
tracked separately from package versions.

## [Unreleased]

### Added
- **Rust crate** (`rust/`, version 0.2.0-alpha.1, not yet published):
  Rasen-768 v1 and Rasen-Sign v1 on RustCrypto and dalek, no OpenSSL.
  Byte-compatible with the Python reference: passes the shared KATs and the
  C/Python combiner vectors, and a live Rust/Python interop check in both
  directions (`bench/crosscheck_rust.py`). Secrets zeroized on drop,
  `#![forbid(unsafe_code)]`, public keys cannot be passed where a private key
  is needed. Criterion benchmarks and CI on stable and MSRV 1.87.

## [0.1.0a1] - 2026-11-30

First public alpha.

### Added
- **Rasen-768 v1** hybrid KEM: ML-KEM-768 + X25519 with a SHA3-256 combiner
  over both public keys, both ciphertexts and a caller context; confirmation
  tag carried in the ciphertext; uniform rejection (`DecapsulationError`).
- **Rasen-Sign v1** dual signature: ML-DSA-65 + Ed25519 over one
  domain-separated message binding both public keys and a context.
- Byte encodings and decoders for public keys, private keys (seeds),
  ciphertexts and signatures, with strict length checks.
- In-process Python reference on `pyca/cryptography`.
- C benchmark harness and C/Python encoding cross-check.
- Known-answer test vectors (`tests/vectors/rasen_kat.json`) and 56 tests.
- Exact specification (`docs/design.md`), threat model, comparison and
  technical report.
- KAZ smooth-order case study with a runnable model (`rasen.kaz`, optional
  `kaz` extra).
- AGPL-3.0 licence, commercial licensing note, CLA, code of conduct,
  security policy, CI and release workflows.

### Notes
- Rasen evolved from an unreleased prototype named HELIX. Labels and
  encodings are not compatible with it.

[Unreleased]: https://github.com/kanamesec/rasen/compare/v0.1.0a1...HEAD
[0.1.0a1]: https://github.com/kanamesec/rasen/releases/tag/v0.1.0a1
