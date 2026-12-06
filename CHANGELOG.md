# Changelog

All notable changes to Kagi are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/) with pre-release tags until 1.0.

## [Unreleased]

## [0.1.0a1] - 2026-12-06 (not published)

Kagi split out of kanamesec/rasen, where this code was the "Rasen v2"
preview (rasen PR #3). The git history before this release is Rasen's.

### Added
- Hybrid KEMs from draft-irtf-cfrg-concrete-hybrid-kems: MLKEM768-X25519
  (X-Wing, Level 3) and MLKEM1024-P384 (Level 5), using their IANA HPKE KEM IDs.
- HPKE (RFC 9180) base mode over both KEMs (HKDF-SHA256/384,
  AES-128/256-GCM, ChaCha20-Poly1305, export-only), with presets matching
  the draft-ietf-hpke-pq vectors.
- RFC 10073 composite signatures: ML-DSA-65 + Ed25519 and ML-DSA-87 + Ed448
  (the Ed448 composite is Python-only for now).
- Suite negotiation by IANA ID with a minimum NIST level.
- Python package `kagi` and Rust crate `kagi` (no cargo feature needed).
- Official vectors: X-Wing draft, HPKE-PQ (Level 3 and Level 5), LAMPS RFC 10073;
  shared framing KATs; live Rust/Python interop in both directions in CI.

### Removed (stay in kanamesec/rasen)
- Rasen-768 v1 and Rasen-Sign v1, the C harness, the KAZ cryptanalysis model,
  and their docs, vectors and benchmarks.
- The PyPI release workflow. Nothing is published until the maintainer
  decides to add one back.

### Wire format
- Typed framing magics (`R2PK`, `R2SK`, `R2SP`, `R2SS`, `R2SG`) are kept from
  the Rasen v2 preview, so existing encodings still parse.
