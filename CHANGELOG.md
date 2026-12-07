# Changelog

All notable changes to Kagi are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses
[Semantic Versioning](https://semver.org/) with pre-release tags until 1.0.

## [Unreleased]

### FIPS readiness
- `rust/acvp`: runs NIST ACVP and Wycheproof vectors against the exact
  crypto crates Kagi links (ML-KEM, ML-DSA, AES-GCM, SHA-2/3, SHAKE, HMAC,
  HKDF, Ed25519, X25519, P-384). 4,703 passed, 0 failed. Pinned vector
  download script and a CI job. `docs/acvp.md`. Not CAVP validation.
- `fips` cargo feature: start-up self-tests with expected values from
  NIST ACVP, Wycheproof and RFC 8032; pairwise consistency tests on every
  key generation; a module error state (`Error::SelfTestFailed`); an
  SP 800-90A HMAC_DRBG (SHA-512) for all randomness; and an
  approved-service indicator (`fips::last_service_approved`). Not a
  validated module.
- All randomness now goes through one internal source. ML-KEM
  encapsulation draws `m` explicitly and X25519 ephemeral keys come from
  that source, so no dependency reads the OS RNG on its own.
- `docs/fips-security-policy.md`: draft Security Policy for a lab.

### Governance and assurance (Phase 4)
- `docs/threat-model.md`: goals, adversaries (including harvest-now,
  decrypt-later), mitigations with evidence, residual risks.
- `docs/fips.md`: proposed FIPS 140-3 module boundary and the gaps to
  close. Kagi is not validated.
- `docs/compliance.md`: FIPS 203/204, NIST IR 8547, CNSA 2.0, EU roadmap,
  SAMA, UAE, BNM RMiT, NACSA, with honest Partial and No cells.
- `docs/governance.md`: crypto change policy, releases, incident response,
  algorithm-break plan.
- `SECURITY.md`: response timelines, CVE process, safe harbour.
- `audit/README.md`: scope, questions and build steps for an external audit.

### Supply chain (Phase 3)
- `cargo-deny` and `cargo-audit` for the crate and the CLI, and `pip-audit`,
  on every PR and nightly. No known advisories today.
- Dependabot for Cargo, pip and GitHub Actions.
- Tag-triggered release workflow: CLI binaries, wheel, sdist and crate
  package, CycloneDX SBOMs, SHA256SUMS, SLSA provenance and Sigstore
  signatures, published only as a **draft** GitHub release. Nothing goes to
  PyPI or crates.io automatically.
- Reproducible-build check for the Linux CLI and the wheel.
- `docs/supply-chain.md`.

### Key providers and CLI (Phase 2)
- `kagi::provider`: `Decapsulator`, `CompositeSigner` and split
  implementations so the ML-KEM/ML-DSA half and the classical half can live
  in different places (KMS, HSM, software). Adapters for Google Cloud KMS,
  AWS KMS and PKCS#11 are designed but not yet built or tested
  (`docs/key-providers.md`).
- Pre-hashed signing: `sign::prehash`, `external_mu`, `sign_digest_with`,
  `verify_digest` for large files and remote signers. Every signature is
  still verified before release.
- `hpke::setup_receiver_with` for any `Decapsulator`.
- New `kagi` command-line tool (`rust/cli`): keygen, encrypt and decrypt of
  files of any size (chunked, all-or-nothing output), sign and verify,
  inspect with a CycloneDX CBOM fragment, and policy profiles
  (`default`, `level5`, `cnsa2-transition`). Private keys are stored
  encrypted with Argon2id and AES-256-GCM.

### Evaluations
- `docs/evals.md`: conformance, coverage, fuzzing, sanitizer, dudect and
  benchmark results with their limits.

### Security hardening (Phase 1)
- **Breaking:** HPKE contexts are split into `SenderContext` (seal, export)
  and `ReceiverContext` (open, export) in Rust and Python, so the two sides
  can never encrypt under the same key and nonce.
- **Breaking:** `hpke::Suite` fields are private; build suites with
  `Suite::new` or the `LEVEL3`/`LEVEL5` presets.
- **Breaking:** `export` returns an error above the RFC 9180 limit of
  `255 * Nh` instead of panicking. New `send_export`/`receive_export` in Rust.
- **Breaking:** the raw key schedule moved behind the `hazmat` cargo feature
  (Rust) and `kagi.hazmat` (Python).
- Every composite signature is verified before it is returned
  (`Error::FaultDetected` / `FaultDetected`), blocking fault attacks.
- `try_keygen` in `kem` and `sign`; P-384 sampling is bounded.
- Library code denies `unwrap`, `expect`, `panic` and debug printing.
- Property tests (proptest, Hypothesis), 5 libFuzzer targets, an
  AddressSanitizer CI job, coverage in CI, and a dudect timing harness
  (`rust/ct/`), with a weekly assurance workflow.
- `docs/hardening.md`.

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
