# Evaluations and numbers

This page records what has been measured, how, and what each number does
and does not show. Every figure here can be reproduced with the commands
given. Numbers are updated per release; the date and commit are stated
for each run.

**Measured:** 2026-12-06, on an Intel Xeon @ 2.10 GHz (4 vCPU, shared
cloud VM), rustc 1.97.0, Python 3 with pyca/cryptography ≥ 50.

> **What these numbers are not.** They are evidence produced by the
> maintainers. They are not an independent audit, a FIPS 140-3 (CMVP)
> validation or a certification. See [governance](#what-is-still-outstanding).

## 1. Conformance (known-answer tests)

| Vector set | Source | Count | Rust | Python |
|---|---|---|---|---|
| X-Wing KEM | draft-connolly-cfrg-xwing-kem test vectors | 3 | pass | pass |
| HPKE with PQ KEMs | draft-ietf-hpke-pq vectors (X-Wing, MLKEM1024-P384) | 2 | pass | pass |
| Composite ML-DSA-65 + Ed25519 | RFC 10073 appendix | 2 | pass | pass |
| Kagi own KAT | `scripts/make_vectors.py`, fixed seeds | 2 KEM + 2 sign | pass | pass |
| Cross-implementation | Rust output opened/verified by Python and vice versa (`bench/crosscheck_rust.py`) | all suites | pass | pass |

Run: `pytest -q tests/test_kagi.py` and `cd rust && cargo test --all-features`.

The underlying algorithm crates also pass NIST's ACVP vectors and the
Wycheproof edge cases: 4,733 cases, 0 failures. See [acvp.md](acvp.md).

## 2. Tests

| Suite | Count | Notes |
|---|---|---|
| Python unit and KAT | 27 | `tests/test_kagi.py`, `tests/test_dna.py` |
| Python property (Hypothesis) | 7 | roundtrip, tamper rejection, wrong key, export limits, decoder robustness |
| Rust integration | 12 | `rust/tests/kagi.rs` |
| Rust property (proptest) | 9 | 64 cases each by default, `KAGI_PROPTEST_CASES` to raise |
| Rust key-provider | 5 | split KMS/HSM-style keys, fault and glitch detection |
| CLI (`kagi` binary) | 9 | 5 unit (armor, keystore, file format, policy) and 4 end-to-end |
| Rust doc tests | 4 | including 3 `compile_fail` tests that prove misuse does not compile |

## 3. Coverage

| Component | Lines | Regions | Functions |
|---|---|---|---|
| Rust `kagi` crate, total | **94.7%** | 93.3% | 95.4% |
| `hpke.rs` | 98.4% | 96.0% | 100% |
| `kem.rs` | 92.1% | 91.3% | 91.4% |
| `sign.rs` | 90.4% | 90.1% | 89.3% |
| `provider.rs` | 98.8% | 97.0% | 100% |
| `dna.rs`, `error.rs`, `common.rs` | 100% | 100% | 100% |
| Python `kagi` package | **93%** | | |

Uncovered lines are mostly RNG-failure branches (`Error::Rng` after eight
failed draws) and the fault-detected branch, which cannot be reached
without fault injection. Measured with `cargo llvm-cov --all-features` and
`pytest --cov=kagi`. CI runs both on every pull request.

## 4. Fuzzing

libFuzzer through cargo-fuzz, release build with debug assertions, 20
minutes per run, `-max_len=8192`.

| Target | What it attacks | Executions | Crashes |
|---|---|---|---|
| `decode_keys` | every public/private key and signature decoder | 1,302,487 | 0 |
| `hpke_open` | single-shot open with attacker-controlled enc, ciphertext, info, aad (2 runs) | 1,771,770 | 0 |
| `kem_decapsulate` | decapsulation of arbitrary ciphertexts, both KEMs | 722,469 | 0 |
| `hpke_roundtrip` | seal/open/export with arbitrary inputs and suites | 141,958 | 0 |
| `sign_verify` | composite sign/verify with arbitrary messages and tampered signatures | 100,784 | 0 |
| **Total** | 6 runs, 2 CPU-hours | **4,039,468** | **0** |

An earlier `hpke_open` variant ran 105 million executions without
crashing but mostly stopped at length checks, so it is not counted. The
target was rewritten to pad `enc` to the exact length so the fuzzer
reaches decapsulation and the AEAD.

CI runs every target for 60 seconds on each pull request
(`fuzz-smoke`) and for 1 hour each weekly (`assurance.yml`), keeping the
corpus between runs.

## 5. Memory safety

* The `kagi` crate is `#![forbid(unsafe_code)]`. Dependencies (RustCrypto,
  dalek) use `unsafe` internally.
* The full Rust test suite, property tests included, runs clean under
  AddressSanitizer on nightly (`sanitizers` job in CI).
* Library code denies `unwrap`, `expect`, `panic!`, `todo!` and printing
  through Clippy, so malformed input returns an error rather than aborting.

## 6. Constant-time (dudect)

Welch's t-test on timing of two input classes (Reparaz et al., 2017).
|t| above 4.5 means a timing difference was detected. Below 4.5 means
none was detected at that sample size, which is evidence, not proof.

| Test | Classes | Samples | max \|t\| | Result |
|---|---|---|---|---|
| `decap_xwing` | valid vs random ML-KEM ciphertext (implicit rejection) | 100,000 | 1.93 | no leak detected |
| `decap_mlkem1024_p384` | valid vs random ML-KEM-1024 ciphertext | 100,000 | 2.74 | no leak detected |
| `hpke_open_tag` | forged tag, first byte wrong vs last byte wrong | 72,000 | 2.29 | no leak detected |

Run: `cd rust/ct && cargo run --release`.

Two findings from the first run, both test-design issues, recorded for
transparency:

* The first `hpke_open_tag` compared authentic with forged ciphertexts and
  gave t = 63. That compares accept with reject, which is public and does
  more work on accept by design. The test now compares two forgeries that
  differ only in which tag byte is wrong, which is what an early-exit
  comparison would leak.
* A fixed-seed versus random-seed key-decoding test gave t = −73. ML-KEM
  key generation expands its matrix from the public seed ρ by rejection
  sampling, so its time depends on ρ by design (FIPS 203). ρ is part of
  the public key, so this reveals nothing secret. The test was removed
  because it cannot distinguish a real leak from this expected variation.

Limits: dudect on a shared VM detects gross leaks, not small cache-level
ones; it says nothing about the Python package, where pyca/cryptography
(OpenSSL) carries the constant-time burden and Python itself cannot
guarantee constant time or memory wiping (see [hardening](hardening.md)).

## 7. Performance

Criterion, `cargo bench --bench kagi`, median with 95% interval. One core.

| Operation | Level 3 (X-Wing) | Level 5 (ML-KEM-1024 + P-384) |
|---|---|---|
| KEM keygen | 82.8 µs | 730 µs |
| HPKE seal (64 B) | 142 µs | 1.42 ms |
| HPKE open (64 B) | 162 µs | 750 µs |

| Operation | ML-DSA-65 + Ed25519 |
|---|---|
| keygen | 516 µs |
| sign (includes verify-before-release) | 1.25 ms |
| verify | 168 µs |

Signing verifies its own output before returning it (fault guard), which
roughly adds one verify to each sign. P-384 dominates Level 5 time.

## 8. Supply chain

| Check | Result |
|---|---|
| `cargo deny check` (advisories, bans, licences, sources), library and CLI | pass |
| `cargo audit`, library (127 crates) and CLI (133 crates) | 0 known vulnerabilities |
| `pip-audit` | 0 known vulnerabilities |
| Reproducible CLI build (two builds, same path, `--remap-path-prefix`) | byte-identical |
| Reproducible wheel (two builds, `SOURCE_DATE_EPOCH`) | byte-identical |

Details and how to verify a release are in [supply-chain.md](supply-chain.md).

## What is still outstanding

These need people or organisations outside the project and are **not**
done:

* An independent security audit by a qualified firm.
* FIPS 140-3 validation through an accredited lab and NIST CMVP. Kagi uses
  FIPS 203/204 algorithms but is not a validated module.
* Live testing of the key-provider adapters against Google Cloud KMS, AWS
  KMS and a PKCS#11 HSM.
* Constant-time testing on dedicated, quiet hardware and on ARM.
