# Audit pack

Everything an external security firm needs to scope and start a review
of Kagi. It is written for the auditor. Kagi has **not** been audited yet.

## 1. What Kagi is

A small library and CLI for hybrid post-quantum encryption and signatures
built only from published standards: HPKE (RFC 9180) over X-Wing
(ML-KEM-768 + X25519) and MLKEM1024-P384, and RFC 10073 composite
ML-DSA-65 + Ed25519 signatures. There is no custom cryptography; the risk
is in composition, encoding, API design and implementation.

Start with [docs/design.md](../docs/design.md), then
[docs/threat-model.md](../docs/threat-model.md).

## 2. Scope

| Priority | Component | Path | Lines | Focus |
|---|---|---|---|---|
| 1 | KEM combiners and typed keys | `rust/src/kem.rs` | 466 | Combiner inputs and order against the drafts; X25519 low-order rejection; P-384 point validation; seed expansion; key framing; zeroisation. |
| 1 | HPKE | `rust/src/hpke.rs` | 478 | Key schedule against RFC 9180; nonce and sequence handling; one-way contexts; export limits; `hazmat` isolation. |
| 1 | Composite signatures | `rust/src/sign.rs` | 377 | RFC 10073 message representative, label and context; external μ; verify-before-release; pre-hash API. |
| 2 | Key providers | `rust/src/provider.rs` | 241 | Split decapsulation and signing: can a malicious or faulty remote half cause acceptance of wrong data or leak secrets? |
| 2 | CLI keystore | `rust/cli/src/keystore.rs` | 156 | Argon2id parameters and limits; AES-GCM use; header authentication. |
| 2 | CLI file encryption | `rust/cli/src/filecrypt.rs` | 243 | Streaming format: truncation, reordering, splicing, final-chunk detection, partial output. |
| 3 | CLI policy, armour, commands | `rust/cli/src/{policy,armor,main}.rs` | 1,065 | Policy enforcement, file permissions, error handling. |
| 3 | Python package | `src/kagi/*.py` | 953 | Parity with Rust; misuse of pyca/cryptography. |
| — | Errors, fingerprints, helpers | `rust/src/{error,dna,common,lib}.rs` | 196 | Information leaks in errors and `Debug`. |

Total in scope: about 1,750 lines of Rust library code, 1,500 of CLI and
950 of Python.

Out of scope unless Kagi misuses them: RustCrypto (`ml-kem`, `ml-dsa`,
`p384`, `aes-gcm`, `chacha20poly1305`, `sha2`, `sha3`, `hkdf`), dalek
(`x25519-dalek`, `ed25519-dalek`), `argon2`, pyca/cryptography and OpenSSL.

## 3. Questions we want answered

1. Do the KEM combiners match draft-connolly-cfrg-xwing-kem and
   draft-irtf-cfrg-concrete-hybrid-kems exactly, including input order and
   labels, and do they bind everything needed for IND-CCA security?
2. Is the RFC 10073 implementation correct in every detail (prefix, label,
   context length encoding, pre-hash choice), and is the external-μ path
   equivalent to signing the full message?
3. Can any input make a decoder, open, decapsulate or verify panic, hang,
   allocate without bound or accept wrong data?
4. Can the split providers be abused, for example a remote KMS returning
   a chosen shared secret or a signature over different data?
5. Is the streaming file format secure against truncation, extension,
   reordering and splicing between files encrypted to the same key?
6. Are secrets zeroised on every path, including errors? Are there copies
   the compiler or a dependency keeps?
7. Is there secret-dependent timing in Kagi's own code (not the
   dependencies)? Our dudect results are in `docs/evals.md`.
8. Are the keystore defaults and floors strong enough for keys at rest?
9. Does the release pipeline deliver what `docs/supply-chain.md` claims?

## 4. Build and test

```bash
# Rust library: tests, properties, providers, doc tests (incl. compile_fail)
cd rust && cargo test --locked --all-features
# Fuzzing (nightly)
cargo +nightly fuzz run hpke_open -- -max_total_time=600
# Timing tests
cd ct && cargo run --release
# Coverage
cargo llvm-cov --all-features

# CLI
cd rust/cli && cargo test --locked

# Python
pip install -e '.[dev]' && pytest -q
python bench/crosscheck_rust.py --rounds 25   # Rust/Python interop
```

Toolchain: Rust 1.87 (MSRV) to current stable, nightly for fuzzing and
sanitizers, Python 3.10 to 3.13.

## 5. Evidence already collected

| Evidence | Where |
|---|---|
| Official vectors (X-Wing, HPKE-PQ, RFC 10073) | `tests/vectors/`, `docs/evals.md` section 1 |
| Coverage, fuzzing, ASan, dudect, benchmarks | `docs/evals.md` |
| Hardening choices | `docs/hardening.md` |
| Threat model | `docs/threat-model.md` |
| Supply chain and release verification | `docs/supply-chain.md` |
| FIPS 140-3 gap analysis | `docs/fips.md` |

## 6. Known issues and limitations

* The Python package cannot guarantee constant time or memory wiping.
* ML-DSA-87 + Ed448 is in Python only.
* KMS and HSM adapters are interfaces with software implementations;
  no live adapter exists yet.
* dudect was run on a shared cloud VM (x86_64). No ARM or quiet-hardware
  results.
* No FIPS self-tests, DRBG or service indicator (see `docs/fips.md`).
* One maintainer; repository protections are listed in
  `docs/governance.md`.

## 7. Deliverables we ask for

* A report with findings rated by severity, each with reproduction steps.
* A retest of fixes, and a final report we may publish in full.
* A statement of what was and was not reviewed, and the commit reviewed.

## 8. Contact

hello@kanamesec.com. Reports during the engagement follow
[SECURITY.md](../SECURITY.md).
