# Threat model

What Kagi protects, against whom, how, and what it leaves to you. Each
mitigation points to the code or the evidence for it, so an auditor can
check the claim rather than trust it.

## Security goals

| ID | Goal |
|---|---|
| G1 | **Confidentiality.** Only the holder of the private key can read an HPKE message or a `kagi encrypt` file, now and after large quantum computers exist. |
| G2 | **Integrity.** Any change to a ciphertext, its `enc`, `info` or `aad`, or to an encrypted file (including truncation, reordering or chunk splicing) is rejected. |
| G3 | **Authenticity.** A composite signature verifies only for the exact message, context and public key it was made with, and cannot be forged without breaking both ML-DSA-65 and Ed25519. |
| G4 | **Key secrecy.** Private keys and shared secrets do not leak through timing, error messages, `Debug` output, logs or memory left behind. |
| G5 | **Misuse resistance.** The common mistakes (reusing a context in both directions, using a key for the wrong algorithm or role, exporting too much key material, ignoring a failed verify) are hard or impossible to make. |
| G6 | **Agility.** Suites are identified by standard IDs, so a deployment can move to a new suite without changing its protocol. |

## Assets

* Private keys: KEM seeds (32 bytes), signing keys, the keystore passphrase.
* Shared secrets and the HPKE key schedule (key, base nonce, exporter secret).
* Plaintext, and the integrity of signed releases and documents.
* The release pipeline and the binaries users download.

## Adversaries

| ID | Adversary | Capabilities assumed |
|---|---|---|
| A1 | **Harvest now, decrypt later** | Records all ciphertexts today. Gets a cryptographically relevant quantum computer (CRQC) at some future date. |
| A2 | **Active network attacker** | Reads, changes, drops, replays and reorders any message. Chooses ciphertexts and sees whether they are accepted. |
| A3 | **Remote timing observer** | Measures response times of a service that uses Kagi, over many queries. |
| A4 | **Co-resident attacker** | Runs code on the same machine (shared cloud host) and can observe caches. |
| A5 | **Fault injector** | Causes computation errors (Rowhammer, voltage or clock glitches, faulty hardware) during signing or decryption. |
| A6 | **Malicious input supplier** | Sends crafted keys, signatures, ciphertexts and files designed to crash or confuse the parser. |
| A7 | **Key-file thief** | Copies an encrypted private key file and attacks the passphrase offline with GPUs. |
| A8 | **Supply-chain attacker** | Publishes a malicious dependency, or tampers with a release artefact in transit. |
| A9 | **Well-meaning integrator** | Uses the API in a way that is easy but wrong. |

Out of scope: an attacker who controls the machine where the private key is
used (they can read the key directly), physical power and electromagnetic
analysis of a device, and a break of every component of a hybrid at once.

## Threats and mitigations

### A1: future quantum computer

| Threat | Mitigation | Evidence |
|---|---|---|
| Shor's algorithm breaks X25519, P-384 and Ed25519. | Every KEM is a hybrid: ML-KEM-768 + X25519 (Level 3) or ML-KEM-1024 + P-384 (Level 5). Every signature is composite ML-DSA-65 + Ed25519. An attacker must break both halves. | `rust/src/kem.rs` `combiner`; RFC 10073; official vectors pass (`docs/evals.md` section 1). |
| A future attack weakens lattices. | The classical half still protects data until a CRQC exists. Level 5 gives the most margin, and the `level5` policy profile enforces it. | `rust/cli/src/policy.rs`. |
| Grover halves symmetric security. | AES-256-GCM and SHA-384 at Level 5. Level 3 uses AES-128-GCM, which still leaves about 64-bit quantum security under Grover. NIST does not consider that a practical risk, but Level 5 is available. | `hpke::LEVEL5`. |

No implementation can promise that "a quantum computer cannot break it".
Kagi's claim is narrower: an attacker must break ML-KEM (or ML-DSA) **and**
a well-studied classical scheme, using the constructions and parameters
NIST and the IETF have standardised.

### A2: active network attacker

| Threat | Mitigation | Evidence |
|---|---|---|
| Ciphertext tampering | AEAD (AES-GCM or ChaCha20-Poly1305). HPKE binds `info` into every key. | Property tests flip every bit of enc, ct, info and aad; fuzzing. |
| Chosen-ciphertext attacks on the KEM | ML-KEM implicit rejection. The combiners bind the classical ciphertext and public key (X-Wing, concrete-hybrid draft). | dudect `decap_*` tests; `kem_decapsulate` fuzz target. |
| Replay and reordering within a context | HPKE sequence numbers. A context is one-way (`SenderContext` or `ReceiverContext`). The counter refuses to wrap. | `rust/src/hpke.rs` `run`; property test `one_way_contexts_and_replay`. |
| Truncating, reordering or splicing a file | Each chunk is sealed with its index and a final-chunk flag in the AAD, under a key bound to the file header. Output is written to a temporary file and renamed only after the last chunk verifies. | `rust/cli/src/filecrypt.rs`; CLI tests. |
| Downgrade to a weaker suite | The suite ID is part of the key schedule and the file header. A policy profile refuses suites below its level. | `policy check`; `cnsa2-transition` profile. |
| Signature stripping or substitution | RFC 10073 binds both signatures to the same message representative, with a domain label and context. | Composite vectors; property tests. |

### A3 and A4: timing and caches

| Threat | Mitigation | Evidence |
|---|---|---|
| Decapsulation timing reveals whether a forged ciphertext was valid. | Constant-time ML-KEM, X25519 and P-384 in RustCrypto and dalek. | dudect, 100k samples, max \|t\| 2.74 (threshold 4.5). |
| AEAD tag comparison exits early. | Constant-time tag check in the AEAD crates. | dudect `hpke_open_tag`, \|t\| 2.29. |
| Error messages reveal which check failed. | One error for every open or verify failure (`OpenError`, `false`). | `errors_display_without_detail` test. |

Residual risk: dudect on shared VMs detects large leaks, not small
cache-line effects. The Python package relies on OpenSSL (via pyca) for
constant-time code, and Python cannot guarantee it.

### A5: faults

| Threat | Mitigation | Evidence |
|---|---|---|
| A faulty signature leaks the signing key (known for deterministic and Fiat-Shamir schemes). | Every signature is verified with the public key before it is returned. A failure wipes it and returns `FaultDetected`. ML-DSA uses hedged (randomised) signing. | `rust/src/sign.rs` `sign_raw`, `sign_digest_with`; provider glitch tests. |
| A remote signer (HSM or KMS) returns a bad half | `SplitSigner` checks lengths and verifies the full composite before release. | `rust/tests/providers.rs`. |

### A6: malicious inputs

| Threat | Mitigation | Evidence |
|---|---|---|
| Parser crash or panic | No `unsafe` in Kagi. `unwrap`, `expect` and `panic` are denied in library code. Every decoder checks magic, suite ID and exact length. | 4.04M fuzz executions with 0 crashes; ASan clean; `decoders_never_panic` property test. |
| Invalid curve points or small-order X25519 points | P-384 points are validated on decode. Low-order X25519 points (all-zero output) are rejected on every path, including the split KMS/HSM path. | `p384_parse`; `was_contributory` in `kem.rs`; `SplitDecapsulator`. |
| Resource exhaustion | Fixed-size keys. The CLI caps chunk size (16 MiB) and Argon2 parameters (4 GiB, t ≤ 64) read from a file. | `filecrypt.rs`, `keystore.rs`. |

### A7: stolen key file

| Threat | Mitigation |
|---|---|
| Offline passphrase guessing | Argon2id, 64 MiB, t = 3, p = 4 by default, with enforced floors (19 MiB, t ≥ 2) and a 12-character minimum passphrase. AES-256-GCM with the parameters and header in the AAD. |
| Unencrypted keys left on disk | Policy `default` refuses `--insecure-no-passphrase`. Keys are written `0600` with `create_new`. |

Residual risk: a weak passphrase is still weak. For production keys, use
an HSM or KMS through `kagi::provider` instead.

### A8: supply chain

See [supply-chain.md](supply-chain.md): lockfiles, cargo-deny, cargo-audit,
pip-audit, Dependabot, SBOMs, Sigstore signatures, SLSA provenance and
reproducible builds. Residual risk: maintainer-account compromise. Branch
protection, required reviews and signed commits are repository settings.

### A9: integrator mistakes

| Mistake | How Kagi stops it |
|---|---|
| Encrypting in both directions with one context | Sender and receiver are different types; `compile_fail` tests prove it. |
| A key used for the wrong algorithm or role | Typed key framing with magic and suite ID, so a signing key does not decode as a KEM key. |
| Ignoring a failed verification | `#[must_use]` on verify. The CLI exits non-zero. |
| Exporting more key material than HPKE allows | `export` returns an error above 255·Nh. |
| Reaching for the raw key schedule | Behind the `hazmat` feature (Rust) or `kagi.hazmat` (Python). |
| Using a too-weak suite for a regulated workload | Policy profiles (`level5`, `cnsa2-transition`). |

## Assumptions

* The OS random number generator is sound (`getrandom` / `os.urandom`).
* The dependencies (RustCrypto, dalek, pyca/cryptography and OpenSSL)
  implement their algorithms correctly and in constant time where they
  claim to. Kagi tests this with official vectors and dudect but does not
  re-audit them.
* ML-KEM, ML-DSA, X25519, P-384 and Ed25519 are as secure as the standards
  bodies currently believe, and a hybrid stays secure while either half is.

## Residual risks

1. **No independent audit yet.** This document is the maintainers' own
   analysis. `audit/` is the package prepared for an external firm.
2. **Python memory.** Python cannot reliably wipe secrets from memory.
   Use the Rust crate or CLI where that matters.
3. **Physical side channels.** Power and electromagnetic analysis are not
   evaluated. Use a certified HSM for keys on devices an attacker can
   physically reach.
4. **Not FIPS 140-3 validated.** See [fips.md](fips.md).
5. **Key-provider adapters for real KMS and HSM services are not built.**
   The interfaces are tested with software implementations only.
