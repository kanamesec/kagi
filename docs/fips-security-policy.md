# Kagi Cryptographic Module: FIPS 140-3 Security Policy (draft)

> **Draft for discussion with a testing laboratory.** Kagi is not a
> validated module. This document follows the section order of NIST SP
> 800-140B so a lab can start from it. Every statement here is the
> maintainers' design intent, and a lab will test and rewrite parts of it.

| | |
|---|---|
| Module name | Kagi Cryptographic Module |
| Version | `kagi` crate 0.1.0-alpha.1, built with the `fips` feature |
| Vendor | Kaname Security |
| Draft date | 7 December 2026 |

## 1. General

| ISO/IEC 24759 section | Proposed level |
|---|---|
| Cryptographic module specification | 1 |
| Cryptographic module interfaces | 1 |
| Roles, services and authentication | 1 |
| Software/firmware security | 1 |
| Operational environment | 1 |
| Physical security | N/A (software module) |
| Non-invasive security | N/A |
| Sensitive security parameter management | 1 |
| Self-tests | 1 |
| Life-cycle assurance | 1 |
| Mitigation of other attacks | 1 (see section 12) |
| **Overall** | **1** |

## 2. Cryptographic module specification

**Type:** software, multi-chip standalone embodiment (runs on a
general-purpose computer).

**Boundary:** the compiled `kagi` Rust library with the `fips` feature and
its statically linked cryptographic dependencies: RustCrypto `ml-kem`
0.3.4, `ml-dsa` 0.1.2, `p384` 0.14.0, `sha2` 0.11.0, `sha3` 0.12.0,
`shake` 0.1.0, `hmac` 0.13.0, `hkdf` 0.13.0, `aes-gcm` 0.11.1,
`chacha20poly1305` 0.11; dalek `x25519-dalek` 3.0.0 and `ed25519-dalek`
3.0.0. The application that links Kagi, the `kagi` CLI, the Python
package and the key-provider adapters are outside the boundary.

**Tested operational environments (proposed):** Linux x86_64 and Linux
aarch64, current LTS distributions, with the stable Rust toolchain named
in the build record.

### Approved algorithms

| Algorithm | Standard | Use | CAVP certificate |
|---|---|---|---|
| ML-KEM-1024 (and ML-KEM-768) | FIPS 203 | Key encapsulation | Pending lab |
| ML-DSA-65 | FIPS 204 | Signatures (in RFC 10073 composite) | Pending lab |
| EdDSA Ed25519 | FIPS 186-5 | Signatures (in RFC 10073 composite) | Pending lab |
| KAS-ECC-SSC P-384 | SP 800-56A Rev. 3 | Shared secret (MLKEM1024-P384 classical half) | Pending lab |
| KDA one-step, SHA3-256 | SP 800-56C Rev. 2 | Hybrid KEM combiners | Pending lab; combiner fit to be confirmed |
| KDA HKDF, HMAC-SHA-256/384 | SP 800-56C Rev. 2 | HPKE key schedule | Pending lab |
| HMAC-SHA-256/384/512 | FIPS 198-1 | HKDF, DRBG | Pending lab |
| SHA-256, SHA-384, SHA-512 | FIPS 180-4 | Hashing, RFC 10073 pre-hash | Pending lab |
| SHA3-256, SHAKE256 | FIPS 202 | Combiners, seed expansion | Pending lab |
| AES-GCM 128/256 | SP 800-38D | HPKE AEAD | Pending lab |
| HMAC_DRBG SHA-512 | SP 800-90A Rev. 1 | All random values | Pending lab |
| CKG | SP 800-133 Rev. 2 | Key generation from DRBG output | Vendor affirmed |

### Non-approved algorithms (allowed, indicator reports "not approved")

| Algorithm | Use |
|---|---|
| X25519 | Classical half of X-Wing (Level 3). A lab may find X-Wing acceptable under SP 800-56C as a hybrid with approved ML-KEM-768; the indicator is conservative until then. |
| ChaCha20-Poly1305 | HPKE AEAD in the Level 3 suite. |

## 3. Cryptographic module interfaces

A software library's interfaces are its API.

| FIPS 140-3 interface | Kagi |
|---|---|
| Data input | Function arguments: plaintexts, ciphertexts, messages, `info`, `aad`, keys |
| Data output | Return values: ciphertexts, plaintexts, signatures, shared secrets, exported keys |
| Control input | Function choice and parameters: suite IDs, contexts, lengths |
| Control output | `Result`/`Error` values |
| Status output | `fips::in_error_state()`, `fips::last_service_approved()`, `Error::SelfTestFailed` |

## 4. Roles, services and authentication

Level 1: two roles, Crypto Officer (CO) and User, assumed implicitly by
the calling application. No authentication.

| Service | API | Role | Approved | SSPs accessed (G = generate, R = read, E = execute, Z = zeroise) |
|---|---|---|---|---|
| KEM key generation | `kem::try_keygen` | User | MLKEM1024-P384: yes; X-Wing: no | KEM seed (G), expanded keys (G), DRBG state (E) |
| Encapsulate | `kem::encapsulate_raw` | User | as above | `m` and ephemeral keys (G, Z), shared secret (G) |
| Decapsulate | `SecretKey::decapsulate`, `provider::Decapsulator` | User | as above | Expanded keys (E), shared secret (G) |
| HPKE setup, seal, open, export | `hpke::*` | User | Level 5 suite: yes | Shared secret (E), key, base nonce, exporter secret (G, E, Z) |
| Signature key generation | `sign::try_keygen` | User | yes | ML-DSA and Ed25519 seeds (G), DRBG state (E) |
| Sign | `sign::sign`, `sign::sign_digest_with` | User | yes | Signing keys (E), ML-DSA `rnd` (G, Z) |
| Verify | `sign::verify`, `sign::verify_digest` | User | yes | none |
| Key import and export | `PrivateKey::from_bytes`, `to_bytes` | CO | n/a | Seeds (R, output in plaintext to the calling application) |
| Self-test on demand | `fips::self_test` | CO | n/a | none |
| Show status | `fips::in_error_state`, `fips::last_service_approved` | CO, User | n/a | none |
| Zeroise | dropping a key or context | CO, User | n/a | all SSPs in the object (Z) |

## 5. Software/firmware security

Integrity test: **not yet designed.** Kagi is a library compiled into the
customer's executable, so the usual "HMAC over the module file" needs the
lab's agreement on what bytes form the module. Options to discuss: an
HMAC-SHA-256 over the library's code section computed at build time, or
delivering the module as a separate shared library.

The crate forbids `unsafe` code. Releases are reproducible and carry
SLSA provenance and Sigstore signatures (`docs/supply-chain.md`).

## 6. Operational environment

Modifiable operational environment (general-purpose OS). The module runs
in the address space of the calling process, one instance per process.
The OS is assumed to separate processes.

## 7. Physical security

Not applicable (software module).

## 8. Non-invasive security

Not applicable at Level 1. Constant-time behaviour is evaluated
informally with dudect (`docs/evals.md`).

## 9. Sensitive security parameter management

| SSP | Type | Size | Generated by | Stored | Zeroised |
|---|---|---|---|---|---|
| DRBG entropy input, nonce | CSP | 48 B, 32 B | OS (`getrandom`) | Stack, transient | After instantiate or reseed |
| DRBG `K`, `V` | CSP | 64 B each | HMAC_DRBG | Process memory | Drop, and on entering the error state |
| KEM seed | CSP | 32 B | DRBG | Application (outside) | Drop |
| ML-KEM decapsulation key `(d, z)` and expanded form | CSP | 64 B / 2400 or 3168 B | SHAKE256 from seed | Memory | Drop |
| X25519 or P-384 static private key | CSP | 32 or 48 B | SHAKE256 from seed | Memory | Drop |
| ML-KEM message `m`; X25519/P-384 ephemeral private key | CSP | 32 B; 32/48 B | DRBG | Transient | After use |
| ML-KEM, classical and combined shared secrets | CSP | 32 B; 32/48 B; 32 B | Decaps/ECDH/SHA3-256 | Transient | After use |
| HPKE key, base nonce, exporter secret | CSP | 16-32 B, 12 B, 32-48 B | HKDF | Context object | Drop |
| Exported keys | CSP | caller-chosen | HKDF | Returned to caller | Caller's responsibility |
| ML-DSA seed and expanded key | CSP | 32 B / 4032 B | DRBG; FIPS 204 KeyGen | Memory | Drop |
| Ed25519 private key | CSP | 32 B | DRBG | Memory | Drop |
| ML-DSA hedging `rnd` | CSP | 32 B | DRBG | Transient | After use |
| Public keys, ciphertexts, signatures | PSP | various | Key generation, services | Memory | n/a |

Entropy: the module contains no entropy source. It requests 384 bits
from the operating system for instantiation and every reseed. Without an
ESV certificate for the platform's source, the expected caveat is "no
assurance of the minimum strength of generated SSPs".

Key generation follows SP 800-133 Rev. 2 section 4 (direct use of DRBG
output as a seed).

## 10. Self-tests

**Pre-operational:** software integrity test, not yet designed (see
section 5).

**Conditional, run before the first use of any service** (in practice,
all at once on the first call):

| Test | Algorithm | Source of expected values |
|---|---|---|
| CAST | SHA-256, SHA-384, SHA3-256, SHAKE256 | NIST ACVP |
| CAST | HMAC-SHA-256 | NIST ACVP |
| CAST | HKDF-SHA-256 with hybrid shared secret | NIST ACVP (KDA HKDF SP 800-56C r2) |
| CAST | AES-256-GCM encrypt, decrypt, forged-tag reject | Wycheproof |
| CAST | ML-KEM-768 and ML-KEM-1024: KeyGen, Encaps, Decaps (implicit rejection) | NIST ACVP |
| CAST | ML-DSA-65: KeyGen, Sign, Verify (and reject a wrong message) | NIST ACVP |
| CAST | Ed25519 sign and verify | RFC 8032 |
| CAST | ECDH P-384 | Wycheproof |
| CAST (SP 800-90A health test) | HMAC_DRBG instantiate, reseed, generate | NIST ACVP |
| PCT | Every KEM and signature key pair generated | Encapsulate/decapsulate; sign/verify |

On failure the module enters the error state: every service returns
`Error::SelfTestFailed`, verification returns false, and the DRBG state
is zeroised. Only restarting the process clears it. `fips::self_test()`
runs the CASTs on demand.

## 11. Life-cycle assurance

* Source control on GitHub, with review rules in `docs/governance.md`.
* Builds use `--locked` dependency versions; release artefacts are
  reproducible, signed and attested (`docs/supply-chain.md`).
* The Crypto Officer builds the module with the `fips` feature, from a
  release tag, and checks the signature and provenance before use.
* End of life: the module is withdrawn when a newer validated version is
  available or when the algorithms are disallowed.

## 12. Mitigation of other attacks

* Every signature is verified before it is released (fault attacks).
* Constant-time implementations for secret-dependent operations, with
  dudect tests (`docs/evals.md`).
* ML-KEM implicit rejection; low-order X25519 points rejected; P-384
  points validated.

These are not claimed as tested mitigations under FIPS 140-3.
