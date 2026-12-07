# NIST ACVP and Wycheproof conformance

Kagi's cryptography comes from the RustCrypto and dalek crates. This page
records how those exact crates, at the exact versions Kagi links, perform
on NIST's own algorithm test vectors (ACVP) and on Google's and C2SP's
Wycheproof edge-case vectors.

> **This is not CAVP validation.** NIST issues algorithm certificates
> only for results an accredited laboratory submits through the ACVP
> production server. These results are the maintainers' own pre-lab check:
> they show the algorithms already produce the answers the lab will ask
> for, so problems surface before a paid engagement. See [fips.md](fips.md).

**Run:** 7 December 2026. ACVP-Server commit `c719d09`, Wycheproof
commit `c0cfeee`; every file is pinned and checked by SHA-256 in
`scripts/fetch_acvp_vectors.sh`.

## Results

| Test set | Passed | Failed | Skipped |
|---|---:|---:|---:|
| AES-GCM (ACVP) | 30 | 0 | 30 |
| AES-GCM (Wycheproof) | 133 | 0 | 183 |
| ECDH P-384 (Wycheproof) | 790 | 0 | 0 |
| Ed25519 (Wycheproof) | 210 | 0 | 0 |
| Ed25519 keyGen (ACVP) | 3 | 0 | 3 |
| Ed25519 sigVer (ACVP) | 5 | 0 | 15 |
| HKDF (SP 800-56C) | 200 | 0 | 1800 |
| HMAC-SHA2-256 | 150 | 0 | 0 |
| HMAC-SHA2-384 | 150 | 0 | 0 |
| Kagi HMAC_DRBG SHA-512 (ACVP) | 30 | 0 | 300 |
| ML-DSA keyGen | 50 | 0 | 25 |
| ML-DSA sigGen | 180 | 0 | 180 |
| ML-DSA sigVer | 90 | 0 | 90 |
| ML-KEM decap | 20 | 0 | 0 |
| ML-KEM dk check | 20 | 0 | 0 |
| ML-KEM ek check | 20 | 0 | 0 |
| ML-KEM encap | 50 | 0 | 0 |
| ML-KEM keyGen | 50 | 0 | 25 |
| ML-KEM other sets | 0 | 0 | 55 |
| SHA2-256 AFT | 512 | 0 | 0 |
| SHA2-256 LDT | 0 | 0 | 4 |
| SHA2-256 MCT | 1 | 0 | 0 |
| SHA2-384 AFT | 132 | 0 | 892 |
| SHA2-384 LDT | 0 | 0 | 4 |
| SHA2-384 MCT | 1 | 0 | 0 |
| SHA2-512 AFT | 1024 | 0 | 0 |
| SHA2-512 LDT | 0 | 0 | 4 |
| SHA2-512 MCT | 1 | 0 | 0 |
| SHA3-256 AFT | 151 | 0 | 1043 |
| SHA3-256 LDT | 0 | 0 | 4 |
| SHA3-256 MCT | 1 | 0 | 0 |
| SHAKE-256 AFT | 143 | 0 | 1005 |
| SHAKE-256 MCT | 1 | 0 | 0 |
| SHAKE-256 VOT | 67 | 0 | 445 |
| X25519 (Wycheproof) | 518 | 0 | 0 |
| **Total** | **4733** | **0** | |

**4,733 test cases passed and 0 failed**, including Kagi's own HMAC_DRBG.

## What was tested

| Area | Vectors | Crate (version) | Used in Kagi for |
|---|---|---|---|
| ML-KEM-768 and ML-KEM-1024 | ACVP keyGen, encapsulation, decapsulation (including 10 implicit-rejection cases), encapsulation- and decapsulation-key checks | `ml-kem` 0.3.4 | X-Wing and MLKEM1024-P384 |
| ML-DSA-65 and ML-DSA-87 | ACVP keyGen, sigGen (deterministic and hedged; pure external interface with context, internal interface, external μ), sigVer | `ml-dsa` 0.1.2 | RFC 10073 composite signatures, remote μ signing |
| AES-128/256-GCM | ACVP (96-bit IV, 128-bit tag) and Wycheproof (including forged tags) | `aes-gcm` 0.11.1 | HPKE, keystore, file encryption |
| SHA-256, SHA-384, SHA-512, SHA3-256, SHAKE256 | ACVP AFT, Monte Carlo (MCT), variable output (SHAKE) | `sha2` 0.11, `sha3` 0.12, `shake` 0.1 | Combiners, HKDF, RFC 10073 pre-hash, seed expansion |
| HMAC-SHA-256/384 | ACVP | `hmac` 0.13 | HKDF |
| HKDF-SHA-256/384 | ACVP KDA HKDF (SP 800-56C Rev. 2), including **hybrid shared secrets** Z ‖ T | `hkdf` 0.13 | HPKE key schedule |
| Ed25519 | ACVP keyGen and sigVer; Wycheproof | `ed25519-dalek` 3.0 (`verify_strict`) | Composite signatures |
| X25519 | Wycheproof (including low-order points) | `x25519-dalek` 3.0 | X-Wing |
| ECDH P-384 | Wycheproof, uncompressed points (including invalid-curve points) | `p384` 0.14 | MLKEM1024-P384 |
| HMAC_DRBG SHA-512 | ACVP, with and without prediction resistance | Kagi's own (`kagi::fips::drbg`) | All randomness under the `fips` feature |

A CI job (`acvp` in `ci.yml`) fetches the pinned vectors and runs the
harness on every pull request, and fails if the harness's crypto crate
versions differ from the ones in `rust/Cargo.lock`. The harness was
checked by tampering with individual expected values; each tampered case
was reported as a failure.

## What was skipped, and why

| Skipped | Reason |
|---|---|
| ML-KEM-512, ML-DSA-44, Ed448 | Kagi does not use them in Rust. |
| HashML-DSA (`preHash`) groups | Kagi and RFC 10073 use pure ML-DSA. |
| AES-GCM with IVs other than 96 bits or tags other than 128 bits | HPKE fixes 96-bit nonces and 128-bit tags. |
| Bit-oriented hash inputs (lengths not a multiple of 8) | Kagi hashes whole bytes only. |
| Large-data hash tests (LDT) | Multi-gigabyte inputs. |
| HKDF groups with other hash functions, and multi-expansion groups | Kagi's HPKE uses HKDF-SHA-256/384 with a single expansion. |
| ECDH P-384 KAS vectors | The ACVP sample file has no P-384 groups; Wycheproof's 790 P-384 cases are used instead. |
| HMAC_DRBG with other hash functions | Kagi's DRBG uses SHA-512 only. |
| Ed25519 signature generation (ACVP) | The sample file defers the expected values to the server. Wycheproof covers signing behaviour through verification. |

## What this does not show

* That Kagi's own compositions (X-Wing and MLKEM1024-P384 combiners,
  HPKE, RFC 10073) are correct: that is shown by the official vectors for
  those standards in [evals.md](evals.md#1-conformance-known-answer-tests).
* Anything about side channels, entropy or self-tests.
* A CAVP certificate. That needs a lab.

## Reproduce

```bash
scripts/fetch_acvp_vectors.sh            # into rust/acvp/vectors
cd rust/acvp && cargo run --release --locked -- vectors
```
