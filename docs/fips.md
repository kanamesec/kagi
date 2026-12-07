# FIPS 140-3: boundary design and gap analysis

**Status: Kagi is not a FIPS 140-3 validated cryptographic module.** No
laboratory has tested it and it holds no CAVP or CMVP certificate. This
page is the design for a future validation and an honest list of what is
missing. It is not a claim of compliance, and a validation is only real
when NIST CMVP publishes the certificate.

If you need a validated module today, keep Kagi's wire formats and run the
cryptography inside a validated HSM or cloud KMS through `kagi::provider`
([key-providers.md](key-providers.md)). Check that service's certificate
for the exact algorithms you use.

## Proposed module

| Item | Design |
|---|---|
| Module name | Kagi Cryptographic Module (the `kagi` Rust crate built with a future `fips` feature) |
| Type | Software module |
| Overall security level | 1 |
| Boundary | The compiled `kagi` library and its statically linked cryptographic dependencies (RustCrypto `ml-kem`, `ml-dsa`, `p384`, `sha2`, `sha3`, `hkdf`, `hmac`, `aes-gcm`; dalek `x25519-dalek`, `ed25519-dalek`). The CLI, the Python package and the key providers are outside the boundary. |
| Operational environment | A general-purpose OS (Linux x86_64 and arm64 first), tested per platform. |
| Entropy | Outside the boundary from the OS. Needs an SP 800-90B Entropy Source Validation (ESV) certificate for the platform's source, or a vendor-affirmed entropy claim the lab accepts. |

## Services in an approved mode

| Service | Algorithm | Standard | Approved status | Notes |
|---|---|---|---|---|
| KEM, Level 5 | ML-KEM-1024 + ECDH P-384, SHA3-256 combiner | FIPS 203; SP 800-56A; SP 800-56C; SP 800-227 | Both components approved | Strongest case for approval. |
| KEM, Level 3 | ML-KEM-768 + X25519 (X-Wing), SHA3-256 combiner | FIPS 203; SP 800-56C; SP 800-227 | ML-KEM approved; X25519 not approved | SP 800-56C allows a hybrid secret when at least one component is from an approved scheme. NIST IR 8547 confirms hybrid ML-KEM + ECDH modules can be validated when one component is approved. Whether the X-Wing combiner fits the SP 800-56C one-step KDF needs the lab's view. |
| Encryption | HPKE: HKDF-SHA256/384, AES-128/256-GCM | SP 800-56C (two-step, HMAC); SP 800-38D | Approved primitives | HPKE's labeled extract/expand must be shown to fit SP 800-56C. AES-GCM nonces are the HPKE base nonce XOR a sequence counter; the lab must accept this under SP 800-38D and the CMVP guidance on GCM IVs (IG C.H). |
| Encryption | ChaCha20-Poly1305 | RFC 8439 | **Not approved** | Disabled in the approved mode. |
| Signatures | Composite ML-DSA-65 + Ed25519 | FIPS 204; FIPS 186-5 | Both components approved | NIST IR 8547 says dual signatures will be accommodated but need careful analysis. ML-DSA-65 alone is approved. |
| Hashing | SHA-256, SHA-384, SHA-512, SHA3-256, SHAKE256 | FIPS 180-4, FIPS 202 | Approved | |
| Key generation | ML-KEM, ML-DSA, P-384, Ed25519 from a seed | FIPS 203, 204, 186-5; SP 800-133 | Approved | Seeds must come from an approved DRBG; see gaps. |

## Gaps to close before going to a lab

Status as of 7 December 2026. "Built" means the code exists and is
tested in this repository; only a laboratory can say whether it meets
FIPS 140-3.

| # | Requirement | Status | Detail |
|---|---|---|---|
| 1 | CAVP certificates for every approved algorithm implementation | **Needs a lab** | Our own run of NIST's ACVP vectors against the exact crates passes every case ([acvp.md](acvp.md)), so we expect no surprises, but that is not a certificate. A lab runs ACVP through the NIST production server. |
| 2 | Approved DRBG (SP 800-90A) | **Built** (`fips` feature) | HMAC_DRBG with SHA-512, 256-bit strength, seeded with 384 bits from the OS plus a 256-bit nonce, reseeded every 2^20 requests. Every random value Kagi uses comes from it: key seeds, the ML-KEM message `m`, X25519 and P-384 ephemeral keys, hedged ML-DSA randomness. Passes all 30 ACVP HMAC_DRBG SHA-512 cases. The **entropy source** is the OS and still needs an SP 800-90B ESV certificate or a lab-accepted claim. |
| 3 | Pre-operational and conditional self-tests | **Built**, except the integrity test | Cryptographic algorithm self-tests run before the first service: SHA-256/384, SHA3-256, SHAKE256, HMAC, HKDF (hybrid secret), AES-256-GCM (including a forged-tag rejection), ML-KEM-768/1024 keyGen, encaps and decaps (implicit rejection), ML-DSA-65 keyGen, sign and verify, Ed25519, ECDH P-384, and the DRBG. Expected values come from NIST ACVP, Wycheproof and RFC 8032, never from Kagi's own output (`scripts/make_fips_kats.py`; CI checks they still match the pinned vectors). Corrupting any one value makes its test fail. **The software integrity test is not built**: for a library linked into the customer's binary, the lab must agree how integrity is checked. |
| 4 | Pairwise consistency tests on key generation | **Built** | KEM keys: encapsulate to the new key and decapsulate. Signing keys: sign and verify. A failure enters the error state. |
| 5 | Error state | **Built** | After any self-test or pairwise-test failure, every service returns `Error::SelfTestFailed` and verification returns false, until the process restarts. Running the self-tests again cannot clear it. Tested in its own process (`tests/fips_error_state.rs`). |
| 6 | Approved service indicator | **Built** | `kagi::fips::last_service_approved()` per thread. Approved: MLKEM1024-P384, HPKE over it with AES-GCM, the composite signature. Not approved: ChaCha20-Poly1305 and X-Wing (X25519 is not approved; a lab may decide the hybrid qualifies under SP 800-56C, and the indicator would change then). |
| 7 | Zeroisation | Partly | Secrets are zeroised on drop, including the DRBG state. The Critical Security Parameter table in [fips-security-policy.md](fips-security-policy.md) lists every secret; a lab must confirm the compiler keeps no copies. |
| 8 | Roles, services and authentication | Drafted | Level 1 roles and the service table are in the draft Security Policy. |
| 9 | Security Policy document | **Drafted** | [fips-security-policy.md](fips-security-policy.md), following the FIPS 140-3 / SP 800-140B section order. A lab will rewrite parts of it. |
| 10 | Approved-only operation | Indicator, not removal | Non-approved services stay available and are flagged by the indicator, which FIPS 140-3 allows. Applications that must refuse them can use the `level5` or `cnsa2-transition` policy profiles. |
| 11 | Python package | Outside the module | For FIPS use, run pyca/cryptography on a validated OpenSSL FIPS provider build that supports ML-KEM and ML-DSA, or call the Rust module. |

Build and test with:

```bash
cd rust
cargo test --features fips,hazmat          # self-tests, indicator, error state
cargo run --release --manifest-path acvp/Cargo.toml -- acvp/vectors   # after scripts/fetch_acvp_vectors.sh
```

What still needs people outside the project: the lab engagement (items
1, 8 and 9), an entropy-source decision, and the integrity-test design.
The lab tests the module and submits it to CMVP, which reviews it and
issues the certificate. Timelines and fees vary by lab, so ask an
accredited lab for a quote and plan for the CMVP queue.

## What a buyer can claim today

* "Uses the NIST-standard post-quantum algorithms (FIPS 203 ML-KEM and
  FIPS 204 ML-DSA) in hybrid with established classical algorithms, using
  IETF-standard constructions, and passes the official test vectors."
* **Not**: "FIPS 140-3 validated", "FIPS compliant" or "FIPS certified".

## Sources

* NIST SP 800-227, Recommendations for Key-Encapsulation Mechanisms, section 4.6 (approved key combiners).
* NIST IR 8547, Transition to Post-Quantum Cryptography Standards (final, 27 October 2026), section on hybrid schemes.
* NIST SP 800-56C Rev. 2, section 2 (hybrid shared secret Z' = Z ‖ T).
* FIPS 140-3 and the CMVP Implementation Guidance.
