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

| # | Requirement | Today | Work needed |
|---|---|---|---|
| 1 | CAVP certificates for every approved algorithm implementation | None. The RustCrypto and dalek crates have no CAVP certificates. Our own run of NIST's ACVP vectors against the exact crates passes 4,703 of 4,703 cases ([acvp.md](acvp.md)), so we expect no surprises, but that is not a certificate. | A lab runs ACVP through the NIST production server for each algorithm as built in Kagi. |
| 2 | Approved DRBG (SP 800-90A) seeded from a validated entropy source | Uses the OS RNG directly | Add an HMAC-DRBG or CTR-DRBG in the boundary, fed by the OS source, with health tests. |
| 3 | Pre-operational and conditional self-tests | None at start-up | Cryptographic algorithm self-tests (known-answer tests) before first use of each algorithm, plus a software integrity test (HMAC-SHA-256 over the module). |
| 4 | Pairwise consistency tests on key generation | Not run on KEM or signature keygen | Add a PCT after every keygen. Signing already verifies each signature before release, which is close but is not the keygen PCT. |
| 5 | Error state | Errors are returned per call | A module-wide error state after any self-test failure, which refuses all cryptographic services until reset. |
| 6 | Approved service indicator | None | An API that tells the caller whether the last service ran in an approved mode. |
| 7 | Zeroisation | Secrets are zeroised on drop (`zeroize`) | Document every secret's lifecycle (Critical Security Parameters) for the Security Policy, and confirm the compiler does not keep copies. |
| 8 | Roles, services and authentication | Not defined | Level 1 needs roles (Crypto Officer, User) and a service table; no authentication at Level 1. |
| 9 | Security Policy document | None | The public Security Policy NIST publishes with the certificate. |
| 10 | Approved-only build | All suites are always available | A `fips` feature that removes ChaCha20-Poly1305 and anything else not approved, or marks it with the service indicator. |
| 11 | Python package | Uses pyca/cryptography | Outside the module. For FIPS use, run pyca on a validated OpenSSL FIPS provider build that supports ML-KEM and ML-DSA, or call the Rust module. |

Items 2 to 6 and 10 are code we can write. Items 1, 8 and 9 need a lab
engagement. The lab tests the module and submits it to CMVP, which
reviews it and issues the certificate. Timelines and fees vary by lab,
so ask an accredited lab for a quote and plan for the CMVP queue.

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
