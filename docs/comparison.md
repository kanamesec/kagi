# Comparison: Rasen alongside RSA, AES, ML-KEM, ML-DSA, SLH-DSA and KAZ

All numbers below are from the same Apple Silicon machine, OpenSSL 3.6.3,
unless noted. They are engineering measurements, not a controlled
cross-library benchmark. Security levels are NIST categories.

## First: these are not all the same kind of thing

- **AES** encrypts bulk data. It does not establish keys or prove identity.
- **RSA** can do key transport and signatures, but it is classical.
- **X25519 / Ed25519 / ECDSA** are classical key agreement / signatures.
- **Kyber / ML-KEM** is a key encapsulation mechanism (KEM).
- **ML-DSA / SLH-DSA / Falcon** are post-quantum signatures.
- **Rasen** is a hybrid KEM and a hybrid signature; it is not a bulk cipher.

A real protocol uses a KEM to agree a key, then AES-GCM to encrypt data. Asking
"AES or Kyber?" is like asking "engine or steering wheel?".

## Roles and quantum posture

| Scheme | Role | Hardness assumption | Quantum-safe? | Standard / status |
|---|---|---|---|---|
| AES-256-GCM | bulk AEAD | PRP / ideal cipher | **Yes**, with 256-bit keys (Grover halves margin) | FIPS 197 / SP 800-38D |
| AES-128-GCM | bulk AEAD | PRP / ideal cipher | Yes (NIST Category 1); AES-256 preferred for extra margin | FIPS 197 / SP 800-38D |
| RSA-2048/3072/4096 | key transport, signatures | integer factorization | **No** (Shor) | PKCS#1, legacy |
| X25519 | key agreement | CDH on Curve25519 | **No** | RFC 7748 |
| Ed25519 | signature | ECDLP on Edwards25519 | **No** | RFC 8032 |
| ECDSA P-256 | signature | ECDLP on P-256 | **No** | FIPS 186-5 |
| ML-KEM-768 (Kyber) | KEM | Module-LWE | **Yes** | FIPS 203, NIST Level 3 |
| ML-KEM-1024 | KEM | Module-LWE | **Yes** | FIPS 203, NIST Level 5 |
| ML-DSA-65 | signature | Module-LWE/SIS | **Yes** | FIPS 204, NIST Level 3 |
| SLH-DSA-128s | signature | hash functions | **Yes** | FIPS 205, NIST Level 1 |
| Falcon-512 | signature | NTRU lattice | **Yes** | selected, standard pending |
| Rasen-768 | hybrid KEM | ML-KEM-768 **or** X25519 | Only via ML-KEM-768 (X25519 is not quantum-safe) | this repo, experimental |
| Rasen-Sign | hybrid signature | ML-DSA-65 **or** Ed25519 | Only via ML-DSA-65 (Ed25519 is not quantum-safe) | this repo, experimental |
| KAZ-KEM / KAZ-SIGN | KEM / signature | DLP in a primorial-modulus group | Practical attacks published (ePrint 2026/064) | MySEAL 2.0 |

## Sizes

| Scheme | Public key | Ciphertext or signature | Shared secret / key |
|---|---:|---:|---:|
| AES-256-GCM | 32 B key | 16 B tag (+ nonce 12 B) | 32 B |
| RSA-2048 | 256 B | 256 B | 32 B (if used as KEM) |
| RSA-4096 | 512 B | 512 B | 32 B |
| X25519 | 32 B | 32 B (ephemeral share) | 32 B |
| Ed25519 | 32 B | 64 B | — |
| ECDSA P-256 | 64 B (uncompressed) | ~64 B DER | — |
| ML-KEM-768 | 1,184 B | 1,088 B | 32 B |
| ML-KEM-1024 | 1,568 B | 1,568 B | 32 B |
| ML-DSA-65 | 1,952 B | 3,309 B | — |
| SLH-DSA-128s | 32 B | 7,856 B | — |
| SLH-DSA-128f | 32 B | 17,088 B | — |
| Falcon-512 | 897 B | 666 B | — |
| Rasen-768 v1 | 1,220 B framed | 1,156 B framed (incl. 32 B tag) | 32 B |
| Rasen-Sign | 1,988 B framed | 3,417 B framed | — |
| KAZ-KEM | see KAZ specification | see KAZ specification | — |
| KAZ-SIGN | see KAZ specification | see KAZ specification | — |

## Speed

Medians from the C harness for Rasen and ML-KEM/ML-DSA; OpenSSL `speed` for
RSA/AES/classical/SLH-DSA. "—" means not applicable.

| Scheme | Keygen | Encaps / sign | Decaps / verify |
|---|---:|---:|---:|
| AES-256-GCM | — | ~9.6 GB/s (16 KiB blocks) | ~9.6 GB/s |
| RSA-2048 | 25.2 ms | 0.336 ms (sign) | 0.009 ms (verify) |
| RSA-4096 | 292.7 ms | 2.087 ms (sign) | 0.031 ms (verify) |
| X25519 | 16.8 µs | 18.8 µs (derive) | 18.8 µs |
| Ed25519 | — | 15.8 µs (sign) | 39.2 µs (verify) |
| ECDSA P-256 | — | 10.4 µs (sign) | 30.9 µs (verify) |
| ML-KEM-768 | 26.5 µs | 16.1 µs | 24.9 µs |
| ML-DSA-65 | 77.0 µs | 301.5 µs | 72.3 µs |
| SLH-DSA-128s | 16.4 ms | 127.9 ms | 0.128 ms |
| SLH-DSA-128f | 0.258 ms | 6.19 ms | 0.365 ms |
| Rasen-768 v1 | 39.6 µs | 53.7 µs | 45.7 µs |
| Rasen-Sign | 95.6 µs | 314.9 µs | 111.8 µs |
| KAZ-KEM | not measured | not measured | not measured |
| KAZ-SIGN | not measured | not measured | not measured |

AES throughput depends heavily on message size: ~160 MB/s at 16-byte inputs,
~2.2 GB/s at 256-byte inputs, ~5.3 GB/s at 1 KiB, ~9.6 GB/s at 16 KiB. The
per-packet overhead is real; that is why bulk ciphers are not used as KEMs.

## Direct comparisons

### RSA vs ML-KEM-768

| | RSA-2048 | RSA-4096 | ML-KEM-768 |
|---|---:|---:|---:|
| Quantum-safe | No | No | **Yes** |
| Public key | 256 B | 512 B | 1,184 B |
| Ciphertext | 256 B | 512 B | 1,088 B |
| Keygen | 25.2 ms | 292.7 ms | **0.027 ms** |
| Decaps | 0.341 ms | 2.13 ms | **0.025 ms** |

RSA is compact and has fast verification, but it is quantum-broken and slow at
keygen/decryption. ML-KEM is ~1,000× faster at keygen and ~10–90× faster at
decapsulation, at the cost of ~4–5× larger keys/ciphertexts. That is a good
trade for most protocols.

### AES vs ML-KEM

AES-256-GCM is the right tool for bulk data. It is quantum-resistant with a
256-bit key, and it is thousands of times faster than any public-key operation.
But AES cannot establish a key with a stranger. ML-KEM establishes the key;
AES spends it. Use both.

### Kyber vs ML-KEM

"Kyber" is the NIST submission family; **ML-KEM** is the final standard
(FIPS 203). ML-KEM-768 is the standardized close relative of Kyber-768. When
someone says "Kyber is broken" based on a 2026 preprint, check whether the
claim survived review; the ML-KEM standard has years of public cryptanalysis
behind it.

### Rasen vs raw ML-KEM-768

Rasen adds X25519, transcript binding, context binding, and key confirmation:

- ciphertext: 1,088 B → 1,156 B (+68 B, includes the 32 B confirmation tag)
- public key: 1,184 B → 1,220 B (+36 B)
- encaps: 16.1 µs → 53.7 µs (3.3×)
- decaps: 24.9 µs → 45.7 µs (1.8×)

What the overhead buys: against a quantum attacker, Rasen is exactly as
strong as ML-KEM-768 alone, because X25519 falls to Shor's algorithm. The
classical strand is a hedge in case ML-KEM-768, or its implementation, breaks
*before* large quantum computers exist. That is the double helix: a second
strand for resilience, not a new hardness assumption.

### Rasen-Sign vs raw ML-DSA-65

- signature: 3,309 B → 3,417 B (+108 B)
- public key: 1,952 B → 1,984 B (+32 B)
- sign: 301.5 µs → 314.9 µs (1.04×)
- verify: 72.3 µs → 111.8 µs (1.55×)

The extra Ed25519 signature is cheap insurance. The verification cost is the
price of checking two independent signatures.

### SLH-DSA vs ML-DSA

SLH-DSA-128s has a tiny 32-byte public key but a 7,856-byte signature and a
**127.9 ms** signing time. SLH-DSA-128f trades a 17,088-byte signature for a
6.19 ms sign. ML-DSA-65 sits in the middle: 1,952-byte public key, 3,309-byte
signature, ~300 µs sign. SLH-DSA is the conservative hash-based fallback; ML-DSA
is the practical default.

### Different design approaches: Rasen, ML-KEM and KAZ

| | Rasen-768 | ML-KEM-768 | KAZ-KEM |
|---|---|---|---|
| Approach | hybrid of standard schemes | lattice (Module-LWE) | new algebraic construction |
| Hardness assumption | ML-KEM-768 (PQ); X25519 as classical hedge | Module-LWE | DLP in a primorial-modulus group |
| Public cryptanalysis | inherits ML-KEM's; combiner is new and unreviewed | years, NIST process | ePrint 2026/064 and 2026/188 report practical attacks |
| Standard | none (research) | FIPS 203 | MySEAL 2.0 |

New constructions can offer smaller sizes or faster operations, but they
need time under public cryptanalysis before deployment. Rasen takes the other
route: reuse primitives that have had that scrutiny, and put the new work in
how they are combined.

## What to use

| Need | Use | Avoid |
|---|---|---|
| Bulk encryption | AES-256-GCM or ChaCha20-Poly1305 | — |
| Quantum-safe key exchange | ML-KEM-768/1024, optionally hybrid with X25519 | RSA, X25519 alone |
| Quantum-safe signatures | ML-DSA-65, SLH-DSA where conservative | RSA, ECDSA, Ed25519 alone |
| Smallest PQ signature | Falcon-512 (standard pending, complex) | Unreviewed constructions |
| Conservative hash-based signature | SLH-DSA-128s/f | — |
| Certified deployment | FIPS 140-3 validated module with ML-KEM/ML-DSA | Rasen research code |

## Caveats

- NIST levels are targets, not proofs.
- The benchmarks are one machine and one OpenSSL build.
- "Quantum-safe" for AES-256 assumes Grover is the best attack; it halves the
  effective key search margin, so 256-bit keys are the conservative choice.
- Rasen is research code, not audited, not constant-time, not certified.
- Rasen, ML-KEM-768, ML-DSA-65, X25519 rows: Rasen C harness on an Apple
  M4 Pro, OpenSSL 3.6.3, 3,000 iterations, medians
  (`bench/results/rasen_bench.json`). Other rows: earlier `openssl speed` runs.
- The fairest baseline for Rasen-768 is X-Wing / X25519MLKEM768, not raw
  ML-KEM; Rasen should be within a few microseconds of those.
- KAZ figures are not measured here; see the KAZ specification and the
  published cryptanalysis.
