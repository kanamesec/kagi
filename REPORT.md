# Rasen technical report

**Version:** 0.1.0a1 (Rasen-768 v1, Rasen-Sign v1) · **Date:** 2026-11-30
**Status:** experimental research. No formal proof, no third-party audit, no
side-channel evaluation. Not for production.

---

## 1. Summary

Rasen is a two-strand post-quantum suite inspired by the DNA double helix:
two complementary strands, bound together, proofread against each other.

- **Rasen-768** binds an ML-KEM-768 strand and an X25519 strand with a SHA3-256
  combiner over both public keys, both ciphertexts and a caller context. The
  ciphertext carries a confirmation tag; the receiver rejects anything that
  does not check out.
- **Rasen-Sign** has an ML-DSA-65 strand and an Ed25519 strand signing the same
  domain-separated message. Both must verify.

Rasen introduces no new hardness assumption. Against a quantum attacker its
security is that of ML-KEM-768 / ML-DSA-65 (FIPS 203 / 204). The classical
strand is a hedge in case a lattice primitive, or its implementation, breaks
before large quantum computers exist. What is new, and what we invite people
to attack, is the combiner, the encodings and the code.

| Question | Answer |
|---|---|
| Is Rasen a new hardness assumption? | No. It is a hybrid of NIST-standard and well-studied schemes. |
| Where does post-quantum security come from? | ML-KEM-768 and ML-DSA-65. |
| What does the classical strand add? | Protection against a classical break of the lattice strand, before quantum computers. |
| Is it proven secure? | No. It has a reduction argument (§4), not a proof or audit. |
| Is it production-ready? | No. |

## 2. Design principles

1. **Use assumptions that have survived public cryptanalysis.** ML-KEM and
   ML-DSA have had years of review in the NIST process.
2. **Two strands.** Pair a post-quantum primitive with a classical one, so a
   single unexpected break is survivable while quantum computers do not exist.
3. **Bind the transcript.** Hash both public keys and both ciphertexts into the
   key derivation to prevent mix-and-match and unknown-key-share attacks.
4. **Bind the context.** Include a protocol context so outputs cannot be
   replayed across protocols.
5. **Proofread.** A confirmation tag turns a mismatch or tampering into an
   explicit rejection.
6. **Measure and publish.** Sizes, timings, test vectors and failure cases.
7. **State limitations.** No proof, audit or side-channel claims we cannot
   back.

The biology is the structure, not the security. Biology's robustness comes
from redundancy and error correction, and that is what Rasen borrows.

## 3. Specification

The normative specification, with exact encodings, is
[docs/design.md](docs/design.md). In brief (`lp` = 4-byte length prefix, every
field after a label is length-prefixed):

```
Rasen-768 v1
  tr  = H("RASEN-768/v1/transcript", context, pk_mlkem, pk_x25519, ct_mlkem, pk_eph)
  prk = H("RASEN-768/v1/combine", ss_mlkem, ss_x25519, tr)
  key = H("RASEN-768/v1/key", prk)        tag = H("RASEN-768/v1/confirm", prk)
  ct  = "RSC1" || ct_mlkem || pk_eph || tag                         1156 B

Rasen-Sign v1
  pk_hash = H("RASEN-SIGN/v1/pk", pk_mldsa, pk_ed25519)
  M       = "RASEN-SIGN/v1/msg" || lp(pk_hash) || lp(context) || message
  sig     = "RSG1" || pk_hash || ML-DSA-65.Sign(M) || Ed25519.Sign(M)  3417 B
```

Rasen-768 is in the same family as X-Wing
([draft-connolly-cfrg-xwing-kem](https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/)).
It also binds the ML-KEM ciphertext and public key and a caller context, and
adds a confirmation tag. It is not wire-compatible with X-Wing or the TLS
`X25519MLKEM768` group.

## 4. Claims ledger

| Claim | Evidence | Status |
|---|---|---|
| Rasen-768 is IND-CCA2 against quantum attackers if ML-KEM-768 is | Combiner with transcript binding (dual-PRF argument, ROM) | **Argued, not proved** |
| Rasen-768 is IND-CCA2 against classical attackers if ML-KEM-768 or X25519 is | Same | **Argued, not proved** |
| Rasen-Sign is EUF-CMA against quantum attackers if ML-DSA-65 is | Both signatures required over one domain-separated message | **Argued, not proved** |
| Rasen-Sign is EUF-CMA against classical attackers if ML-DSA-65 or Ed25519 is | Same | **Argued, not proved** |
| Context, transcript and key binding work as specified | `tests/test_kem.py`, `tests/test_sign.py` | **Tested** |
| Tampering any ciphertext region, wrong key, wrong context, low-order X25519 points are rejected uniformly | `tests/test_kem.py` | **Tested** |
| A public key alone cannot decapsulate or sign | `tests/test_key_separation.py` | **Tested** |
| C and Python encodings agree | `bench/crosscheck.py` | **Tested** |
| Known-answer vectors reproduce | `tests/test_vectors.py` | **Tested** |
| Side-channel resistance | Not evaluated | **No claim** |
| Production readiness | Research code | **No** |
| The DNA fingerprint adds security | Display only | **No claim** |

### What would break Rasen

- Against a quantum attacker: a break of ML-KEM-768 (KEM) or ML-DSA-65
  (signature).
- Against a classical attacker: a break of both strands of a pair.
- A flaw in the combiner, transcript/context binding, encodings or
  confirmation check.
- An implementation or side-channel flaw. Not evaluated.

## 5. Performance

Rasen-768 v1 / Rasen-Sign v1. Apple M4 Pro, macOS 26.6, OpenSSL 3.6.3, C
harness, 3,000 iterations, medians. Timings include parsing the ephemeral key
and the tag check (decaps) and building `pk_hash` and `M` (sign/verify).
Raw data: `bench/results/rasen_bench.json`. Measured on the last pre-rename
build, which runs the same code with differently named labels of equal length.

| Operation | ML-KEM-768 | X25519 | Rasen-768 | Rasen / ML-KEM |
|---|---:|---:|---:|---:|
| keygen | 26.5 µs | 16.8 µs | 39.6 µs | 1.49× |
| encapsulate | 16.1 µs | 18.8 µs (derive) | 53.7 µs | 3.34× |
| decapsulate | 24.9 µs | 18.8 µs (derive) | 45.7 µs | 1.83× |

| Operation | ML-DSA-65 | Rasen-Sign | Rasen / ML-DSA |
|---|---:|---:|---:|
| keygen | 77.0 µs | 95.6 µs | 1.24× |
| sign | 301.5 µs | 314.9 µs | 1.04× |
| verify | 72.3 µs | 111.8 µs | 1.55× |

ML-DSA signing uses rejection sampling, so its time varies per signature:
p95 is about 3× the median (939 µs for ML-DSA-65, 943 µs for Rasen-Sign).

Sizes: Rasen-768 public key 1,220 B, ciphertext 1,156 B, shared secret
32 B. Rasen-Sign public key 1,988 B, signature 3,417 B.

The encapsulation overhead is the sum of ML-KEM encaps, an ephemeral X25519
keygen and derive, and four SHA3-256 calls. The fairer baseline for Rasen-768
is X-Wing / X25519MLKEM768, which do similar work.

![Rasen-768 overhead](bench/results/rasen_perf.png)

## 6. Related work: smooth-order groups (KAZ)

The KAZ schemes (KAZ-KA, KAZ-KEM, KAZ-SIGN) take a different route from
Rasen: a new algebraic construction rather than a hybrid of standard
primitives. Huang, Li, Yu and Zhou (IACR ePrint 2026/064) report practical
key-recovery attacks on KAZ-KA, KAZ-KEM and KAZ-SIGN v2.0 and a forgery on
KAZ-SIGN v1.6.4, rooted in arithmetic modulo a primorial `N`, whose group
order `phi(N) = prod(p_i - 1)` is smooth. Hu, Zhang and Zhou (ePrint
2026/188) give a simplified lattice construction for the signature attack.

As an independent check of the KEM part, `src/rasen/kaz.py` models the same
algebraic structure with synthetic parameters (not the published parameter
sets or any implementation). Pohlig–Hellman over the small factors of
`phi(N)` plus CRT recovers a working (usually equivalent) key:

| N bits | primes | largest prime | median | worst | recovered |
|---:|---:|---:|---:|---:|---:|
| 134 | 26 | 103 | 0.18 ms | 0.20 ms | 31/31 |
| 256 | 43 | 193 | 0.51 ms | 0.54 ms | 31/31 |
| 517 | 75 | 383 | 1.66 ms | 2.36 ms | 31/31 |
| 1,028 | 131 | 743 | 7.19 ms | 352.72 ms | 31/31 |
| 2,056 | 233 | 1,481 | 23.25 ms | 25.04 ms | 31/31 |
| 4,103 | 418 | 2,897 | 125.18 ms | 177.32 ms | 31/31 |

Cost grows with the sum of the small primes, not with the size of `N`. The
1,028-bit worst case is candidate-ordering variance. Details:
[docs/kaz-teardown.md](docs/kaz-teardown.md). The published papers, not this
model, are the authoritative results on the actual schemes.

The general lesson, which applies to Rasen as much as anything: new
constructions need time under public cryptanalysis before deployment.

![Key recovery vs modulus size (model)](bench/results/kaz_scaling.png)

## 7. Reproduction

```bash
pip install -e ".[dev]"
pytest -q                                  # 56 tests
python3 bench/bench_kaz.py --trials 31
make -C c OPENSSL_PREFIX=<OpenSSL 3.6+>
python3 bench/crosscheck.py
./c/rasen_bench --iters 3000 | tee bench/results/rasen_bench.json
python3 bench/plot.py
```

## 8. Limitations

1. **No formal proof.** The security argument is a standard hybrid argument
   plus domain separation.
2. **No third-party audit.**
3. **No side-channel testing.** Constant-time behaviour is whatever OpenSSL
   provides; Python cannot reliably wipe secrets.
4. **Benchmarks:** one machine (Apple M4 Pro), one OpenSSL build.
5. **KAZ model:** synthetic parameters with the same structure.
6. **DNA layer is display only.** It should not be described as "DNA
   cryptography".
7. **No certification.** Not FIPS 140-3 validated, not MySEAL-listed.

## 9. References

1. Z. Huang, C. Li, Y. Yu, X. Zhou, "Breaking the KAZ Suite: Practical Key
   Recovery Attacks on MySEAL 2.0's Post-Quantum Candidates," IACR ePrint
   2026/064 — https://eprint.iacr.org/2026/064
2. Y. Hu, C. Zhang, G. Zhou, "A Visit to KAZ Attack: Finding a Minor Flaw and
   a Simplified Lattice Construction," IACR ePrint 2026/188 —
   https://eprint.iacr.org/2026/188
3. NIST FIPS 203, ML-KEM — https://csrc.nist.gov/pubs/fips/203/final
4. NIST FIPS 204, ML-DSA — https://csrc.nist.gov/pubs/fips/204/final
5. NIST FIPS 202, SHA-3 — https://csrc.nist.gov/pubs/fips/202/final
6. RFC 7748, X25519 — https://www.rfc-editor.org/rfc/rfc7748
7. RFC 8032, Ed25519 — https://www.rfc-editor.org/rfc/rfc8032
8. X-Wing KEM draft —
   https://datatracker.ietf.org/doc/draft-connolly-cfrg-xwing-kem/
9. CyberSecurity Malaysia, MySEAL overview —
   https://www.cybersecurity.my/portal-main/services/myseal-overview
