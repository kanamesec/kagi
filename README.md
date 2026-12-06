<div align="center">

<img src="docs/assets/hero.svg" alt="Rasen 螺旋: two-strand post-quantum key exchange and signatures, modelled on DNA" width="100%">

[![CI](https://github.com/kanamesec/rasen/actions/workflows/ci.yml/badge.svg)](https://github.com/kanamesec/rasen/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/rasen.svg)](https://pypi.org/project/rasen/)
[![Python](https://img.shields.io/pypi/pyversions/rasen.svg)](https://pypi.org/project/rasen/)
[![Rust](https://img.shields.io/badge/rust-forbid(unsafe)-E5402A.svg)](rust/)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Website](https://img.shields.io/badge/web-kanamesec.com%2Frasen-0B1020.svg)](https://kanamesec.com/rasen/)

**[Website](https://kanamesec.com/rasen/)** ·
**[Spec](docs/design.md)** ·
**[Threat model](docs/threat-model.md)** ·
**[Benchmarks](#performance)** ·
**[Rust crate](rust/)** ·
**[Help break it](#help-break-it)**

</div>

Rasen pairs the NIST post-quantum standards with the best-studied classical
curves and binds them into one key exchange and one signature. Every byte of
both strands, both parties' keys and your protocol context goes through a
single SHA3-256 transcript, so nothing can be swapped, stripped or replayed
without the receiver noticing.

<img src="docs/assets/at-a-glance.svg" alt="At a glance: 1,156 B ciphertext, 53.7 µs encapsulate, 3 implementations, 85 tests, Rust verify 2x faster, 0 new hardness assumptions" width="100%">

> [!IMPORTANT]
> **Alpha (v0.1.0a1): built on NIST standards, open for public cryptanalysis.**
> The post-quantum strand is ML-KEM-768 (FIPS 203) and ML-DSA-65 (FIPS 204),
> so Rasen adds no new hardness assumption. This release has been through a
> full security review with every finding fixed, ships three implementations
> (Python, Rust, C) cross-checked against each other, and is covered by 85 tests plus
> known-answer vectors. What it has **not** had yet is public third-party
> cryptanalysis or a formal audit. That is why it is open: please try to break
> it. Until it has had that scrutiny, use it for research, prototypes and
> evaluation rather than production systems.

## Why "Rasen"

*Rasen* (螺旋, "RAH-sen") is Japanese for **helix**. DNA's double helix,
*nijū rasen* (二重螺旋), survives damage because it has two complementary
strands, bound together and proofread against each other. Rasen gives
post-quantum cryptography the same structure:

| DNA | Rasen |
|---|---|
| Two complementary strands | A post-quantum strand (ML-KEM / ML-DSA) and a classical strand (X25519 / Ed25519) run side by side |
| Base pairs bind the strands | A SHA3-256 combiner binds both strands, both parties' keys and the protocol context |
| Proofreading catches copy errors | A confirmation tag rejects tampered or mismatched ciphertexts |
| Codons make sequences readable | The handshake transcript renders as A/C/G/T codons for side-by-side comparison |

Biology shapes the design; the security comes from the standards underneath.
Rasen is an honest **hybrid**: it is exactly as strong as its post-quantum
strand against a quantum attacker, and stronger than either strand alone
against today's attackers.

## Architecture

<img src="docs/assets/architecture.svg" alt="Rasen-768 architecture: ML-KEM-768 and X25519 feed a SHA3-256 transcript and combiner that output a 32-byte session key and a 32-byte confirmation tag" width="100%">

**Rasen-768 (KEM)**, ML-KEM-768 + X25519:

```text
tr  = H("RASEN-768/v1/transcript", ctx, pk_mlkem, pk_x25519, ct_mlkem, pk_eph)
prk = H("RASEN-768/v1/combine",    ss_mlkem, ss_x25519, tr)
key = H("RASEN-768/v1/key",        prk)            # 32-byte shared secret
tag = H("RASEN-768/v1/confirm",    prk)            # sent in the ciphertext
```

`H` is SHA3-256 over a label followed by length-prefixed fields. Decapsulation
recomputes the tag and compares it in constant time; every failure (bad
length, bad magic, low-order point, wrong tag, wrong context) raises the same
`DecapsulationError`, so errors leak nothing about which check failed.

**Rasen-Sign**, ML-DSA-65 + Ed25519: both schemes sign one domain-separated
message, and both must verify.

```text
pk_hash = H("RASEN-SIGN/v1/pk", pk_mldsa, pk_ed25519)
M       = "RASEN-SIGN/v1/msg" || lp(pk_hash) || lp(ctx) || msg
sig     = "RSG1" || pk_hash || ML-DSA-65.sign(M) || Ed25519.sign(M)   # length-framed
```

Binding `pk_hash` into `M` stops a valid strand from being lifted onto a
different key. The full byte-level spec is in [docs/design.md](docs/design.md).

### Wire format

| Object | Layout | Size |
|---|---|---:|
| Rasen-768 public key | `"RPK1"` · ML-KEM-768 pk (1,184) · X25519 pk (32) | **1,220 B** |
| Rasen-768 ciphertext | `"RSC1"` · ML-KEM-768 ct (1,088) · ephemeral X25519 (32) · tag (32) | **1,156 B** |
| Rasen-768 private key | `"RSK1"` · ML-KEM seed (64) · X25519 sk (32) | 100 B |
| Shared secret | SHA3-256 output | 32 B |
| Rasen-Sign public key | `"RSP1"` · ML-DSA-65 pk (1,952) · Ed25519 pk (32) | **1,988 B** |
| Rasen-Sign signature | `"RSG1"` · pk_hash (32) · ML-DSA-65 sig (3,309) · Ed25519 sig (64), each length-framed | **3,417 B** |
| Rasen-Sign private key | `"RSS1"` · ML-DSA seed (32) · Ed25519 seed (32) | 68 B |

Every object starts with a 4-byte magic, so a key can never be parsed as a
ciphertext or a signature by accident.

## Performance

Apple M4 Pro, macOS, OpenSSL 3.6.3, C harness, 3,000 iterations, medians
([raw data](bench/results/rasen_bench.json)).

<img src="docs/assets/bench-m4.png" alt="Benchmark: Rasen vs the standard alone on Apple M4 Pro" width="100%">

| Operation | ML-KEM-768 | **Rasen-768** | | ML-DSA-65 | **Rasen-Sign** |
|---|---:|---:|---|---:|---:|
| keygen | 26.5 µs | **39.6 µs** | | 77.0 µs | **95.6 µs** |
| encaps / sign | 16.1 µs | **53.7 µs** | | 301.5 µs | **314.9 µs** |
| decaps / verify | 24.9 µs | **45.7 µs** | | 72.3 µs | **111.8 µs** |

The second strand costs tens of microseconds per operation: a full
encapsulate plus decapsulate takes about 0.1 ms, roughly 10,000 per second
on one core. Signing overhead is under 5%.

### Rust vs Python

Same 4-vCPU Xeon VM, Criterion medians for Rust, `pyca/cryptography` on
OpenSSL for Python. The Rust crate needs no OpenSSL at all.

<img src="docs/assets/bench-rust-python.png" alt="Benchmark: Rust crate vs Python package on the same VM" width="100%">

## How it compares

<img src="docs/assets/sizes.png" alt="Bytes on the wire: public key plus ciphertext or signature" width="100%">

| | ML-KEM-768 alone | X-Wing | X25519MLKEM768 (TLS) | **Rasen-768** |
|---|:---:|:---:|:---:|:---:|
| Post-quantum strand | ML-KEM-768 | ML-KEM-768 | ML-KEM-768 | ML-KEM-768 |
| Classical strand | none | X25519 | X25519 | X25519 |
| Public key + ciphertext | 2,272 B | 2,336 B | 2,336 B | 2,376 B |
| Binds caller's context | no | no | via TLS | **yes** |
| Key-confirmation tag | no | no | via TLS Finished | **yes** |
| Typed, versioned encodings | no | no | no | **yes** |
| Matching hybrid signature | no | no | no | **Rasen-Sign** |
| Standards status | FIPS 203 | IETF draft | IETF draft, deployed | Research alpha |

X-Wing and the TLS hybrid group are excellent and widely reviewed; if you
are inside TLS, use them. Rasen targets protocols that need a standalone,
self-describing hybrid KEM **and** signature with context binding built in.
More detail, including RSA, AES and SLH-DSA, in
[docs/comparison.md](docs/comparison.md).

## Security properties

| Attacker | Rasen-768 is secure if | Rasen-Sign is secure if |
|---|---|---|
| Has a large quantum computer | ML-KEM-768 is secure | ML-DSA-65 is secure |
| Classical only (today) | ML-KEM-768 **or** X25519 is secure | ML-DSA-65 **or** Ed25519 is secure |

| Property | How | Evidence |
|---|---|---|
| IND-CCA2 / EUF-CMA under the strand assumptions | Combiner, transcript binding, dual signature | Argued; formal proof is future work |
| A public key alone cannot decrypt or sign | Separate key types (compile-time in Rust) | Tested in Python and Rust |
| Context and transcript binding | SHA3-256 over length-prefixed fields | Tested, KATs |
| Tamper detection in every ciphertext field | Confirmation tag, constant-time compare | Tested field by field |
| No cross-key signature substitution | `pk_hash` inside the signed message | Tested |
| Low-order X25519 points rejected | Explicit check | Tested |
| Uniform errors | One `DecapsulationError` for every failure | Tested |
| Secrets wiped from memory | `zeroize` on drop | Rust only; Python can't guarantee it |
| Constant-time / side-channel resistance | Inherited from the primitive libraries | Not independently measured yet |

Full threat model, failure modes and non-goals:
[docs/threat-model.md](docs/threat-model.md).

### Verification so far

- **Security review:** 10 findings (1 high, 4 medium, 4 low, 1 info), all
  fixed with regression tests.
- **Three implementations, one wire format:** Rust and Python interoperate
  live in both directions (KEM and signatures, plus tamper rejection), and
  the C harness matches Python byte-for-byte on the combiner and signed
  message encodings.
- **Known-answer vectors** in [`tests/vectors/rasen_kat.json`](tests/vectors/rasen_kat.json),
  shared by every implementation.
- **85 tests:** 56 in Python, 29 in Rust, plus `compile_fail` doc tests that
  prove a public key can't be passed where a private key is required.
- **CI** on Linux and macOS, Python 3.10 to 3.13.

## Quick start

### Python

```bash
pip install --pre rasen        # Python 3.10+, cryptography >= 50
```

```python
from rasen import kem, sign

# Bob creates a key pair and publishes only bytes.
bob_pk, bob_sk = kem.keygen()
wire_pk = bob_pk.encoded()                         # 1,220 bytes, safe to share

# Alice encapsulates using Bob's public bytes alone.
enc = kem.encapsulate(kem.RasenPublicKey.decode(wire_pk), b"my-protocol/v1")
wire_ct = enc.ciphertext.encoded()                 # 1,156 bytes

# Bob decapsulates. Tampering or a wrong context raises DecapsulationError.
dec = kem.decapsulate(bob_sk, wire_ct, b"my-protocol/v1")
assert dec.shared_secret == enc.shared_secret
print(dec.transcript_fingerprint)                  # codons, e.g. "GTG-CTG-TAG-TCG ..."

# Signatures
pk, sk = sign.keygen()
sig = sign.sign(sk, b"hello", b"my-protocol/v1").signature.encoded()
assert sign.verify(sign.RasenPublicKey.decode(pk.encoded()), b"hello", sig, b"my-protocol/v1")
```

### Rust

```toml
[dependencies]
rasen = { git = "https://github.com/kanamesec/rasen" }
```

```rust
use rasen::{kem, sign};

let (pk, sk) = kem::keygen();
let pk = kem::PublicKey::from_bytes(&pk.to_bytes())?;          // 1,220 B
let (ct, ss) = kem::encapsulate(&pk, b"my-protocol/v1")?;      // 1,156 B
let ss2 = kem::decapsulate(&sk, ct.as_bytes(), b"my-protocol/v1")?;
assert_eq!(ss, ss2);                                           // constant-time eq

let (pk, sk) = sign::keygen();
let sig = sign::sign(&sk, b"hello", b"my-protocol/v1")?;       // 3,417 B
assert!(sign::verify(&pk, b"hello", sig.as_bytes(), b"my-protocol/v1"));
```

Pure Rust on RustCrypto and dalek, `#![forbid(unsafe_code)]`, secrets
zeroized on drop. See [rust/README.md](rust/README.md).

### From source

```bash
git clone https://github.com/kanamesec/rasen && cd rasen
pip install -e ".[dev]" && pytest                 # 56 Python tests
(cd rust && cargo test)                           # 29 Rust tests
make -C c && python3 bench/crosscheck.py          # C harness, OpenSSL 3.6+
./c/rasen_bench --iters 3000                      # benchmarks
```

## Roadmap

- [x] Rasen-768 and Rasen-Sign v1 spec, Python reference, KATs
- [x] Security review, all findings fixed
- [x] Rust crate with live Python interop
- [ ] **v2 (preview), with no custom crypto:** HPKE over X-Wing and MLKEM1024-P384,
      plus RFC 10073 composites, checked against the official vectors in
      Python and Rust. See [docs/v2.md](docs/v2.md)
- [ ] A third foundation (HQC or FrodoKEM hybrid) and COSE bindings
- [ ] Public cryptanalysis round and bug bounty
- [ ] Encrypted private-key format and mutual key confirmation
- [ ] Machine-checked proof of the combiner (ProVerif / Tamarin)
- [ ] Independent side-channel evaluation
- [ ] crates.io release and a C library

## Help break it

That is the point of publishing. Good targets: the combiner and transcript
binding, the encodings, malformed inputs, Python/Rust disagreements and the
C harness. Open an issue with the **Break report** template, or see
[CONTRIBUTING.md](CONTRIBUTING.md) and [SECURITY.md](SECURITY.md). Accepted
breaks are credited in the changelog.

## Documentation

- [Design and exact spec](docs/design.md)
- [v2 (preview): HPKE + X-Wing / MLKEM1024-P384, RFC 10073, and why](docs/v2.md)
- [Threat model](docs/threat-model.md)
- [Comparison with RSA, AES, ML-KEM, ML-DSA, SLH-DSA](docs/comparison.md)
- [Technical report and claims ledger](REPORT.md)
- [Case study: smooth-order groups (KAZ)](docs/kaz-teardown.md), with a
  runnable model in `src/rasen/kaz.py`

## Enterprise support

Kaname Security offers integration, protocol design reviews, migration
planning and commercial licences for teams adopting post-quantum
cryptography. See [COMMERCIAL.md](COMMERCIAL.md) or
[kanamesec.com](https://kanamesec.com/rasen/).

## Licence

Copyright (C) 2026 Mohammad Saad, developed as Kaname Security. Copyright
will be assigned to Kaname Security once the company is incorporated.

Rasen is **dual-licensed**: [GNU AGPL-3.0](LICENSE) for everyone, or a
[commercial licence](COMMERCIAL.md) if you can't meet the AGPL's terms.
Contributions need the [CLA](CLA.md). Third-party notices are in
[NOTICE](NOTICE).

<div align="center"><sub>Built by <a href="https://kanamesec.com/rasen/">Kaname Security</a> Labs · <a href="https://kanamesec.com/rasen/">kanamesec.com/rasen</a></sub></div>
