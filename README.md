<div align="center">

# Rasen 螺旋

**An experimental two-strand post-quantum KEM and signature, modelled on the DNA double helix.**

[![CI](https://github.com/kanamesec/rasen/actions/workflows/ci.yml/badge.svg)](https://github.com/kanamesec/rasen/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/rasen.svg)](https://pypi.org/project/rasen/)
[![Python](https://img.shields.io/pypi/pyversions/rasen.svg)](https://pypi.org/project/rasen/)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Website](https://img.shields.io/badge/web-kanamesec.com%2Frasen-1f2937.svg)](https://kanamesec.com/rasen/)
[![Status: experimental](https://img.shields.io/badge/status-experimental-orange.svg)](#status)

</div>

> [!WARNING]
> **Experimental research code. Do not use in production.**
> Rasen has had no public cryptanalysis, no formal proof, no third-party
> audit and no side-channel evaluation. We are publishing it so people can
> study it and **try to break it**. Until it has survived that, use ML-KEM
> (FIPS 203) and ML-DSA (FIPS 204) from a validated module.

## Why "Rasen"

*Rasen* (螺旋, "RAH-sen") is Japanese for **helix**. DNA's double helix,
*nijū rasen* (二重螺旋), survives damage because it has two complementary
strands, bound together and proofread against each other. Rasen brings that
structure to post-quantum cryptography:

| DNA | Rasen |
|---|---|
| Two complementary strands | A post-quantum strand (ML-KEM / ML-DSA) and a classical strand (X25519 / Ed25519) run side by side |
| Base pairs bind the strands | A SHA3-256 combiner binds both strands, both parties' keys and the protocol context |
| Proofreading catches copy errors | A confirmation tag rejects tampered or mismatched ciphertexts |

Biology inspired the structure, not the security. Rasen is a **hybrid of
NIST-standard and well-studied schemes**. It introduces no new hardness
assumption.

## What's inside

- **Rasen-768 (KEM):** ML-KEM-768 + X25519. Public key 1,220 B, ciphertext
  1,156 B (including a 32 B confirmation tag), shared secret 32 B.
- **Rasen-Sign (signature):** ML-DSA-65 + Ed25519, both over one
  domain-separated message. Public key 1,988 B, signature 3,417 B. Both must
  verify.
- **Python reference** running in-process on `pyca/cryptography`: no key
  files, no subprocesses.
- **Rust crate** in [`rust/`](rust/): same wire format, no OpenSSL,
  secrets zeroized on drop, cross-checked against Python in CI.
- **C harness** for benchmarks and a C/Python encoding cross-check.
- **Known-answer test vectors**, 56 tests, and an exact spec.

### What each strand protects against

| Attacker | Rasen-768 is secure if | Rasen-Sign is secure if |
|---|---|---|
| Has a large quantum computer | ML-KEM-768 is secure | ML-DSA-65 is secure |
| Classical only (today) | ML-KEM-768 **or** X25519 is secure | ML-DSA-65 **or** Ed25519 is secure |

Against a quantum attacker, Rasen is exactly as strong as ML-KEM-768 /
ML-DSA-65. The classical strand is a hedge in case a lattice scheme, or its
implementation, breaks before large quantum computers exist. These are
arguments, not proofs.

## Quick start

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

The fingerprint renders the handshake transcript hash as A/C/G/T codons, so
two people can compare it by eye. It is for display only.

### From source

```bash
git clone https://github.com/kanamesec/rasen && cd rasen
pip install -e ".[dev]"
pytest                                   # 56 tests
make -C c && python3 bench/crosscheck.py # C harness needs OpenSSL 3.6+
./c/rasen_bench --iters 3000             # benchmarks
```

## Performance

Apple M4 Pro, macOS 26.6, OpenSSL 3.6.3, C harness, 3,000 iterations, medians
([raw data](bench/results/rasen_bench.json)).

| Operation | ML-KEM-768 | Rasen-768 | | ML-DSA-65 | Rasen-Sign |
|---|---:|---:|---|---:|---:|
| keygen | 26.5 µs | 39.6 µs | | 77.0 µs | 95.6 µs |
| encaps / sign | 16.1 µs | 53.7 µs | | 301.5 µs | 314.9 µs |
| decaps / verify | 24.9 µs | 45.7 µs | | 72.3 µs | 111.8 µs |

![Rasen-768 vs ML-KEM-768](https://raw.githubusercontent.com/kanamesec/rasen/main/bench/results/rasen_perf.png)

The second strand costs tens of microseconds. The fairer baseline for
Rasen-768 is X-Wing / X25519MLKEM768, which do similar work. See
[docs/comparison.md](docs/comparison.md).

## Status

| Claim | Status |
|---|---|
| IND-CCA2 / EUF-CMA under the strand assumptions above | Argued, **not proved** |
| Binding, tamper rejection, public key can't decrypt or sign | Tested (56 tests, KATs, C/Python cross-check) |
| Constant time / side-channel resistance | **No claim** |
| Audit, certification (FIPS 140-3, MySEAL) | **None** |
| Production ready | **No** |
| Stronger than the NIST standards | **No claim.** At best as strong as its post-quantum strand. |

Known limitations: private keys encode as raw seeds (no encrypted format
yet); key confirmation is one-way (sender to receiver); Python cannot
reliably wipe secrets; not wire-compatible with X-Wing or TLS hybrid groups.

## Help break it

That is the point of publishing. Targets: the combiner and transcript
binding, the encodings, malformed inputs, and the C harness. Open an issue
with the **Break report** template, or see [CONTRIBUTING.md](CONTRIBUTING.md)
and [SECURITY.md](SECURITY.md). Accepted breaks are credited.

## Documentation

- [Design and exact spec](docs/design.md)
- [Threat model](docs/threat-model.md)
- [Comparison with RSA, AES, ML-KEM, ML-DSA, SLH-DSA](docs/comparison.md)
- [Technical report and claims ledger](REPORT.md)
- [Case study: smooth-order groups (KAZ)](docs/kaz-teardown.md), with a
  runnable model in `src/rasen/kaz.py`

## Licence

Copyright (C) 2026 Mohammad Saad, developed as Kaname Security. Copyright
will be assigned to Kaname Security once the company is incorporated.

Rasen is **dual-licensed**: [GNU AGPL-3.0](LICENSE) for everyone, or a
[commercial licence](COMMERCIAL.md) if you can't meet the AGPL's terms.
Contributions need the [CLA](CLA.md). Third-party notices are in
[NOTICE](NOTICE).

<div align="center"><sub>Built by <a href="https://kanamesec.com/rasen/">Kaname Security</a> Labs · <a href="https://kanamesec.com/rasen/">kanamesec.com/rasen</a></sub></div>
