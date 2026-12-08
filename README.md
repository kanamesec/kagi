# Kagi 鍵

[![CI](https://github.com/kanamesec/kagi/actions/workflows/ci.yml/badge.svg)](https://github.com/kanamesec/kagi/actions/workflows/ci.yml)
[![License: AGPL-3.0](https://img.shields.io/badge/license-AGPL--3.0-blue.svg)](LICENSE)
[![Rust](https://img.shields.io/badge/rust-forbid(unsafe)-E5402A.svg)](rust/)
[![Website](https://img.shields.io/badge/web-kanamesec.com%2Fkagi-0B1020.svg)](https://kanamesec.com/kagi/)

**[Website](https://kanamesec.com/kagi/)** ·
**[Design](docs/design.md)** ·
**[Threat model](docs/threat-model.md)** ·
**[Evidence](docs/evals.md)** ·
**[Rust crate](rust/)** ·
**[llms.txt](llms.txt)**

**Standards-only post-quantum hybrid crypto. Python + Rust, byte-identical.**

*Kagi* (鍵) is Japanese for "key". This is the post-quantum library from
Kaname Security, not the Kagi search engine.

```mermaid
flowchart LR
    M[Your data] --> H{{Kagi}}
    H --> E[Encrypt<br/>HPKE · RFC 9180]
    H --> S[Sign<br/>Composite · RFC 10073]
    E --> PQ1[ML-KEM] & C1[X25519 / P-384]
    S --> PQ2[ML-DSA] & C2[Ed25519 / Ed448]
    PQ1 & C1 & PQ2 & C2 --> Safe([Safe if either half holds])
```

| | Level 3 | Level 5 |
|---|---|---|
| 🔒 **Encrypt** | X-Wing (ML-KEM-768 + X25519) | MLKEM1024-P384 |
| ✍️ **Sign** | ML-DSA-65 + Ed25519 | ML-DSA-87 + Ed448 (Python) |
| 📏 Public key | 1,216 B / 1,984 B | 1,665 B / 2,649 B |
| 📦 Ciphertext / sig | 1,120 B / 3,373 B | 1,665 B / 4,741 B |

| ✅ What's proven | Result |
|---|---|
| Official test vectors (RFC, draft, NIST ACVP, Wycheproof) | all pass, both languages |
| Rust ↔ Python interop | both directions, every CI run |
| Rust `unsafe` code | none (`forbid(unsafe)`) |
| Custom cryptography | none |

> [!IMPORTANT]
> **Pre-release (0.1.0a1).** No independent audit, no side-channel review,
> **not** FIPS 140-3 validated. Not on PyPI or crates.io yet.

## Quick start

### Python

```bash
pip install -e .          # Python 3.10+, cryptography >= 51 (OpenSSL 3.5+)
```

```python
from kagi import hpke, kem, sign, suites

# Encrypt to a public key (Level 5: MLKEM1024-P384, HKDF-SHA384, AES-256-GCM)
pk, sk = kem.keygen(suites.MLKEM1024_P384)
enc, ct = hpke.seal(pk, b"secret", info=b"app/v1", suite=suites.HPKE_LEVEL5)
assert hpke.open(sk, enc, ct, info=b"app/v1", suite=suites.HPKE_LEVEL5) == b"secret"

# Derive a context-bound shared key for your own protocol
enc, key = hpke.send_export(pk, b"app/v1", b"session-key", 32, suites.HPKE_LEVEL5)

# Hybrid signature (RFC 10073 ML-DSA-65 + Ed25519)
spk, ssk = sign.keygen()
sig = sign.sign(ssk, b"release-1.4.2.tar.gz digest")
assert sign.verify(spk, b"release-1.4.2.tar.gz digest", sig)
```

### Rust

```rust
use kagi::{hpke, kem, sign};

let (pk, sk) = kem::keygen(kem::Kem::XWing);
let (enc, ct) = hpke::seal(&pk, b"hello", b"app/v1", b"", hpke::LEVEL3).unwrap();
let pt = hpke::open(&sk, &enc, &ct, b"app/v1", b"", hpke::LEVEL3).unwrap();
assert_eq!(pt, b"hello");

let (pk, sk) = sign::keygen();
let sig = sign::sign(&sk, b"hello", b"app/v1").unwrap();
assert!(sign::verify(&pk, b"hello", &sig, b"app/v1"));
```

No OpenSSL, no `unsafe`, no file or network I/O, private keys zeroized on
drop. See [rust/README.md](rust/README.md).

### Command line

```bash
cargo install --locked --path rust/cli      # builds the `kagi` binary

kagi keygen --type kem  --out alice          # alice.key (encrypted), alice.pub
kagi encrypt --to alice.pub --in report.pdf --out report.pdf.kagi
kagi decrypt --key alice.key --in report.pdf.kagi --out report.pdf

kagi keygen --type sign --out release
kagi sign   --key release.key --in app.tar.gz --out app.tar.gz.sig
kagi verify --pub release.pub --in app.tar.gz --sig app.tar.gz.sig

kagi inspect --cbom alice.pub                 # CycloneDX crypto inventory entry
kagi --profile level5 policy show
```

## Is / isn't

| ✅ Kagi is | ❌ Kagi isn't |
|---|---|
| Hybrid PQC for apps, today | A TLS stack (use OpenSSL 3.5+ / BoringSSL) |
| Typed keys, negotiable suite IDs | A KMS or HSM |
| Standard identifiers only | Kaname's own algorithm ([Rasen](https://github.com/kanamesec/rasen)) |

## Docs

| Topic | Link |
|---|---|
| Evidence and benchmarks | [evals.md](docs/evals.md) |
| NIST vectors | [acvp.md](docs/acvp.md) |
| FIPS 140-3 plan | [fips.md](docs/fips.md) |
| Threat model | [threat-model.md](docs/threat-model.md) |
| Hardening / supply chain | [hardening.md](docs/hardening.md) · [supply-chain.md](docs/supply-chain.md) |
| Compliance | [compliance.md](docs/compliance.md) |

## Related projects

- [Rasen](https://github.com/kanamesec/rasen): Kaname Security's experimental
  two-strand hybrid KEM and signature, open for public cryptanalysis.
- Cite Kagi with [CITATION.cff](CITATION.cff).

## Licence

[AGPL-3.0-only](LICENSE) or [commercial](COMMERCIAL.md). Contributions need the [CLA](CLA.md).
