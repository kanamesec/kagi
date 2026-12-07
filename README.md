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

**Kagi is Kaname Security's standards-only post-quantum hybrid library.**
It gives you public-key encryption and signatures that stay safe if *either*
the post-quantum or the classical half holds, using only constructions the
IETF and IRTF have published, in Python and Rust, byte for byte the same.

*Kagi* (鍵) is Japanese for "key". This is the post-quantum library from
Kaname Security, not the Kagi search engine.

| Job | What Kagi uses | Standard |
|---|---|---|
| Encrypt to a public key, Level 3 | HPKE over X-Wing (ML-KEM-768 + X25519) | RFC 9180, draft-ietf-hpke-pq, draft-connolly-cfrg-xwing-kem |
| Encrypt to a public key, Level 5 | HPKE over MLKEM1024-P384 | RFC 9180, draft-irtf-cfrg-concrete-hybrid-kems |
| Sign, Level 3 | Composite ML-DSA-65 + Ed25519 | RFC 10073 |
| Sign, Level 5 | Composite ML-DSA-87 + Ed448 (Python) | RFC 10073 |
| Pick a suite | IANA HPKE KEM IDs, RFC 10073 OIDs, minimum-level negotiation | — |

Kagi defines **no cryptography of its own**. Every suite passes the official
test vectors of the document it comes from, in both languages, and CI runs a
live Rust ↔ Python interop check in both directions.

> [!IMPORTANT]
> **Pre-release (0.1.0a1).** Standard constructions, but this implementation
> has not had an independent audit or a side-channel review and is not FIPS
> 140-3 validated. Not published to PyPI or crates.io yet.

## Quick start

### Python

```bash
pip install -e .          # Python 3.10+, cryptography >= 50 (OpenSSL 3.5+)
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

## Sizes

| Suite | Public key | Ciphertext / signature |
|---|---:|---:|
| X-Wing (Level 3) | 1,216 B | 1,120 B |
| MLKEM1024-P384 (Level 5) | 1,665 B | 1,665 B |
| ML-DSA-65 + Ed25519 | 1,984 B | 3,373 B |
| ML-DSA-87 + Ed448 | 2,649 B | 4,741 B |

Raw sizes; Kagi's typed framing adds a few bytes of magic and suite ID.
Timings are in [docs/design.md](docs/design.md#speed).

## What Kagi is, and isn't

- **Is:** a small, well-tested way to put standard hybrid PQC into an
  application today, with typed keys you can't use for the wrong algorithm
  or role, and suite IDs you can negotiate and later rotate.
- **Isn't:** a TLS stack, a key-management system, or a FIPS-validated
  module. For TLS use OpenSSL 3.5+ / BoringSSL hybrid groups; for keys at
  rest use your KMS/HSM. Kagi's identifiers are the standard ones so you can
  move between them.
- **Isn't:** Kaname's own algorithm. That's
  [Rasen](https://github.com/kanamesec/rasen), an experimental research design
  that is open for cryptanalysis and not for production.

## Evidence

Measured results (conformance, coverage, fuzzing, constant-time tests,
benchmarks, dependency audits) are in [docs/evals.md](docs/evals.md), with
what they do not show. Hardening choices are in
[docs/hardening.md](docs/hardening.md) and the release process in
[docs/supply-chain.md](docs/supply-chain.md). Threats are in
[docs/threat-model.md](docs/threat-model.md), standards and regulations in
[docs/compliance.md](docs/compliance.md), and the FIPS 140-3 plan in
[docs/fips.md](docs/fips.md). Kagi has not had an
independent audit and is not a FIPS 140-3 validated module.

## Checks

```bash
PYTHONPATH=src pytest -q
cargo test --locked --manifest-path rust/Cargo.toml
cargo build --release --locked --manifest-path rust/Cargo.toml --example interop
python bench/crosscheck_rust.py --rounds 25
```

## Related projects

- [Rasen](https://github.com/kanamesec/rasen): Kaname Security's experimental
  two-strand hybrid KEM and signature, open for public cryptanalysis.
- Cite Kagi with [CITATION.cff](CITATION.cff).

## Licence

Dual-licensed: [AGPL-3.0-only](LICENSE) or a commercial licence from Kaname
Security ([COMMERCIAL.md](COMMERCIAL.md)). Contributions need the [CLA](CLA.md).
