# rasen (Rust)

A Rust implementation of **Rasen-768 v1** (ML-KEM-768 + X25519) and
**Rasen-Sign v1** (ML-DSA-65 + Ed25519), byte-compatible with the Python
reference and the spec in [`docs/design.md`](../docs/design.md).

> [!WARNING]
> Experimental research code. No proof, no audit, no side-channel
> evaluation. Do not use in production.

## What it gives you over the Python package

- **No OpenSSL.** Primitives come from RustCrypto (`ml-kem`, `ml-dsa`, `sha3`)
  and dalek (`x25519-dalek`, `ed25519-dalek`). Pure Rust, `#![forbid(unsafe_code)]`.
- **Memory hygiene.** Private keys, ML-KEM/X25519 shared secrets, `prk` and
  the output key are zeroized on drop. Private key encodings come back as
  `Zeroizing<Vec<u8>>`. `Debug` never prints secrets.
- **Type-level key separation.** `decapsulate` and `sign` take a
  `PrivateKey`; passing a public key does not compile (checked by
  `compile_fail` doc tests).
- **No I/O.** The crate never touches the filesystem or network.

It is not meaningfully faster: the cost is in the primitives (see below).

## Usage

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

The crate is not on crates.io yet (`publish = false`). Use it as a git or
path dependency.

## Compatibility checks

| Check | Where |
|---|---|
| Known-answer vectors shared with Python (`tests/vectors/rasen_kat.json`) | `tests/kat.rs` |
| Combiner and signed-message vectors shared with C and Python | `tests/kat.rs` |
| Live interop, both directions, KEM and signatures, plus tamper rejection | `bench/crosscheck_rust.py` + `examples/interop.rs` |
| Security behaviour (tamper in every field, wrong context/key, low-order X25519 points, length checks, both strands required) | `tests/behaviour.rs` |

```bash
cd rust && cargo test                                   # 29 tests + doc tests
cargo build --release --example interop && python3 ../bench/crosscheck_rust.py
cargo bench
```

### Differences from the Python reference

- Ed25519 verification uses `verify_strict`, which rejects small-order
  public keys and non-canonical signatures. OpenSSL is slightly more lenient
  here; honest signatures verify identically.
- `PublicKey::from_bytes` for Rasen-Sign rejects Ed25519 keys that do not
  decode to a curve point.

## Performance

Criterion medians on a 4-vCPU Intel Xeon @ 2.10 GHz cloud VM (Linux), next
to the Python package (cryptography 50.0.1 on OpenSSL 4.0.2) on the same
machine. Shared VM, so treat these as rough.

| Operation | Rust ML-KEM-768 | Rust Rasen-768 | Python Rasen-768 |
|---|---:|---:|---:|
| keygen | 88 µs | 102 µs | 202 µs |
| encaps | 81 µs | 166 µs | 153 µs |
| decaps | 112 µs | 182 µs | 218 µs |

| Operation | Rust ML-DSA-65 | Rust Rasen-Sign | Python Rasen-Sign |
|---|---:|---:|---:|
| keygen | 330 µs | 514 µs | 427 µs |
| sign | 2,305 µs* | 1,197 µs | 1,184 µs |
| verify | 108 µs | 187 µs | 362 µs |

\* ML-DSA signing time is dominated by rejection sampling and varies widely
between runs; the bare baseline uses the deterministic variant, Rasen uses
the hedged one.

## Licence

AGPL-3.0-only, Copyright (C) 2026 Mohammad Saad. See [`../LICENSE`](../LICENSE)
and [`../COMMERCIAL.md`](../COMMERCIAL.md).
