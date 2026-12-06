# kagi (Rust)

The Rust implementation of [Kagi](../README.md): HPKE (RFC 9180) over X-Wing
and MLKEM1024-P384, and RFC 10073 composite ML-DSA-65 + Ed25519 signatures.
Byte-compatible with the Python package.

- Primitives from RustCrypto (`ml-kem`, `ml-dsa`, `p384`, `hkdf`, AEADs) and
  dalek (`x25519-dalek`, `ed25519-dalek`). No OpenSSL.
- `#![forbid(unsafe_code)]`, no file or network I/O, private keys zeroized on
  drop and redacted in `Debug`.
- Edition 2024, MSRV 1.87. `publish = false` until the maintainer decides.
- The Ed448 composite (ML-DSA-87 + Ed448) is Python-only until the Rust Ed448
  crate is stable.

```rust
use kagi::{hpke, kem, sign};

let (pk, sk) = kem::keygen(kem::Kem::MlKem1024P384);
let (enc, ct) = hpke::seal(&pk, b"hello", b"app/v1", b"", hpke::LEVEL5).unwrap();
assert_eq!(hpke::open(&sk, &enc, &ct, b"app/v1", b"", hpke::LEVEL5).unwrap(), b"hello");
```

| Check | Where |
|---|---|
| X-Wing draft, HPKE-PQ (L3, L5) and RFC 10073 official vectors | `tests/kagi.rs` |
| Framing KATs shared with Python (`../tests/vectors/kagi_kat.json`) | `tests/kagi.rs` |
| Rejection tests (tampering, wrong key/info, low-order and off-curve points) | `tests/kagi.rs` |
| Live Rust ↔ Python interop | `examples/interop.rs` + `../bench/crosscheck_rust.py` |
| Criterion benchmarks | `benches/kagi.rs` (`cargo bench --bench kagi`) |
