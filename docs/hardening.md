# Hardening

What Kagi does to make the implementation hard to misuse and hard to
attack, and how each claim is checked. Numbers live in
[evals.md](evals.md). Nothing here replaces an independent audit; see
[SECURITY.md](../SECURITY.md).

## Misuse-resistant API

| Hazard | What Kagi does | Checked by |
|---|---|---|
| Sender and receiver encrypting under the same key and nonce | `SenderContext` can only `seal`/`export`; `ReceiverContext` can only `open`/`export`. Python has the same split. | `compile_fail` doc tests in `rust/src/hpke.rs`; `test_contexts_are_one_way` |
| Unsupported KDF or AEAD reaching the key schedule | `hpke::Suite` fields are private; `Suite::new` rejects unknown IDs. | `compile_fail` doc test; `suite_validation_and_export_only` |
| Nonce reuse after sequence exhaustion | The context refuses to seal or open once `seq` reaches `u64::MAX` (Python: 2^96 - 1). | code review; RFC 9180 §5.2 |
| Replay or reordering | A receiver's sequence number only advances on success; an old ciphertext fails. | `sender_and_receiver_contexts_are_one_way` |
| Using a key with the wrong suite | Typed keys carry their KEM; `setup_sender`/`setup_receiver` reject a suite for another KEM. | `suite_validation_and_export_only` |
| Public key passed where a private key is needed | Distinct types; a compile error, not a runtime check. | type system |
| Panic on attacker input | Decoders and verifiers return errors. `clippy::unwrap_used`, `expect_used` and `panic` are denied in library code; export lengths above `255 * Nh` are `Error::InvalidLength`. | lints in `lib.rs`; property tests and 5 fuzz targets |
| Ignoring a verification result | `verify` and `verify_raw` are `#[must_use]`. | compiler warning, denied in CI |
| Secrets in logs | `Debug` on every key and context prints `<secret>`. | `secrets_are_redacted_in_debug`; Python `repr` test |
| Raw key-schedule secrets used in applications | Only reachable through the `hazmat` cargo feature (Rust) or `kagi.hazmat` (Python), for conformance tests. | feature gate |
| RNG failure | `try_keygen` returns `Error::Rng`; `keygen` panics rather than continue with bad randomness. P-384 rejection sampling gives up after 8 draws. | code review |

## Fault-attack resistance

Deterministic signatures (Ed25519, and ML-DSA without hedging) can leak the
private key if a single signature is computed with a fault, from voltage or
clock glitching, rowhammer or bad RAM. Kagi:

- hedges ML-DSA signing with fresh randomness;
- verifies every composite signature against the public key before it is
  returned, and returns `Error::FaultDetected` (Python: `FaultDetected`)
  instead of a faulty signature.

The cost is one verification per signature (about 0.14 ms in Rust).

## Side channels

- **Constant time.** Kagi's own code never branches on or indexes by
  secret data. The secret-dependent arithmetic is in RustCrypto `ml-kem`,
  `ml-dsa`, `p384` and the AEAD crates, and in `x25519-dalek` and
  `ed25519-dalek`, all of which aim to be constant time. `rust/ct/` runs
  dudect-style Welch t-tests on decapsulation (valid against
  implicitly rejected ciphertexts), the AEAD tag check and private-key
  decoding. Results and their limits are in [evals.md](evals.md).
- **What dudect cannot show.** It finds timing differences at the sample
  sizes it runs; it does not prove their absence, and it does not cover
  power, EM or cache-line attacks by a co-resident process. Those need a
  lab evaluation.
- **Python.** The primitives run in OpenSSL through pyca/cryptography. The
  HPKE key schedule is pure-Python HMAC; Python cannot guarantee constant
  time or memory wiping. Use the Rust crate where side channels matter.

## Memory

- Rust: every private key, shared secret, HPKE key, nonce and exporter
  secret is held in `Zeroizing` or a type that implements `ZeroizeOnDrop`,
  and is wiped when dropped. `#![forbid(unsafe_code)]`.
- Not covered: copies the OS makes (swap, core dumps, hibernation). Lock
  memory and disable core dumps in the host, or keep keys in an HSM (see
  the key-provider design in Phase 2).
- Python cannot wipe `bytes`. Treat Python processes that hold keys as
  sensitive.

## Testing

| Layer | Rust | Python |
|---|---|---|
| Official vectors | X-Wing draft, HPKE-PQ L3/L5 (every encryption and export), RFC 10073 | same, plus the ML-DSA-87 + Ed448 composite |
| Shared KATs | `tests/vectors/kagi_kat.json` | same file |
| Live interop | `bench/crosscheck_rust.py`, both directions, in CI | |
| Property tests | `rust/tests/properties.rs` (proptest) | `tests/test_properties.py` (Hypothesis) |
| Fuzzing | `rust/fuzz/`, 5 libFuzzer targets; 60 s each on every PR, 1 h each weekly | |
| Sanitizers | AddressSanitizer over the full test suite on every PR | |
| Timing | `rust/ct/` dudect harness, weekly | |
| Coverage | `cargo llvm-cov` on every PR | `pytest --cov` on every PR |

Run everything locally:

```bash
PYTHONPATH=src pytest -q --cov=kagi
cd rust
cargo test --all-features
cargo +nightly fuzz run -O hpke_open -- -max_total_time=600
RUSTFLAGS=-Zsanitizer=address cargo +nightly test --all-features --target x86_64-unknown-linux-gnu --lib --tests
cargo llvm-cov --all-features --summary-only
(cd ct && cargo run --release)
```
