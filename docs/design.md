# Kagi design

**Kagi contains no custom cryptography.** Every construction is published by
the IETF or IRTF, every suite passes that publication's official test vectors,
and Python and Rust produce the same bytes. Kagi started life as the "Rasen v2"
preview in kanamesec/rasen and moved here with its full history; Rasen itself
is Kaname's experimental two-strand research design.

| Layer | What Kagi uses | Spec | Official vectors |
|---|---|---|---|
| Hybrid KEM, Level 3 | MLKEM768-X25519 (X-Wing), HPKE KEM `0x647a` | draft-connolly-cfrg-xwing-kem, draft-irtf-cfrg-concrete-hybrid-kems | X-Wing draft + HPKE-PQ |
| Hybrid KEM, Level 5 | MLKEM1024-P384, HPKE KEM `0x0051` | draft-irtf-cfrg-concrete-hybrid-kems | HPKE-PQ |
| Encryption, context binding, key export | HPKE base mode | RFC 9180, draft-ietf-hpke-pq | HPKE-PQ |
| Signatures | Composite ML-DSA-65 + Ed25519, ML-DSA-87 + Ed448 | RFC 10073 | LAMPS WG |

Python `kagi` has everything. The Rust crate has everything except the
Ed448 composite, because the Rust Ed448 crate is still a pre-release.

## Why these choices

In late November 2026 Anthropic published theoretical quantum algorithms
against some structured-lattice problems. The Cryptography Incident Review
Group (CIRG) found them far slower than existing attacks at ML-KEM and ML-DSA
sizes, so there is no practical break. CIRG's advice was to keep migrating,
use the highest security level you can afford, hybridise across different
mathematical foundations and build crypto agility
([CIRG](https://cirg.org/statements/1/),
[MIT Technology Review](https://technologyreview.com/2026/12/01/1150237/anthropics-bombshell-cryptography-breakthrough-is-kind-of-fine-actually)).

The HELIX v2 research that started this got the direction right: standard
combiners, composite signatures, Level 5, agility. We disagree with it, and
with our own first draft of this PR, on four points:

1. **Wrapping standards in new crypto undoes the point of using them.**
   HELIX put X-Wing inside its own HKDF/commitment layer and its own AES-GCM
   envelope. Our first draft kept a "Rasen layer" with context binding and a
   confirmation tag. Each of these is an unproven composition, which is
   exactly what Kagi is meant to avoid. HPKE already does all three jobs:
   `info` binds the context into every key, the AEAD rejects any tampering,
   and the exporter gives a context-bound key for your own protocol. The
   PQ-HPKE draft already registers X-Wing. So Kagi is HPKE, with nothing
   custom on top.
2. **Level 5 adds margin, not diversity.** ML-KEM-1024 is the same
   module-lattice family as ML-KEM-768, with the same ring degree (n = 256).
   If the worry is structured lattices, a bigger lattice is not the hedge. A
   different mathematical family is: code-based HQC (NIST's fifth selection,
   FIPS 207 in progress), or unstructured lattices such as FrodoKEM, which do not
   rely on the ring structure the new results exploit. Kagi still offers Level 5,
   but the README does not sell it as diversification.
3. **Don't invent a Level 5 hybrid.** HELIX paired ML-KEM-1024 with X448
   under its own label. The IRTF already defines **MLKEM1024-P384**, with HPKE
   ID `0x0051` and official vectors. That pairing also gives a FIPS-approved
   classical half (P-384, the CNSA 1.0 curve). We use it and do not ship the X448 pairing.
4. **A standards library cannot win on new mathematics, and should not try.** A thin
   wrapper around standards also loses to mature libraries such as
   `dark-bio/crypto-rs`. Where Kagi can be better is:
   - zero custom constructions in the default API,
   - every suite proven against the official vectors in two languages,
   - live Rust and Python cross-checks in CI,
   - typed keys that can't be used for the wrong algorithm or role,
   - suite IDs that are the IANA and RFC identifiers, not Kagi numbers.

## Hybrid KEMs (`kagi.kem`, `kagi::kem`)

Both KEMs use the CG framework from draft-irtf-cfrg-hybrid-kems:

```text
seed_full      = SHAKE256(seed, 64 + Nseed_T)         seed = 32 B = the private key
(dk_PQ, ek_PQ) = ML-KEM.KeyGen_internal(seed_full[0:32], seed_full[32:64])
dk_T           = RandomScalar(seed_full[64:]);  ek_T = g^dk_T
ek = ek_PQ || ek_T                     ct = ct_PQ || g^eph
ss = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || Label)
```

| KEM | HPKE ID | Label | ek | ct |
|---|---|---|---:|---:|
| MLKEM768-X25519 | `0x647a` | `5c2e2f2f5e5c` | 1216 | 1120 |
| MLKEM1024-P384 | `0x0051` | `MLKEM1024-P384` | 1665 | 1665 |

P-384 points are uncompressed SEC1 (97 B), `ss_T` is the 48-byte
x-coordinate, and RandomScalar rejects 0 and any value of n or more. The one
deliberate difference from the drafts: an all-zero X25519 output (a
low-order point sent by a malicious peer) is rejected rather than hashed.

Typed keys are framed `"R2PK" / "R2SK" || u16(kem_id) || raw`. The raw API
(`encapsulate_raw`, `decapsulate_raw`, `public_key_from_seed`) is there for
interop.

## HPKE (`kagi.hpke`, `kagi::hpke`)

RFC 9180 base mode. KDFs: HKDF-SHA256 and HKDF-SHA384. AEADs: AES-128-GCM,
AES-256-GCM, ChaCha20-Poly1305, and export-only.

| Preset | Suite | Matches official vector |
|---|---|---|
| `HPKE_LEVEL3` / `hpke::LEVEL3` | X-Wing, HKDF-SHA256, ChaCha20-Poly1305 | yes |
| `HPKE_LEVEL5` / `hpke::LEVEL5` | MLKEM1024-P384, HKDF-SHA384, AES-256-GCM | yes |

```python
from kagi import hpke, kem, suites

pk, sk = kem.keygen(suites.MLKEM1024_P384)
enc, ct = hpke.seal(pk, b"secret", info=b"app/v1", suite=suites.HPKE_LEVEL5)
assert hpke.open(sk, enc, ct, info=b"app/v1", suite=suites.HPKE_LEVEL5) == b"secret"

# A context-bound shared key for your own protocol:
enc, k = hpke.send_export(pk, b"app/v1", b"session-key", 32, suites.HPKE_LEVEL5)
```

Every receive-side failure is the same `OpenError`. The suite must match the
key's KEM.

## Signatures (`kagi.sign`, `kagi::sign`)

RFC 10073 composite ML-DSA, byte-exact:

```text
M'        = "CompositeAlgorithmSignatures2025" || Label || u8(len(ctx)) || ctx || PH(M)
signature = ML-DSA.Sign(sk, M', ctx = Label) || EdDSA.Sign(sk, M')
```

| Suite | OID | Label | pk | sk | sig |
|---:|---|---|---:|---:|---:|
| 1 | 1.3.6.1.5.5.7.6.48 | `COMPSIG-MLDSA65-Ed25519-SHA512` | 1984 | 64 | 3373 |
| 2 | 1.3.6.1.5.5.7.6.51 | `COMPSIG-MLDSA87-Ed448-SHAKE256` | 2649 | 89 | 4741 |

`sign_raw` / `verify_raw` speak the bare RFC encoding. The Kagi framing is
`"R2SP" / "R2SS" / "R2SG" || sid || raw`. Both components must verify, and
`ctx` is at most 255 bytes.

## Negotiation

`suites.choose_kem(offered_kem_ids, minimum_level)` and
`choose_signature(...)` pick the strongest supported suite at or above a
minimum. Offers use the IANA KEM IDs. Negotiation itself is not
authenticated, so put the chosen suite in HPKE `info` or in your transcript.

## Evidence

| Check | Python | Rust |
|---|:-:|:-:|
| X-Wing draft vectors (`tests/vectors/xwing_draft.json`) | yes | yes |
| HPKE-PQ vectors, Level 3 and Level 5: KEM, key schedule, 10 decryptions, exports (`hpke_pq.json`) | yes | yes |
| RFC 10073 LAMPS vectors (`composite_rfc10073.json`) | both suites | ML-DSA-65 |
| Kagi framing KATs (`kagi_kat.json`, `scripts/make_vectors.py`) | yes | yes |
| Live interop, both directions (`bench/crosscheck_rust.py`, in CI) | yes | yes |
| Rejection tests: tampered enc/ct, wrong info/aad/key, low-order X25519, off-curve P-384, suite mismatch, one strand broken, ctx > 255 | yes | yes |

### Speed

Measured on a 4-core Intel Xeon at 2.3 GHz. The Rust figures are criterion
medians (`cargo bench --bench kagi`). The Python figures are
wall-clock averages (pyca/cryptography on OpenSSL).

| Operation | Rust | Python |
|---|---:|---:|
| HPKE L3 (X-Wing) keygen / seal / open | 78 / 140 / 133 µs | 171 / 137 / 220 µs |
| HPKE L5 (MLKEM1024-P384) keygen / seal / open | 0.70 / 1.49 / 0.80 ms | 463 / 539 / 854 µs |
| Composite ML-DSA-65 + Ed25519 keygen / sign / verify | 0.55 / 1.04 / 0.14 ms | 211 / 1005 / 273 µs |
| Composite ML-DSA-87 + Ed448 keygen / sign / verify | n/a | 398 / 1491 / 575 µs |

Level 5 costs about 10x Level 3 in Rust, and P-384 scalar multiplication
accounts for most of it. That cost is the price of the FIPS-approved
classical half.

## Where this came from

This started from a HELIX v2 research folder: a Python sketch, a report and
a review of `dark-bio/crypto-rs`. Before adopting anything we checked it
against official vectors. Its X-Wing combiner and RFC 10073 formulas are
correct.

| HELIX v2 item | Outcome |
|---|---|
| X-Wing, RFC 10073 composites, Level 5, suite IDs, negotiation | Adopted, on official specs and vectors |
| "Exact X-Wing" KEM | Not interoperable: keys weren't generated from the X-Wing seed, and the output was re-hashed. Replaced by plain X-Wing plus HPKE. |
| HKDF/commitment wrapper and AES-GCM envelope | Replaced by HPKE |
| ML-KEM-1024 + X448 | Replaced by the standard MLKEM1024-P384 |
| SLH-DSA third strand ("Level 5 + hash") | Not adopted. SLH-DSA-128s is NIST Level 1, it is not an RFC 10073 composite, and the Rust crate is unaudited. |
| OpenSSL subprocess backend | Not adopted. It wrote private keys to temporary files. |
| Wall-time benchmarks | Replaced by the measurements above. HELIX's figures measured process start-up. |
| ML-KEM-1024 / ML-DSA-87 / Ed448 OpenSSL speed results | Adopted (`bench/results/`) |
| MIT-licensed code | Rewritten under AGPL-3.0-only, so no licences are mixed |

## Next

1. **A third foundation:** an HQC (FIPS 207) or FrodoKEM hybrid, for the lattice-only risk that Level 5 does not cover.
2. **A hash-based root-of-trust profile:** SLH-DSA at Level 5 (`-256s`), kept separate from the composites.
3. **COSE (RFC 9052) bindings** for the composite signatures and HPKE, once the COSE PQ drafts settle.
4. **Rust Ed448 composite** once `ed448-goldilocks` is stable.
5. **Independent review**, then 1.0.
