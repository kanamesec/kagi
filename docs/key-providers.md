# Key providers: HSMs and cloud KMS

Kagi can keep private keys outside the application process. The public-key
work (HPKE, the hybrid combiner, the RFC 10073 message representative,
framing and verification) stays in Kagi; only the private-key operation
goes to the device. The interfaces are in `rust/src/provider.rs`.

| Interface | What the device does | Kagi does |
|---|---|---|
| `Decapsulator` | the whole hybrid decapsulation | HPKE key schedule |
| `PqDecapsulator` + `KeyAgreement` → `SplitDecapsulator` | ML-KEM decapsulation; ECDH | split `ct`, reject bad lengths and all-zero X25519 output, run the combiner, HPKE |
| `CompositeSigner` | both signature halves | `M'`, μ, framing, verify-before-release |
| `MuSigner` + `Ed25519Signer` → `SplitSigner` | ML-DSA-65 over an external μ; Ed25519 over `M'` | `M'`, μ, framing, verify-before-release |

Whatever the device returns, `sign::sign_with` verifies the composite
signature before releasing it, so a buggy, faulty or wrong-key device can't
produce a bad signature (`Error::FaultDetected`). `tests/providers.rs` checks
this with deliberately broken devices.

## Status

| Backend | Mapping below | Adapter code | Tested against the real service |
|---|---|---|---|
| Software (in process) | n/a | done | yes (all tests) |
| Software split (reference for adapter authors) | n/a | done (`provider::software`) | yes, including the external-μ path |
| Google Cloud KMS | yes | **not yet** | **no**: needs a GCP project |
| AWS KMS | yes | **not yet** | **no**: needs an AWS account |
| PKCS#11 3.2 HSM | yes | **not yet** | **no**: needs an HSM or a PKCS#11 3.2 soft token with ML-KEM/ML-DSA |

Adapters will be built and tested against each real service before they
are listed as supported. Nothing in this file is a claim that a combination
works until its row says "yes".

## Google Cloud KMS

Cloud KMS supports `KEM_XWING` (ML-KEM-768 + X25519), `ML_KEM_768` and
`ML_KEM_1024` keys with purpose `KEY_ENCAPSULATION`, and decapsulates inside
KMS. It does not encapsulate; senders use the public key locally, which is
what Kagi does anyway.
([Cloud KMS KEMs](https://docs.cloud.google.com/kms/docs/key-encapsulation-mechanisms),
[encapsulate and decapsulate](https://docs.cloud.google.com/kms/docs/encapsulate-decapsulate))

| Kagi suite | Cloud KMS | Interface |
|---|---|---|
| X-Wing (Level 3) | one `KEM_XWING` key; `cryptoKeyVersions.decapsulate` returns the X-Wing shared secret | `Decapsulator` |
| MLKEM1024-P384 (Level 5) | not available as one key; Cloud KMS has no P-384 key agreement | — |
| Composite signature | ML-DSA keys exist; check Ed25519 support for your region before planning on it | `SplitSigner` if both exist |

To check before relying on it: that the public key Cloud KMS returns for
`KEM_XWING` (format `XWING_RAW_BYTES`) is the same 1,216-byte encoding as
`ek_PQ || ek_T` in Kagi, and that its shared secret matches the X-Wing
draft vectors Kagi passes. The adapter's first test will do exactly that.

## AWS KMS

AWS KMS supports `ML_KEM_512/768/1024` keys (`ENCAPSULATE_DECAPSULATE`,
`Decapsulate` returns the 32-byte shared secret with implicit rejection),
ECC keys with `KEY_AGREEMENT` (`DeriveSharedSecret`, ECDH, peer key as DER
SubjectPublicKeyInfo), `ML_DSA_44/65/87` signing with `MessageType` `RAW` or
`EXTERNAL_MU`, and Ed25519 signing.
([PQ keys](https://docs.aws.amazon.com/kms/latest/developerguide/pqkeys.html),
[Decapsulate](https://docs.aws.amazon.com/kms/latest/APIReference/API_Decapsulate.html),
[DeriveSharedSecret](https://docs.aws.amazon.com/kms/latest/APIReference/API_DeriveSharedSecret.html),
[ML-DSA](https://aws.amazon.com/about-aws/whats-new/2025/06/aws-kms-post-quantum-ml-dsa-digital-signatures),
[EdDSA](https://aws.amazon.com/about-aws/whats-new/2025/11/aws-kms-edwards-curve-digital-signature-algorithm))

| Kagi suite | AWS KMS keys | Interface |
|---|---|---|
| MLKEM1024-P384 (Level 5) | `ML_KEM_1024` (`Decapsulate`) + `ECC_NIST_P384` with `KEY_AGREEMENT` (`DeriveSharedSecret`, peer point wrapped as SPKI) | `SplitDecapsulator` |
| X-Wing (Level 3) | `ML_KEM_768` only; AWS KMS has no X25519 key agreement, so the classical half can't live in KMS | — |
| Composite ML-DSA-65 + Ed25519 | `ML_DSA_65` with `MessageType=EXTERNAL_MU` (μ from `sign::external_mu`, which carries the RFC 10073 label as the ML-DSA context) + Ed25519 over `M'` | `SplitSigner` |

Two keys generated separately in KMS are a valid hybrid key: the public key
is `ek_PQ || ek_T` and decapsulation only needs the two private halves. Such
a key has no 32-byte seed, so it can't be exported as a Kagi private-key
file, which is the point.

The external-μ path is already proven locally: `tests/providers.rs` signs
the ML-DSA half from μ alone and the result verifies as a standard
RFC 10073 signature.

## PKCS#11 3.2 HSMs

PKCS#11 3.2 defines `CKM_ML_KEM` and `CKM_ML_DSA` (with an external-μ
variant). HSM firmware support varies by vendor and version; confirm it,
and its FIPS 140-3 certificate scope, for the exact model you use.

| Kagi suite | PKCS#11 objects | Interface |
|---|---|---|
| MLKEM1024-P384 | ML-KEM-1024 key (`C_DecapsulateKey` in 3.2) + P-384 key (`CKM_ECDH1_DERIVE`, `CKD_NULL`) | `SplitDecapsulator` |
| X-Wing | ML-KEM-768 key + X25519 key (`CKM_ECDH1_DERIVE` on a Montgomery key), if the HSM supports X25519 | `SplitDecapsulator` |
| Composite signature | ML-DSA-65 key (external μ, or pure with context) + Ed25519 key (`CKM_EDDSA`) | `SplitSigner` |

Software tokens with ML-KEM and ML-DSA (for example kryoptic or
wolfPKCS11) are the planned CI target for the adapter, so it is tested on
every change before anyone points it at a production HSM.
