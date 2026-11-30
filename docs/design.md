# Rasen design (螺旋, "helix")

Status: **experimental**. Rasen-768 **v1**, Rasen-Sign **v1**. No proof, no
audit, no side-channel evaluation.

## The double-helix idea

DNA survives damage because it has two complementary strands: if one is
damaged, the other still carries the information, and the cell proofreads
one against the other. Rasen applies that idea, and only that idea, to
cryptography:

- **Two strands.** Every operation runs a post-quantum primitive and a
  classical primitive side by side: ML-KEM-768 with X25519, and ML-DSA-65 with
  Ed25519.
- **Bound together.** A SHA3-256 combiner ties both strands to each other, to
  both parties' public keys and to the protocol context, so neither strand can
  be swapped out or replayed alone.
- **Proofreading.** A confirmation tag lets the receiver check that both sides
  derived the same key, and reject the ciphertext if not.

Rasen does **not** use biology as a source of hardness. There is no new
mathematical problem here: security rests on ML-KEM, ML-DSA, X25519, Ed25519
and SHA3-256. That is deliberate: new hardness assumptions need years of
public cryptanalysis before they can be trusted.

## What each strand protects against

| Attacker | Rasen-768 secure if | Rasen-Sign secure if |
|---|---|---|
| Has a large quantum computer | ML-KEM-768 is secure | ML-DSA-65 is secure |
| Classical only (today) | ML-KEM-768 **or** X25519 is secure | ML-DSA-65 **or** Ed25519 is secure |

So against a quantum attacker Rasen is exactly as strong as ML-KEM-768 /
ML-DSA-65; X25519 and Ed25519 fall to Shor's algorithm. The classical strand
is a hedge in case the lattice primitive, or its implementation, breaks before
large quantum computers exist. These are arguments, not proofs.

## Notation

- `lp(x)` = 4-byte big-endian length of `x`, then `x`.
- `H(label, a, b, ...)` = `SHA3-256(label || lp(a) || lp(b) || ...)`.
  The ASCII label is **not** length-prefixed; every field after it is.
- The labels used are prefix-free: no label is a prefix of another.

## Rasen-768 v1 (KEM)

### Keys

```
sk = (sk_mlkem, sk_x25519)        pk = (pk_mlkem: 1184 B, pk_x25519: 32 B)

public key encoding  = "RPK1" || pk_mlkem || pk_x25519           (1220 B)
private key encoding = "RSK1" || mlkem_seed (64 B) || x25519 (32 B)  (100 B, secret)
```

A public key holds only public bytes and can be decoded from its encoding.

### Encapsulation (sender has only `pk`)

```
(ss_mlkem, ct_mlkem) = ML-KEM-768.Encaps(pk_mlkem)
(eph_sk, pk_eph)     = X25519.KeyGen()
ss_x25519            = X25519(eph_sk, pk_x25519)        ; reject if all-zero

tr  = H("RASEN-768/v1/transcript", context, pk_mlkem, pk_x25519, ct_mlkem, pk_eph)
prk = H("RASEN-768/v1/combine",    ss_mlkem, ss_x25519, tr)
key = H("RASEN-768/v1/key",        prk)
tag = H("RASEN-768/v1/confirm",    prk)

ciphertext = "RSC1" || ct_mlkem (1088 B) || pk_eph (32 B) || tag (32 B)   (1156 B)
output key = key
```

`key` and `tag` are independent outputs of `prk`, so publishing `tag` does not
publish a hash of the session key.

### Decapsulation

1. Reject unless the ciphertext is exactly 1156 bytes and starts with `RSC1`.
2. `ss_mlkem = ML-KEM-768.Decaps(sk_mlkem, ct_mlkem)` (implicit rejection).
3. `ss_x25519 = X25519(sk_x25519, pk_eph)`; reject if the result is all-zero
   (low-order point).
4. Recompute `tr`, `prk`, `key`, `tag`. Compare `tag` in constant time;
   reject on mismatch.
5. Return `key`.

Every rejection is reported the same way (`DecapsulationError`, no detail).
Rejections reveal only that the ciphertext was not produced honestly for this
key and context, which the attacker already knows for any ciphertext they
forged.

### Relation to X-Wing

X-Wing (draft-connolly-cfrg-xwing-kem) is the closest published design.
Rasen-768 differs: it also hashes the ML-KEM ciphertext and public key and a
caller context into the transcript, adds an explicit confirmation tag, and
uses different labels. It is **not** wire-compatible with X-Wing or with the
TLS `X25519MLKEM768` group.

## Rasen-Sign v1 (signature)

### Keys

```
public key encoding  = "RSP1" || pk_mldsa (1952 B) || pk_ed25519 (32 B)  (1988 B)
private key encoding = "RSS1" || mldsa_seed (32 B) || ed25519_seed (32 B) (68 B, secret)
```

### Signing

```
pk_hash = H("RASEN-SIGN/v1/pk", pk_mldsa, pk_ed25519)
M       = "RASEN-SIGN/v1/msg" || lp(pk_hash) || lp(context) || message
          ; bare label, then length-prefixed fields, then the raw message
sig_pq  = ML-DSA-65.Sign(sk_mldsa, M)        ; FIPS 204, empty ctx string, hedged
sig_cl  = Ed25519.Sign(sk_ed25519, M)

signature = "RSG1" || u16(32) || pk_hash || u32(3309) || sig_pq || u16(64) || sig_cl
          (3417 B; any other length is rejected)
```

### Verification

Reject unless the encoding is exactly as above, `pk_hash` matches the
verifier's public key, and **both** signatures verify over the same `M`.

## Test vectors

- `tests/vectors/rasen_kat.json`: seed-derived keys, a stored ciphertext and
  shared secret, a stored signature and signed message.
- `c/combiner_vector.c` + `bench/crosscheck.py`: fixed inputs for the KEM
  combiner and the signed-message encoding, checked C against Python.
- `rust/tests/kat.rs` checks the Rust crate against both files above, and
  `bench/crosscheck_rust.py` runs Rust and Python against each other live.

## Versioning

Any change to labels, field order, length prefixes, encodings or the
signature layout must bump the version label. Old and new versions must not
share a key schedule. Rasen evolved from an unreleased prototype called
HELIX; its labels and encodings are not compatible with Rasen.
