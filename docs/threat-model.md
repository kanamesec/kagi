# Threat model and claims

## Assets

- The shared secret produced by Rasen-768.
- The integrity/authenticity guarantee of Rasen-Sign.
- The long-term confidentiality of data protected by the KEM.

## Adversary

- Can observe, modify, replay, and drop ciphertexts and signatures.
- Can choose public keys, ciphertexts, messages, and contexts.
- Two cases are considered separately:
  - **Quantum attacker** (can break RSA/ECC): X25519 and Ed25519 are broken,
    so security rests on ML-KEM-768 and ML-DSA-65 alone.
  - **Classical attacker** (today): security holds unless *both* strands of a
    pair are broken.

## Security claims

| Claim | Basis | Confidence |
|---|---|---|
| Rasen-768 is IND-CCA2 against quantum attackers if ML-KEM-768 is | Combiner + transcript binding | Argued, not formally proved |
| Rasen-768 is IND-CCA2 against classical attackers if ML-KEM-768 **or** X25519 is | Hybrid combiner | Argued, not formally proved |
| Rasen-Sign is EUF-CMA against quantum attackers if ML-DSA-65 is | Dual signature + domain separation | Argued, not formally proved |
| Rasen-Sign is EUF-CMA against classical attackers if ML-DSA-65 **or** Ed25519 is | Dual signature | Argued, not formally proved |
| A public key alone cannot decapsulate or sign | Separate key types | Tested |
| Context and transcript are bound | SHA3-256 over length-prefixed fields | Tested |
| Key mismatch / tampering is detected | Confirmation tag in the ciphertext, compared in constant time | Tested |
| Cross-key signature substitution fails | `pk_hash` check | Tested |
| Side-channel resistance | Not evaluated | No claim |
| Production readiness | Research code | No claim |

## Non-goals

- A new post-quantum hardness assumption.
- A replacement for a FIPS 140-3 validated module.
- A constant-time implementation.
- A formal proof.
- A DNA-based cipher.

## Failure modes

1. **ML-KEM-768 broken by a quantum attacker.** Rasen-768 fails, because
   X25519 does not resist quantum attacks. Same for ML-DSA-65 and Rasen-Sign.
2. **Both strands broken classically.** The hybrid fails. This is the
   expected limit of a two-strand design.
3. **Combiner bug.** A mismatch in length prefixes, labels, or field order
   could cause two parties to derive different secrets. The tests cover the
   happy path, context mismatch, tampering of every ciphertext region, wrong
   key, low-order X25519 points and malformed encodings, plus known-answer
   vectors and a C/Python cross-check. They are not exhaustive.
4. **Implementation bug.** The Python reference runs in-process on
   pyca/cryptography (OpenSSL); the C harness uses OpenSSL directly. Python
   cannot reliably wipe secrets from memory. Nothing has been audited.
5. **Side channel.** Timing, cache, and power leakage were not measured.
