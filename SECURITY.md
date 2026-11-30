# Security policy

Rasen is **experimental research code**. There are no supported
production versions. Do not use it to protect real data.

## Reporting

- **Design breaks** (cryptanalysis of the construction): please publish them
  as a GitHub issue. Open discussion is the point of this project.
- **Implementation bugs** that could hurt someone experimenting with the code
  (for example private-key exposure, memory safety in the C harness): email
  hello@kanamesec.com. We aim to acknowledge within 5 working days and will
  credit you unless you ask us not to.

## Scope

In scope: the Rasen-768 combiner, Rasen-Sign construction, encodings, the
Python reference, and the C harness.

Out of scope: vulnerabilities in ML-KEM, ML-DSA, X25519, Ed25519 or SHA-3
themselves (report those upstream, e.g. to OpenSSL), and the KAZ model, which
reproduces a published attack and is insecure by design.
