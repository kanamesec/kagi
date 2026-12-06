# Security policy

Kagi is **pre-release** (0.1.0a1). The constructions are IETF/IRTF standards
checked against their official vectors, but this implementation has not had
an independent audit or a side-channel evaluation, and it is not FIPS 140-3
validated. Treat it as pre-production until the 1.0 release notes say
otherwise.

## Reporting

Email **hello@kanamesec.com** for anything that could expose keys or
plaintext: wrong-key acceptance, parsing bugs, missing rejection checks,
secret-dependent timing, key material in logs or `Debug` output. We aim to
acknowledge within 5 working days and credit you unless you ask us not to.
Please do not open a public issue for these until a fix is out.

Non-sensitive bugs and spec-conformance questions can go to a public issue.

## Scope

In scope: Kagi's Python and Rust code, the typed key and signature framing,
suite negotiation, and any mismatch with RFC 9180, RFC 10073,
draft-connolly-cfrg-xwing-kem, draft-irtf-cfrg-concrete-hybrid-kems or
draft-ietf-hpke-pq.

Out of scope: weaknesses in ML-KEM, ML-DSA, X25519, Ed25519, Ed448, P-384,
SHA-2/SHA-3 or HPKE themselves (report those upstream), and bugs in
dependencies (pyca/cryptography, RustCrypto, dalek) unless Kagi misuses them.

Kaname's own experimental algorithm lives in
[kanamesec/rasen](https://github.com/kanamesec/rasen), where public
cryptanalysis is the point.
