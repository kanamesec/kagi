# Security policy

Kagi is **pre-release** (0.1.0a1). Its constructions are IETF/IRTF
standards checked against their official vectors. The implementation has
had the maintainers' own testing ([docs/evals.md](docs/evals.md)), but **no
independent audit**, and it is **not FIPS 140-3 validated**
([docs/fips.md](docs/fips.md)). Treat it as pre-production until the 1.0
release notes say otherwise.

## Supported versions

| Version | Security fixes |
|---|---|
| `main` | Yes |
| 0.1.x pre-releases | Latest pre-release only |

After 1.0, the latest minor release and the one before it get security
fixes for at least 12 months.

## Reporting a vulnerability

Please report privately. Use either:

* email **hello@kanamesec.com** with "SECURITY" in the subject; or
* GitHub private vulnerability reporting (**Security → Report a
  vulnerability**), once this repository is public.

Include what you found, how to reproduce it, the version or commit, and
the impact you expect. Proof-of-concept code is welcome. Please do not
open a public issue, discussion or pull request for a vulnerability until
a fix is released.

Examples of what we want to hear about: wrong-key or tampered-ciphertext
acceptance, signature forgery, parser crashes, missing rejection checks,
secret-dependent timing, key material in logs, errors or `Debug` output,
faults that leak keys, weaknesses in the keystore or file format, and
release-pipeline or supply-chain problems.

## What happens next

| Step | Target |
|---|---|
| Acknowledge your report | 3 working days |
| Confirm or reject it, with a severity (CVSS v4.0) | 10 working days |
| Fix released for Critical or High | 30 days from confirmation |
| Fix released for Medium or Low | 90 days from confirmation |
| Public disclosure | When the fix ships, or 90 days after your report, whichever is first, unless we agree a different date with you |

We keep you updated at least every 14 days while a report is open.

## Advisories and CVEs

Confirmed vulnerabilities are published as GitHub Security Advisories on
this repository. GitHub is a CVE Numbering Authority, so we request a CVE
through the advisory. We also report Rust issues to the RustSec advisory
database and Python issues to the PyPI advisory database once those
packages are published, so `cargo audit` and `pip-audit` warn users.

Each advisory states the affected versions, the fixed version, the
severity, workarounds, and credit to the reporter unless they prefer to
stay anonymous.

## Safe harbour

We will not take legal action against research done in good faith that
follows this policy: test only against your own keys, data and
deployments, avoid harming others' data or service, and give us a
reasonable time to fix the problem before you publish.

## Scope

In scope: Kagi's Python and Rust code, the CLI, the typed key, signature,
keystore and encrypted-file formats, suite negotiation and policy, the key
provider interfaces, the release workflows, and any mismatch with RFC
9180, RFC 10073, draft-connolly-cfrg-xwing-kem,
draft-irtf-cfrg-concrete-hybrid-kems or draft-ietf-hpke-pq.

Out of scope: weaknesses in ML-KEM, ML-DSA, X25519, Ed25519, Ed448, P-384,
SHA-2, SHA-3 or HPKE themselves (report those to the standards bodies), and
bugs in dependencies (pyca/cryptography, OpenSSL, RustCrypto, dalek)
unless Kagi misuses them. We will still help route those reports.

If a standardised algorithm Kagi uses is broken, we follow the suite
rotation plan in [docs/governance.md](docs/governance.md#algorithm-break).

Kaname's own experimental algorithm lives in
[kanamesec/rasen](https://github.com/kanamesec/rasen), where public
cryptanalysis is the point.
