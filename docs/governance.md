# Governance

How decisions about Kagi's cryptography, code and releases are made, and
what happens when something goes wrong.

## Roles

| Role | Who | Responsibilities |
|---|---|---|
| Maintainer | Kaname Security (Mohammad Saad) | Merges, releases, security response, roadmap. |
| Security contact | hello@kanamesec.com | Receives vulnerability reports ([SECURITY.md](../SECURITY.md)). |
| External auditor | Not yet engaged | Independent review against [audit/](../audit/README.md). |

A project with one maintainer is a single point of failure. Until there
is a second maintainer with release rights, releases are drafts that need
a person to publish them, and the key operations (tagging, publishing)
need hardware-key two-factor authentication on the maintainer account.

## Cryptographic change policy

These rules apply to any change to `src/kagi/` or `rust/src/`.

1. **Standards only.** A new algorithm, combiner or construction must be
   published by NIST, the IETF or the IRTF (an RFC or an adopted working
   group draft). Kaname's own designs go to
   [kanamesec/rasen](https://github.com/kanamesec/rasen), never here.
2. **Vectors first.** A new suite lands only with the standard's official
   test vectors passing in both Rust and Python, plus Kagi's own KAT.
3. **Wire stability.** A change to labels, field order, length prefixes or
   encodings bumps the version label and regenerates vectors. Existing
   suite IDs never change meaning.
4. **Same evidence bar.** A new suite gets property tests, a fuzz target or
   coverage in an existing one, and dudect coverage for its secret paths,
   and `docs/evals.md` is updated.
5. **Review.** Cryptographic changes need review by someone other than the
   author before merge. While there is one maintainer, that is an external
   reviewer or the auditor. Required reviews become a branch protection
   rule when the repository plan allows it.
6. **No silent downgrades.** Removing a check, adding an `unsafe`, or
   weakening a lint needs a written reason in the pull request.

## Releases

1. CI is green on `main`, including the supply-chain workflow.
2. `CHANGELOG.md` and `docs/evals.md` are updated for the release.
3. The maintainer tags `vX.Y.Z`. CI builds, signs and attests everything and
   creates a **draft** release ([supply-chain.md](supply-chain.md)).
4. The maintainer checks the draft (checksums, `gh attestation verify`,
   `cosign verify-blob`) and publishes it.
5. Publishing to crates.io or PyPI is a separate, manual step, taken only
   with trusted publishing (OIDC) and never with long-lived tokens.

Version numbers follow Semantic Versioning. Pre-1.0 minor versions may
break the API; wire formats change only with a new version label.

## Incident response

| Situation | Response |
|---|---|
| Vulnerability report | [SECURITY.md](../SECURITY.md) timelines. Private fix, advisory, CVE. |
| Compromised maintainer account or signing identity | Revoke tokens and sessions, audit recent commits and releases, publish an advisory naming affected artefacts. Sigstore signatures are tied to the workflow identity, so artefacts not built by `release.yml` on a tag will not verify. |
| Malicious dependency | cargo-deny / cargo-audit / pip-audit fail CI. Pin or remove the dependency, release, and publish an advisory if a release shipped it. |
| Customer key compromise | Not a Kagi vulnerability, but help the customer: generate new keys, re-encrypt data, revoke old public keys in their directory. |

### Algorithm break

Kagi's hybrids are built so that one broken component does not break the
whole. If a component is broken or seriously weakened:

1. **Assess** with the standards bodies' statements (NIST, IETF CFRG, and
   groups such as CIRG): which suites are affected and how badly.
2. **Policy first.** Ship an update to the built-in policy profiles that
   refuses the affected suite, so `kagi policy check` flags every key that
   uses it.
3. **Advise.** Publish an advisory saying which suite to move to. Because
   suites are negotiated by ID, applications switch without a protocol
   change.
4. **Re-encrypt.** For data at rest, provide a `kagi` command that decrypts
   with the old key and re-encrypts to a new suite, and document it.
5. **Remove.** After a stated deprecation period, the suite moves behind
   `hazmat` (decrypt only), then is removed in the next major version.

If both components of a hybrid were broken at once, there would be no
safe suite in Kagi to move to. Kagi would say so plainly and point to the
standards bodies' guidance.

## Repository settings to enable

These need the maintainer and, for some, a paid GitHub plan or a public
repository:

* Branch protection on `main`: required reviews, required status checks,
  no force pushes.
* Signed commits.
* Private vulnerability reporting (public repositories only).
* Secret scanning and push protection.
