# Supply chain

How Kagi's dependencies are controlled, how releases are built, and how to
check that a file you downloaded is the one CI built from this repository.

## Dependencies

| Control | Where | What it enforces |
|---|---|---|
| Lockfiles | `rust/Cargo.lock`, `rust/cli/Cargo.lock` | Every CI and release build uses `--locked`. |
| cargo-deny | `rust/deny.toml`, `rust/cli/deny.toml`; `supply-chain.yml` on every PR, push and nightly | Any RustSec advisory or yanked crate fails the build. Licences must be on an allow-list compatible with AGPL-3.0 and the commercial licence. Crates only from crates.io, no git dependencies, no wildcard versions. `openssl` and `openssl-sys` are banned from the Rust crate. |
| cargo-audit | same workflow | Second advisory check, `--deny warnings` (also fails on unmaintained crates). |
| pip-audit | same workflow | Advisories for the Python package and its runtime dependencies. |
| Dependabot | `.github/dependabot.yml` | Weekly update PRs for both Cargo trees, pip and GitHub Actions. Each goes through the full CI. |

Exceptions to an advisory go in `ignore` in `deny.toml` with a reason and a
review date. There are none today.

The Rust crate's runtime dependencies are the RustCrypto and dalek crates
(`ml-kem`, `ml-dsa`, `p384`, `x25519-dalek`, `ed25519-dalek`, `sha2`,
`sha3`, `hkdf`, `aes-gcm`, `chacha20poly1305`, `zeroize` and their own
dependencies). The Python package depends only on pyca/cryptography.

## Releases

A tag `v*` runs `.github/workflows/release.yml`, which:

1. Builds the `kagi` CLI for Linux x86_64 and macOS arm64 with
   `--locked`, `SOURCE_DATE_EPOCH` from the tag commit and
   `--remap-path-prefix`, so no build-machine paths end up in the binary.
2. Builds the Python sdist and wheel and checks them with `twine check`.
3. Packages the Rust crate (`cargo package`), without publishing it.
4. Writes CycloneDX SBOMs: the crate and the CLI (`cargo cyclonedx`,
   CycloneDX 1.5) and the Python package (from a clean virtualenv that holds
   only Kagi and its runtime dependencies).
5. Writes `SHA256SUMS`.
6. Creates a SLSA build-provenance attestation for every file
   (`actions/attest-build-provenance`), signed through Sigstore with the
   workflow's GitHub identity.
7. Signs every file with Sigstore cosign (keyless) and stores a
   `.sigstore.json` bundle next to it.
8. Creates a **draft** GitHub release.

Nothing is uploaded to PyPI or crates.io by CI. A maintainer reviews the
draft, and publishing to package registries is a separate, manual,
deliberate step.

## Verifying a download

```bash
# 1. Checksum
sha256sum --check --ignore-missing SHA256SUMS

# 2. Provenance: built by this repository's release workflow
gh attestation verify kagi-x86_64-unknown-linux-gnu --repo kanamesec/kagi

# 3. Signature
cosign verify-blob \
  --bundle kagi-x86_64-unknown-linux-gnu.sigstore.json \
  --certificate-identity-regexp '^https://github.com/kanamesec/kagi/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  kagi-x86_64-unknown-linux-gnu
```

## Reproducible builds

`supply-chain.yml` checks on every PR that two clean builds give identical
files:

* **CLI (Linux):** built twice from `git archive` of the same commit, in
  the same directory, with the release flags. The binaries are compared
  with `cmp`. Verified locally on 2026-12-06: identical SHA-256.
* **Python wheel:** built twice with `SOURCE_DATE_EPOCH`. Verified locally:
  identical SHA-256.

To reproduce a released CLI binary yourself, build the tagged commit at the
same absolute path the release used (`/home/runner/work/kagi/kagi`) with the
same stable toolchain and flags as `release.yml`, then compare hashes.
Cargo includes the absolute path of path dependencies in symbol names, so a
different build directory gives a different (but equally valid) binary;
`--remap-path-prefix` removes the paths from debug strings but not from
those hashes.

macOS binaries are not yet checked for reproducibility.

## SLSA level

The release workflow runs on GitHub-hosted runners and produces signed,
non-forgeable provenance through GitHub artifact attestations, which is
the basis for SLSA Build Level 2; GitHub documents Level 3 when the build
runs in a reusable workflow with isolated signing
([GitHub docs](https://docs.github.com/en/actions/concepts/security/artifact-attestations)). Moving the build into a
reusable workflow is a planned change. No third party has assessed Kagi's
SLSA level.

## What this does not cover

* A compromised maintainer account or a malicious change that passes
  review. Branch protection with required reviews and signed commits are
  repository settings the maintainers must enable.
* Vulnerabilities not yet in the RustSec or PyPI advisory databases.
* The toolchains themselves (rustc, CPython, the GitHub runner images).
