# Contributing to Rasen

The most valuable contribution right now is **trying to break it**.

## Cryptanalysis and attacks

- Found a flaw in the combiner, transcript binding, encodings, or the
  signature construction? Open an issue titled `[break] ...` with the
  argument or a proof of concept. Public discussion is welcome: Rasen is
  not deployed anywhere and is not meant to be.
- Implementation bugs that could affect someone already experimenting with it
  (for example key leakage) can go to hello@kanamesec.com first; see
  [SECURITY.md](SECURITY.md).
- Broken designs are documented, not hidden. Accepted breaks are credited in
  `docs/` and in the release notes.

## Code, tests and docs

1. Read [CLA.md](CLA.md). Every pull request needs a signed CLA, because the
   project is dual-licensed (AGPL-3.0 and commercial; see
   [COMMERCIAL.md](COMMERCIAL.md)).
2. Add the SPDX header to new source files:
   `# SPDX-License-Identifier: AGPL-3.0-only`.
3. Run `PYTHONPATH=src pytest -q` (needs OpenSSL 3.5+).
4. Any change to labels, field order, length prefixes or wire formats must
   bump the version label (`v1` → `v2`) and add new test vectors.
5. Do not submit code copied from proprietary cryptographic products.
