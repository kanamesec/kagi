# Contributing to Kagi

Kagi implements published standards and nothing else. Contributions that keep
it that way are welcome.

1. Read [CLA.md](CLA.md). Every pull request needs a signed CLA, because the
   project is dual-licensed (AGPL-3.0 and commercial; see
   [COMMERCIAL.md](COMMERCIAL.md)).
2. Add the SPDX header to new source files.
3. Run the checks before you open a PR:
   ```bash
   PYTHONPATH=src pytest -q
   cargo test --locked --manifest-path rust/Cargo.toml
   cargo build --release --locked --manifest-path rust/Cargo.toml --example interop
   python bench/crosscheck_rust.py --rounds 25
   ```
4. A new suite must cite its RFC or draft, ship that document's official test
   vectors, and pass in **both** Python and Rust with a live cross-check.
5. No custom cryptography. New constructions belong in
   [kanamesec/rasen](https://github.com/kanamesec/rasen), Kaname's research
   track, not here.
6. Any change to framing or wire format needs new test vectors and a
   CHANGELOG entry.
7. Security-sensitive bugs go to hello@kanamesec.com first; see
   [SECURITY.md](SECURITY.md).
