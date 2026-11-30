#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Cross-check the Rust crate (rust/) against the Python reference.

Runs both directions for each operation: Python encapsulates and Rust
decapsulates, Rust encapsulates and Python decapsulates, and the same for
signatures. Also checks that both derive the same public key from the same
private-key seeds, and that both reject the same tampered inputs.

    cargo build --release --manifest-path rust/Cargo.toml --example interop
    python3 bench/crosscheck_rust.py [--rounds 25]
"""
import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from rasen import kem, sign  # noqa: E402

BIN = ROOT / "rust" / "target" / "release" / "examples" / "interop"


def rs(*args: str | bytes) -> dict:
    argv = [a.hex() if isinstance(a, bytes) else a for a in args]
    return json.loads(subprocess.check_output([str(BIN), *argv]))


def h(s: str) -> bytes:
    return bytes.fromhex(s)


def check(cond: bool, what: str) -> None:
    if not cond:
        raise SystemExit(f"MISMATCH: {what}")


def kem_round(ctx: bytes) -> None:
    # Python key, Rust encapsulates, Python decapsulates.
    pk, sk = kem.keygen()
    r = rs("kem-encap", pk.encoded(), ctx)
    check(kem.decapsulate(sk, h(r["ct"]), ctx).shared_secret == h(r["ss"]), "rust encap -> py decap")
    check(rs("kem-pk", sk.encoded())["pk"] == pk.encoded().hex(), "kem pk derivation")
    # Tampered Rust ciphertext: Python rejects.
    bad = bytearray(h(r["ct"])); bad[-1] ^= 1
    try:
        kem.decapsulate(sk, bytes(bad), ctx)
        check(False, "py accepted tampered rust ct")
    except kem.DecapsulationError:
        pass

    # Rust key, Python encapsulates, Rust decapsulates.
    k = rs("kem-keygen")
    py_sk = kem.RasenPrivateKey.decode(h(k["sk"]))
    check(py_sk.public_key().encoded().hex() == k["pk"], "rust keygen pk vs py derivation")
    enc = kem.encapsulate(kem.RasenPublicKey.decode(h(k["pk"])), ctx)
    ct = enc.ciphertext.encoded()
    check(rs("kem-decap", k["sk"], ct, ctx).get("ss") == enc.shared_secret.hex(), "py encap -> rust decap")
    check("error" in rs("kem-decap", k["sk"], ct, ctx + b"x"), "rust accepted wrong context")


def sign_round(ctx: bytes, msg: bytes) -> None:
    pk, sk = sign.keygen()
    r = rs("sign", sk.encoded(), msg, ctx)
    check(sign.verify(pk, msg, h(r["sig"]), ctx), "rust sign -> py verify")
    check(not sign.verify(pk, msg + b"!", h(r["sig"]), ctx), "py accepted wrong msg")
    check(rs("sign-pk", sk.encoded())["pk"] == pk.encoded().hex(), "sign pk derivation")

    k = rs("sign-keygen")
    py_sk = sign.RasenPrivateKey.decode(h(k["sk"]))
    check(py_sk.public_key().encoded().hex() == k["pk"], "rust sign keygen pk vs py derivation")
    sig = sign.sign(py_sk, msg, ctx).signature.encoded()
    check(rs("verify", k["pk"], msg, sig, ctx)["ok"] is True, "py sign -> rust verify")
    check(rs("verify", k["pk"], msg, sig, ctx + b"x")["ok"] is False, "rust accepted wrong ctx")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=25)
    n = ap.parse_args().rounds
    if not BIN.exists():
        subprocess.run(["cargo", "build", "--release", "--manifest-path",
                        str(ROOT / "rust" / "Cargo.toml"), "--example", "interop"], check=True)
    for i in range(n):
        ctx = os.urandom(i % 40)
        kem_round(ctx)
        sign_round(ctx, os.urandom(i * 7))
    print(f"Rust <-> Python: {n} KEM rounds and {n} signature rounds, both directions: match")


if __name__ == "__main__":
    main()
