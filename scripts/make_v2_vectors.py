#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Generate Rasen v2 known-answer vectors (tests/vectors/rasen_v2_kat.json).

Keys come from fixed seeds. Encapsulation and ML-DSA signing are randomized,
so the ciphertext and signature are generated once and stored; the Python and
Rust tests check that decapsulation and verification reproduce them.
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from rasen.v2 import kem, sign, suites  # noqa: E402


def seed(label: str, n: int) -> bytes:
    return hashlib.shake_256(b"RASEN-V2-KAT/" + label.encode()).digest(n)


def main() -> None:
    out = {"kem": [], "sign": []}
    ctx = b"RASEN-V2-KAT-context"
    msg = b"Rasen v2 known-answer test message"
    for sid, s in suites.KEM_SUITES.items():
        sk = kem.PrivateKey(s, seed(f"kem-{sid}", s.seed_len))
        enc = kem.encapsulate(sk.public_key(), ctx)
        out["kem"].append({
            "suite": sid, "name": s.name,
            "private_key": sk.encoded().hex(),
            "public_key": sk.public_key().encoded().hex(),
            "context": ctx.hex(),
            "ciphertext": enc.ciphertext.hex(),
            "shared_secret": enc.shared_secret.hex(),
        })
    for sid, s in suites.SIGN_SUITES.items():
        sk = sign.PrivateKey(s, seed(f"sign-{sid}", s.private_key_len))
        out["sign"].append({
            "suite": sid, "name": s.name,
            "private_key": sk.encoded().hex(),
            "public_key": sk.public_key().encoded().hex(),
            "context": ctx.hex(),
            "message": msg.hex(),
            "signature": sign.sign(sk, msg, ctx).hex(),
        })
    path = ROOT / "tests" / "vectors" / "rasen_v2_kat.json"
    path.write_text(json.dumps(out, indent=1) + "\n")
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
