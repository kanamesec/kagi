#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Generate Rasen v2 known-answer vectors (tests/vectors/rasen_v2_kat.json).

Keys come from fixed seeds. HPKE encapsulation and ML-DSA signing are
randomized, so the ciphertext and signature are generated once and stored;
the Python and Rust tests check that opening and verification reproduce them.
These cover Rasen's typed key framing; the primitives themselves are checked
against the official X-Wing, HPKE-PQ and RFC 10073 vectors.
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from rasen.v2 import hpke, kem, sign, suites  # noqa: E402


def seed(label: str, n: int) -> bytes:
    return hashlib.shake_256(b"RASEN-V2-KAT/" + label.encode()).digest(n)


def main() -> None:
    out = {"kem": [], "sign": []}
    ctx = b"RASEN-V2-KAT-context"
    msg = b"Rasen v2 known-answer test message"
    for hs in (suites.HPKE_LEVEL3, suites.HPKE_LEVEL5):
        s = hs.kem
        sk = kem.PrivateKey(s, seed(f"kem-{s.kem_id}", s.seed_len))
        enc, ct = hpke.seal(sk.public_key(), msg, info=ctx, aad=b"aad", suite=hs)
        out["kem"].append({
            "kem_id": s.kem_id, "kdf_id": hs.kdf_id, "aead_id": hs.aead_id, "name": s.name,
            "private_key": sk.encoded().hex(),
            "public_key": sk.public_key().encoded().hex(),
            "info": ctx.hex(), "aad": b"aad".hex(), "plaintext": msg.hex(),
            "enc": enc.hex(), "ciphertext": ct.hex(),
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
