#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Generate known-answer test vectors (tests/vectors/rasen_kat.json).

Keys are derived from fixed seeds. ML-KEM encapsulation and ML-DSA signing are
randomized, so the ciphertext and signature are generated once and stored;
the tests then check that decapsulation and verification reproduce the stored
results. Re-running this script produces a new, equally valid file.
"""
import hashlib
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from rasen import kem, sign  # noqa: E402


def seed(label: str, n: int) -> bytes:
    return hashlib.shake_256(b"RASEN-KAT/" + label.encode()).digest(n)


def main() -> None:
    kem_sk = kem.RasenPrivateKey.decode(kem.SK_MAGIC + seed("kem-mlkem", 64) + seed("kem-x25519", 32))
    ctx = b"RASEN-KAT-context"
    enc = kem.encapsulate(kem_sk.public_key(), ctx)

    sig_sk = sign.RasenPrivateKey.decode(sign.SK_MAGIC + seed("sig-mldsa", 32) + seed("sig-ed25519", 32))
    msg = b"RASEN-KAT message"
    sig = sign.sign(sig_sk, msg, ctx).signature

    out = {
        "note": "Rasen-768 v1 and Rasen-Sign v1 known-answer vectors. Hex encoded.",
        "kem": {
            "private_key": kem_sk.encoded().hex(),
            "public_key": kem_sk.public_key().encoded().hex(),
            "context": ctx.hex(),
            "ciphertext": enc.ciphertext.encoded().hex(),
            "shared_secret": enc.shared_secret.hex(),
        },
        "sign": {
            "private_key": sig_sk.encoded().hex(),
            "public_key": sig_sk.public_key().encoded().hex(),
            "context": ctx.hex(),
            "message": msg.hex(),
            "signed_message": sign.signed_message(sig_sk.public_key().key_hash(), ctx, msg).hex(),
            "signature": sig.encoded().hex(),
        },
    }
    path = ROOT / "tests" / "vectors" / "rasen_kat.json"
    path.write_text(json.dumps(out, indent=2) + "\n")
    print(f"wrote {path}")


if __name__ == "__main__":
    main()
