#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Check that the C encodings match the Python reference.

Covers the Rasen-768 v1 combiner (transcript, key, confirmation tag) and the
Rasen-Sign v1 signed-message encoding.
"""
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from rasen import kem, sign  # noqa: E402


def python_vectors() -> dict[str, str]:
    ctx = bytes(range(32))
    pk1 = bytes((i * 7 + 3) & 0xFF for i in range(1184))
    pk2 = bytes(0x40 + i for i in range(32))
    ct1 = bytes((i * 11 + 5) & 0xFF for i in range(1088))
    ct2 = bytes(0x80 + i for i in range(32))
    ss1 = bytes(0xC0 + i for i in range(32))
    ss2 = bytes(0x20 + i for i in range(32))
    spk1 = bytes((i * 13 + 1) & 0xFF for i in range(1952))
    spk2 = bytes(0xA0 + i for i in range(32))
    msg = b"Rasen-test-message"

    tr = kem.transcript(ctx, pk1, pk2, ct1, ct2)
    key, tag = kem.combine(ss1, ss2, tr)
    ph = sign.pk_hash(spk1, spk2)
    sm = sign.signed_message(ph, ctx, msg)
    return {
        "transcript": tr.hex(),
        "shared_secret": key.hex(),
        "confirmation": tag.hex(),
        "sign_pk_hash": ph.hex(),
        "signed_message": sm.hex(),
    }


def main() -> None:
    subprocess.run(["make", "-C", str(ROOT / "c"), "combiner_vector"], check=True,
                   stdout=subprocess.DEVNULL)
    got = json.loads(subprocess.check_output([str(ROOT / "c" / "combiner_vector")]))
    for name, expected in python_vectors().items():
        assert got[name] == expected, f"{name} mismatch: C={got[name]} py={expected}"
        print(f"{name}: match")


if __name__ == "__main__":
    main()
