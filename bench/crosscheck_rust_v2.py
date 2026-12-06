#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Cross-check Rasen v2 between Rust and Python, in both directions.

For HPKE at Level 3 (X-Wing) and Level 5 (MLKEM1024-P384): Python seals and
Rust opens, Rust seals and Python opens, keys generated on either side, and
both reject a tampered ciphertext. The same for RFC 10073 signatures.

    cargo build --release --features v2 --manifest-path rust/Cargo.toml --example interop_v2
    python3 bench/crosscheck_rust_v2.py [--rounds 25]
"""
import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from rasen.v2 import hpke, kem, sign, suites  # noqa: E402

BIN = ROOT / "rust" / "target" / "release" / "examples" / "interop_v2"


def rs(*args):
    argv = [a.hex() if isinstance(a, bytes) else a for a in args]
    return json.loads(subprocess.check_output([str(BIN), *argv]))


def check(cond, what):
    if not cond:
        raise SystemExit(f"MISMATCH: {what}")


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--rounds", type=int, default=25)
    n = ap.parse_args().rounds
    for level, s in ((3, suites.HPKE_LEVEL3), (5, suites.HPKE_LEVEL5)):
        for _ in range(n):
            info, aad, pt = os.urandom(12), os.urandom(5), os.urandom(40)
            # Python key, Rust seals, Python opens.
            pk, sk = kem.keygen(s.kem_id)
            r = rs("seal", pk.encoded(), info, aad, pt)
            check(hpke.open(sk, bytes.fromhex(r["enc"]), bytes.fromhex(r["ct"]), info, aad, s) == pt,
                  f"L{level} Rust seal -> Python open")
            # Rust key, Python seals, Rust opens.
            k = rs("kem-keygen", str(level))
            rpk = kem.PublicKey.decode(bytes.fromhex(k["pk"]))
            check(kem.PrivateKey.decode(bytes.fromhex(k["sk"])).public_key() == rpk,
                  f"L{level} public key derivation")
            enc, ct = hpke.seal(rpk, pt, info, aad, s)
            check(rs("open", bytes.fromhex(k["sk"]), enc, ct, info, aad).get("pt") == pt.hex(),
                  f"L{level} Python seal -> Rust open")
            bad = bytes([ct[0] ^ 1]) + ct[1:]
            check(rs("open", bytes.fromhex(k["sk"]), enc, bad, info, aad) == {"error": "OpenError"},
                  f"L{level} Rust rejects tampering")
        print(f"HPKE Level {level}: {n} rounds each way OK")
    for _ in range(n):
        msg, ctx = os.urandom(30), os.urandom(8)
        k = rs("sign-keygen")
        rpk = sign.PublicKey.decode(bytes.fromhex(k["pk"]))
        sig = bytes.fromhex(rs("sign", bytes.fromhex(k["sk"]), msg, ctx)["sig"])
        check(sign.verify(rpk, msg, sig, ctx), "Rust sign -> Python verify")
        pk, sk = sign.keygen(1)
        psig = sign.sign(sk, msg, ctx)
        check(rs("verify", pk.encoded(), msg, psig, ctx)["ok"] is True, "Python sign -> Rust verify")
        check(rs("verify", pk.encoded(), msg + b"x", psig, ctx)["ok"] is False, "Rust rejects")
    print(f"Composite ML-DSA-65 + Ed25519: {n} rounds each way OK")


if __name__ == "__main__":
    main()
