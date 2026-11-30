#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Measure the KAZ-style key-recovery attack across primorial sizes."""

from __future__ import annotations

import argparse
import json
import platform
import statistics
import sys
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from rasen import kaz  # noqa: E402


def run(bits: int, trials: int) -> dict:
    t0 = time.perf_counter()
    params = kaz.make_params(bits)
    param_s = time.perf_counter() - t0

    rows = []
    for _ in range(trials):
        pk, sk = kaz.keygen(params)
        res = kaz.recover_private_key(pk)
        rows.append({
            "seconds": res.elapsed_s,
            "recovered": res.recovered,
            "exact": (res.a1, res.a2) == (sk.a1, sk.a2),
            "a1": res.a1,
            "a2": res.a2,
        })

    times = [r["seconds"] for r in rows]
    return {
        "requested_bits": bits,
        "N_bits": params.N.bit_length(),
        "primes": len(params.primes),
        "max_prime": params.max_prime,
        "sum_primes": sum(params.primes),
        "o1_bits": params.o1.bit_length(),
        "o2_bits": params.o2.bit_length(),
        "param_gen_s": round(param_s, 6),
        "trials": trials,
        "median_s": round(statistics.median(times), 6),
        "min_s": round(min(times), 6),
        "max_s": round(max(times), 6),
        "all_recovered": all(r["recovered"] for r in rows),
        "exact_matches": sum(r["exact"] for r in rows),
        "rows": rows,
    }


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--bits", type=int, nargs="+", default=[128, 256, 512, 1024, 2048, 4096])
    ap.add_argument("--trials", type=int, default=31)
    ap.add_argument("--out", type=Path, default=Path("bench/results/kaz_attack.json"))
    args = ap.parse_args()

    results = []
    for bits in args.bits:
        r = run(bits, args.trials)
        results.append(r)
        print(json.dumps({k: r[k] for k in r if k != "rows"}))

    payload = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "platform": platform.platform(),
        "python": platform.python_version(),
        "results": results,
    }
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_text(json.dumps(payload, indent=2) + "\n")
    print(f"wrote {args.out}")


if __name__ == "__main__":
    main()
