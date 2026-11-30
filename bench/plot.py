#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
import json
from pathlib import Path

import matplotlib
matplotlib.use("Agg")
import matplotlib.pyplot as plt

ROOT = Path(__file__).resolve().parents[1]
RES = ROOT / "bench" / "results"

kaz = json.loads((RES / "kaz_attack.json").read_text())["results"]
bits = [r["N_bits"] for r in kaz]
med = [r["median_s"] * 1000 for r in kaz]
mx = [r["max_s"] * 1000 for r in kaz]

fig, ax = plt.subplots(figsize=(8, 4.5))
ax.plot(bits, med, "o-", label="median", color="#0b6e4f", linewidth=2)
ax.set_xscale("log", base=2)
ax.set_yscale("log")
ax.set_xlabel("primorial modulus size N (bits, log scale)")
ax.set_ylabel("key recovery time (ms, log scale)")
ax.set_title("KAZ-style primorial KEM: key recovery vs modulus size")
ax.grid(True, which="both", alpha=0.25)
ax.legend(loc="upper left")
for x, y in zip(bits, med):
    ax.annotate(f"{y:.1f} ms", (x, y), textcoords="offset points", xytext=(0, 8),
                ha="center", fontsize=8)
fig.tight_layout()
fig.savefig(RES / "kaz_scaling.png", dpi=180)
plt.close(fig)

bench = json.loads((RES / "rasen_bench.json").read_text())
labels = ["keygen", "encap", "decap"]
ml = [bench["mlkem768"][k]["p50_us"] for k in labels]
hx = [bench["rasen768"][k]["p50_us"] for k in labels]
x = range(len(labels))
fig, ax = plt.subplots(figsize=(7, 4))
w = 0.35
ax.bar([i - w/2 for i in x], ml, w, label="ML-KEM-768 alone", color="#457b9d")
ax.bar([i + w/2 for i in x], hx, w, label="Rasen-768 hybrid", color="#e07a5f")
ax.set_xticks(list(x)); ax.set_xticklabels(["keygen", "encapsulate", "decapsulate"])
ax.set_ylabel("median time (µs)")
ax.set_title("Rasen-768 v1 vs raw ML-KEM-768 (Apple M4 Pro, OpenSSL 3.6.3, 3000 iters)")
ax.legend()
for i, (a, b) in enumerate(zip(ml, hx)):
    ax.text(i - w/2, a + 1, f"{a:.1f}", ha="center", fontsize=8)
    ax.text(i + w/2, b + 1, f"{b:.1f}", ha="center", fontsize=8)
fig.tight_layout()
fig.savefig(RES / "rasen_perf.png", dpi=180)
plt.close(fig)
print("wrote", RES / "kaz_scaling.png", RES / "rasen_perf.png")
