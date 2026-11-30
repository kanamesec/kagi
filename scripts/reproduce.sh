#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

export PYTHONPATH=src
pytest -q
python3 bench/bench_kaz.py --trials 31
make -C c
python3 bench/crosscheck.py
./c/rasen_bench --iters 3000 | tee bench/results/rasen_bench.json
openssl speed -kem-algorithms -seconds 3 ML-KEM-768 | tee bench/results/openssl_speed_kem.txt
openssl speed -signature-algorithms -seconds 3 ML-DSA-65 | tee bench/results/openssl_speed_sig.txt
python3 bench/plot.py
echo "done"
