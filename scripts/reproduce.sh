#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."

export PYTHONPATH=src
pytest -q
cargo test --locked --manifest-path rust/Cargo.toml
cargo build --release --locked --manifest-path rust/Cargo.toml --example interop
python3 bench/crosscheck_rust.py --rounds 25
openssl speed -kem-algorithms -seconds 3 ML-KEM-768 ML-KEM-1024 | tee bench/results/openssl_speed_kem.txt
openssl speed -signature-algorithms -seconds 3 ML-DSA-65 ML-DSA-87 | tee bench/results/openssl_speed_sig.txt
echo "done"
