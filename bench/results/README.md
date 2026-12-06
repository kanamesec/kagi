# Benchmark artifacts

Generated on 2026-11-30, Apple Silicon macOS, OpenSSL 3.6.3.

- `kaz_attack.json` — 31 trials per primorial size (128–4096 requested bits).
- `kaz_1024.json` — extra 1024-bit trials used to characterize variance.
- `rasen_bench.json` — Rasen-768 v1 / Rasen-Sign v1 C harness, 3000 iterations,
  percentiles in microseconds. Apple M4 Pro, macOS 26.6, OpenSSL 3.6.3.
- `openssl_speed_kem.txt` — independent OpenSSL `speed` output for ML-KEM-768.
- `openssl_speed_sig.txt` — independent OpenSSL `speed` output for ML-DSA-65.
- `openssl_speed_rsa.txt` — RSA-2048/3072/4096.
- `openssl_speed_aes128gcm.txt`, `openssl_speed_aes256gcm.txt` — AES-GCM throughput.
- `openssl_speed_ecdsa_p256.txt`, `openssl_speed_ed25519.txt` — classical signatures.
- `openssl_speed_slhdsa128s.txt`, `openssl_speed_slhdsa128f.txt` — hash-based signatures.
- `openssl_speed_mlkem1024.txt`, `openssl_speed_mldsa87.txt`, `openssl_speed_ed448.txt` —
  Level 5 components used by the v2 profiles (same machine and OpenSSL, added 2026-12-06).
- `kaz_scaling.png` — median key recovery time vs modulus size.
- `rasen_perf.png` — Rasen-768 vs raw ML-KEM-768 medians.

Reproduce:

```bash
cd ..
PYTHONPATH=src python3 bench/bench_kaz.py --trials 31
./c/rasen_bench --iters 3000 | tee bench/results/rasen_bench.json
python3 bench/plot.py
```
