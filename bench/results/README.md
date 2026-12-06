# Benchmark artifacts

Independent OpenSSL `speed` output for the primitives under Kagi's suites and
for classical baselines. Apple M4 Pro, macOS 26.6, OpenSSL 3.6.3, collected
2026-11-30 and 2026-12-06.

- `openssl_speed_kem.txt`, `openssl_speed_mlkem1024.txt` — ML-KEM-768 / ML-KEM-1024.
- `openssl_speed_sig.txt`, `openssl_speed_mldsa87.txt` — ML-DSA-65 / ML-DSA-87.
- `openssl_speed_ed25519.txt`, `openssl_speed_ed448.txt`, `openssl_speed_ecdsa_p256.txt` — classical signatures.
- `openssl_speed_rsa.txt` — RSA-2048/3072/4096.
- `openssl_speed_aes128gcm.txt`, `openssl_speed_aes256gcm.txt` — AES-GCM throughput.
- `openssl_speed_slhdsa128s.txt`, `openssl_speed_slhdsa128f.txt` — hash-based signatures.

Kagi's own Python and Rust timings are in [docs/design.md](../../docs/design.md#speed);
reproduce the Rust ones with `cargo bench --manifest-path rust/Cargo.toml --bench kagi`.
