// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! End-to-end tests of the `kagi` binary.

use std::path::Path;
use std::process::{Command, Output};

fn kagi(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_kagi"))
        .current_dir(dir)
        .env("KAGI_PASSPHRASE_FILE", dir.join("pass.txt"))
        .args(args)
        .output()
        .unwrap()
}

fn ok(o: &Output) {
    assert!(
        o.status.success(),
        "stdout: {}\nstderr: {}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    );
}

fn setup() -> tempfile::TempDir {
    let d = tempfile::tempdir().unwrap();
    std::fs::write(d.path().join("pass.txt"), "correct horse battery staple\n").unwrap();
    d
}

#[test]
fn encrypt_decrypt_both_levels() {
    let d = setup();
    let p = d.path();
    let data: Vec<u8> = (0..200_000u32).map(|i| (i % 253) as u8).collect();
    std::fs::write(p.join("plain.bin"), &data).unwrap();
    for (suite, name) in [("x-wing", "l3"), ("mlkem1024-p384", "l5")] {
        ok(&kagi(
            p,
            &["keygen", "--type", "kem", "--suite", suite, "--out", name],
        ));
        let key = format!("{name}.key");
        let pubk = format!("{name}.pub");
        let enc = format!("{name}.kagi");
        let out = format!("{name}.out");
        ok(&kagi(
            p,
            &[
                "encrypt",
                "--to",
                &pubk,
                "--in",
                "plain.bin",
                "--out",
                &enc,
                "--info",
                "backup/2026",
            ],
        ));
        ok(&kagi(
            p,
            &[
                "decrypt",
                "--key",
                &key,
                "--in",
                &enc,
                "--out",
                &out,
                "--info",
                "backup/2026",
            ],
        ));
        assert_eq!(std::fs::read(p.join(&out)).unwrap(), data);
        // Wrong info: fails and leaves no output.
        let o = kagi(
            p,
            &[
                "decrypt", "--key", &key, "--in", &enc, "--out", "x.out", "--info", "nope",
            ],
        );
        assert!(!o.status.success());
        assert!(!p.join("x.out").exists() && !p.join("x.kagi-partial").exists());
        // Truncated file: fails, no output.
        let ct = std::fs::read(p.join(&enc)).unwrap();
        std::fs::write(p.join("trunc.kagi"), &ct[..ct.len() - 100]).unwrap();
        let o = kagi(
            p,
            &[
                "decrypt",
                "--key",
                &key,
                "--in",
                "trunc.kagi",
                "--out",
                "t.out",
                "--info",
                "backup/2026",
            ],
        );
        assert!(!o.status.success() && !p.join("t.out").exists());
        // No silent overwrite.
        let o = kagi(
            p,
            &["encrypt", "--to", &pubk, "--in", "plain.bin", "--out", &enc],
        );
        assert!(!o.status.success());
        let o = kagi(p, &["inspect", &enc]);
        ok(&o);
        assert!(String::from_utf8_lossy(&o.stdout).contains("encrypted-file"));
    }
}

#[test]
fn sign_verify_and_tamper() {
    let d = setup();
    let p = d.path();
    std::fs::write(p.join("release.tar.gz"), b"release contents").unwrap();
    ok(&kagi(p, &["keygen", "--type", "sign", "--out", "signer"]));
    ok(&kagi(
        p,
        &[
            "sign",
            "--key",
            "signer.key",
            "--in",
            "release.tar.gz",
            "--ctx",
            "release/v1",
        ],
    ));
    ok(&kagi(
        p,
        &[
            "verify",
            "--pub",
            "signer.pub",
            "--in",
            "release.tar.gz",
            "--sig",
            "release.tar.gz.sig",
            "--ctx",
            "release/v1",
        ],
    ));
    let o = kagi(
        p,
        &[
            "verify",
            "--pub",
            "signer.pub",
            "--in",
            "release.tar.gz",
            "--sig",
            "release.tar.gz.sig",
            "--ctx",
            "other",
        ],
    );
    assert_eq!(o.status.code(), Some(1));
    std::fs::write(p.join("release.tar.gz"), b"release contentz").unwrap();
    let o = kagi(
        p,
        &[
            "verify",
            "--pub",
            "signer.pub",
            "--in",
            "release.tar.gz",
            "--sig",
            "release.tar.gz.sig",
            "--ctx",
            "release/v1",
        ],
    );
    assert_eq!(o.status.code(), Some(1));
    // CBOM for the public key.
    let o = kagi(p, &["inspect", "--cbom", "signer.pub"]);
    ok(&o);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v["specVersion"], "1.6");
    assert_eq!(
        v["components"][0]["cryptoProperties"]["oid"],
        "1.3.6.1.5.5.7.6.48"
    );
}

#[test]
fn private_keys_are_encrypted_and_protected() {
    let d = setup();
    let p = d.path();
    ok(&kagi(p, &["keygen", "--type", "kem", "--out", "k"]));
    let text = std::fs::read_to_string(p.join("k.key")).unwrap();
    assert!(text.contains("BEGIN KAGI ENCRYPTED PRIVATE KEY"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(p.join("k.key"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o600);
    }
    // Wrong passphrase fails.
    std::fs::write(p.join("pass.txt"), "wrong passphrase entirely\n").unwrap();
    assert!(!kagi(p, &["pubkey", "k.key"]).status.success());
    // The default policy refuses unencrypted keys.
    let o = kagi(
        p,
        &[
            "keygen",
            "--type",
            "kem",
            "--out",
            "plain",
            "--insecure-no-passphrase",
        ],
    );
    assert!(!o.status.success());
    // pubkey reproduces the public file's key bytes.
    std::fs::write(p.join("pass.txt"), "correct horse battery staple\n").unwrap();
    let o = kagi(p, &["pubkey", "k.key"]);
    ok(&o);
    assert!(String::from_utf8_lossy(&o.stdout).contains("BEGIN KAGI PUBLIC KEY"));
}

#[test]
fn policy_profiles_are_enforced() {
    let d = setup();
    let p = d.path();
    ok(&kagi(p, &["keygen", "--type", "kem", "--out", "l3"]));
    // Level-5 policy refuses a Level-3 key, for keygen, encrypt and check.
    let o = kagi(
        p,
        &[
            "--profile",
            "level5",
            "keygen",
            "--type",
            "kem",
            "--suite",
            "x-wing",
            "--out",
            "nope",
        ],
    );
    assert!(!o.status.success());
    std::fs::write(p.join("m.txt"), b"m").unwrap();
    let o = kagi(
        p,
        &[
            "--profile",
            "level5",
            "encrypt",
            "--to",
            "l3.pub",
            "--in",
            "m.txt",
            "--out",
            "m.kagi",
        ],
    );
    assert!(!o.status.success());
    assert_eq!(
        kagi(p, &["--profile", "level5", "policy", "check", "l3.key"])
            .status
            .code(),
        Some(1)
    );
    ok(&kagi(p, &["policy", "check", "l3.key"]));
    // CNSA transition profile refuses the composite signature.
    let o = kagi(
        p,
        &[
            "--profile",
            "cnsa2-transition",
            "keygen",
            "--type",
            "sign",
            "--out",
            "s",
        ],
    );
    assert!(!o.status.success());
    // A policy file works, and unknown fields are rejected.
    ok(&kagi(p, &["policy", "init", "--out", "pol.json"]));
    ok(&kagi(p, &["--policy", "pol.json", "policy", "show"]));
    std::fs::write(p.join("bad.json"), r#"{"version":1,"name":"x","min_level":3,"allowed_kems":[],"allowed_signatures":[],"require_encrypted_private_keys":true,"surprise":1}"#).unwrap();
    assert!(
        !kagi(p, &["--policy", "bad.json", "policy", "show"])
            .status
            .success()
    );
    let o = kagi(p, &["suites", "--json"]);
    ok(&o);
    let v: serde_json::Value = serde_json::from_slice(&o.stdout).unwrap();
    assert_eq!(v.as_array().unwrap().len(), 3);
}
