// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! `kagi`: hybrid post-quantum file encryption and signatures.
//!
//! Every command runs under a crypto-agility policy (`--profile`, or
//! `--policy FILE`). Private keys are stored encrypted with Argon2id +
//! AES-256-GCM unless you explicitly opt out.

#![forbid(unsafe_code)]

mod armor;
mod filecrypt;
mod keystore;
mod policy;

use std::fs::{self, File, OpenOptions};
use std::io::{self, BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand, ValueEnum};
use kagi::kem::{self, Kem};
use kagi::{hpke, sign};
use serde_json::json;
use sha2::{Digest, Sha256, Sha512};
use zeroize::Zeroizing;

use armor::Armored;
use policy::{Policy, kem_from_name, kem_name};

#[derive(Parser)]
#[command(
    name = "kagi",
    version,
    about = "Hybrid post-quantum encryption and signatures (pre-release, not audited)"
)]
struct Cli {
    /// Built-in policy profile: default, level5, cnsa2-transition.
    #[arg(long, global = true, default_value = "default")]
    profile: String,
    /// Policy file (JSON). Overrides --profile.
    #[arg(long, global = true)]
    policy: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum KeyType {
    /// Encryption key (hybrid KEM for HPKE).
    Kem,
    /// Signing key (RFC 10073 composite ML-DSA-65 + Ed25519).
    Sign,
}

#[derive(Subcommand)]
enum Cmd {
    /// Generate a key pair: NAME.key (private) and NAME.pub (public).
    Keygen {
        #[arg(long = "type", value_enum)]
        key_type: KeyType,
        /// KEM suite for encryption keys: x-wing (Level 3) or mlkem1024-p384 (Level 5).
        #[arg(long, default_value = "x-wing")]
        suite: String,
        /// Output path prefix.
        #[arg(long)]
        out: PathBuf,
        /// Store the private key unencrypted. Refused if the policy requires encryption.
        #[arg(long)]
        insecure_no_passphrase: bool,
        /// Overwrite existing files.
        #[arg(long)]
        force: bool,
    },
    /// Print the public key for a private key file.
    Pubkey { key: PathBuf },
    /// Encrypt a file to a public key.
    Encrypt {
        #[arg(long)]
        to: PathBuf,
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
        /// Application context bound into the encryption.
        #[arg(long, default_value = "")]
        info: String,
        /// Plaintext chunk size in bytes.
        #[arg(long, default_value_t = filecrypt::DEFAULT_CHUNK)]
        chunk: u32,
        #[arg(long)]
        force: bool,
    },
    /// Decrypt a file. The output appears only if the whole file verifies.
    Decrypt {
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "")]
        info: String,
        #[arg(long)]
        force: bool,
    },
    /// Sign a file (detached signature).
    Sign {
        #[arg(long)]
        key: PathBuf,
        #[arg(long = "in")]
        input: PathBuf,
        /// Signature output (default: INPUT.sig).
        #[arg(long)]
        out: Option<PathBuf>,
        /// Signature context (at most 255 bytes), e.g. "release/v1".
        #[arg(long, default_value = "")]
        ctx: String,
        #[arg(long)]
        force: bool,
    },
    /// Verify a detached signature. Exit code 0 only if it is valid.
    Verify {
        #[arg(long = "pub")]
        public: PathBuf,
        #[arg(long = "in")]
        input: PathBuf,
        #[arg(long)]
        sig: PathBuf,
        #[arg(long, default_value = "")]
        ctx: String,
    },
    /// List the supported suites and the standards behind them.
    Suites {
        #[arg(long)]
        json: bool,
    },
    /// Describe a Kagi key, signature or encrypted file.
    Inspect {
        file: PathBuf,
        /// Print a CycloneDX 1.6 CBOM fragment instead.
        #[arg(long)]
        cbom: bool,
    },
    /// Show, write or check a policy.
    Policy {
        #[command(subcommand)]
        cmd: PolicyCmd,
    },
}

#[derive(Subcommand)]
enum PolicyCmd {
    /// Print the active policy as JSON.
    Show,
    /// Write a built-in profile to a file to start from.
    Init {
        #[arg(long)]
        out: PathBuf,
    },
    /// Check a key file against the active policy. Exit 0 if it complies.
    Check { key: PathBuf },
}

type R<T> = Result<T, String>;

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            eprintln!("kagi: {e}");
            ExitCode::from(2)
        }
    }
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn load_policy(cli: &Cli) -> R<Policy> {
    let p = match &cli.policy {
        Some(path) => {
            let s = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
            serde_json::from_str::<Policy>(&s).map_err(|e| format!("bad policy file: {e}"))?
        }
        None => Policy::profile(&cli.profile)
            .ok_or_else(|| format!("unknown profile '{}'", cli.profile))?,
    };
    p.validate()?;
    Ok(p)
}

fn create(path: &Path, force: bool, private: bool) -> R<File> {
    let mut o = OpenOptions::new();
    o.write(true);
    if force {
        o.create(true).truncate(true);
    } else {
        o.create_new(true);
    }
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        o.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    o.open(path).map_err(|e| {
        if e.kind() == io::ErrorKind::AlreadyExists {
            format!("{} exists (use --force to overwrite)", path.display())
        } else {
            format!("{}: {e}", path.display())
        }
    })
}

fn read_armor(path: &Path) -> R<Armored> {
    let s = fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    armor::decode(&s).map_err(|e| format!("{}: {e}", path.display()))
}

fn fingerprint(pub_bytes: &[u8]) -> String {
    let d = Sha256::digest(pub_bytes);
    d[..16].iter().map(|b| format!("{b:02x}")).collect()
}

fn passphrase(confirm: bool) -> R<Zeroizing<Vec<u8>>> {
    if let Ok(path) = std::env::var("KAGI_PASSPHRASE_FILE") {
        let s = Zeroizing::new(fs::read(&path).map_err(|e| format!("{path}: {e}"))?);
        let t: Vec<u8> = s.strip_suffix(b"\n").unwrap_or(&s).to_vec();
        return Ok(Zeroizing::new(t));
    }
    let p = Zeroizing::new(
        rpassword::prompt_password("Passphrase: ").map_err(|e| format!("passphrase: {e}"))?,
    );
    if confirm {
        let q = Zeroizing::new(
            rpassword::prompt_password("Repeat passphrase: ")
                .map_err(|e| format!("passphrase: {e}"))?,
        );
        if *p != *q {
            return Err("passphrases do not match".into());
        }
    }
    Ok(Zeroizing::new(p.as_bytes().to_vec()))
}

enum Private {
    Kem(Box<kem::PrivateKey>),
    Sign(Box<sign::PrivateKey>),
}

fn created(a: &Armored) -> Option<u64> {
    a.header("Created-Unix").and_then(|v| v.parse().ok())
}

fn load_private(path: &Path, pol: &Policy) -> R<(Private, Armored)> {
    let a = read_armor(path)?;
    let secret = match a.label.as_str() {
        keystore::LABEL_ENCRYPTED => keystore::open(&a, &passphrase(false)?)?,
        keystore::LABEL_PLAINTEXT => {
            if pol.require_encrypted_private_keys {
                return Err(format!(
                    "policy '{}' requires encrypted private keys; {} is unencrypted",
                    pol.name,
                    path.display()
                ));
            }
            Zeroizing::new(a.body.clone())
        }
        _ => return Err(format!("{} is not a Kagi private key", path.display())),
    };
    pol.check_age(created(&a), now())?;
    let k = if secret.starts_with(kem::SK_MAGIC) {
        Private::Kem(Box::new(
            kem::PrivateKey::from_bytes(&secret).map_err(|e| e.to_string())?,
        ))
    } else if secret.starts_with(sign::SK_MAGIC) {
        Private::Sign(Box::new(
            sign::PrivateKey::from_bytes(&secret).map_err(|e| e.to_string())?,
        ))
    } else {
        return Err("unrecognised private key".into());
    };
    Ok((k, a))
}

fn run(cli: Cli) -> R<ExitCode> {
    let pol = load_policy(&cli)?;
    match cli.cmd {
        Cmd::Keygen {
            key_type,
            ref suite,
            ref out,
            insecure_no_passphrase,
            force,
        } => {
            if insecure_no_passphrase && pol.require_encrypted_private_keys {
                return Err(format!(
                    "policy '{}' requires encrypted private keys",
                    pol.name
                ));
            }
            let (secret, public, suite_name, kind) = match key_type {
                KeyType::Kem => {
                    let k =
                        kem_from_name(suite).ok_or_else(|| format!("unknown suite '{suite}'"))?;
                    pol.check_kem(k)?;
                    let (pk, sk) = kem::try_keygen(k).map_err(|e| e.to_string())?;
                    (sk.to_bytes(), pk.to_bytes(), kem_name(k), "kem")
                }
                KeyType::Sign => {
                    pol.check_signature()?;
                    let (pk, sk) = sign::try_keygen().map_err(|e| e.to_string())?;
                    (
                        sk.to_bytes(),
                        pk.to_bytes(),
                        policy::SIG_MLDSA65_ED25519,
                        "sign",
                    )
                }
            };
            let fp = fingerprint(&public);
            let headers = vec![
                ("Kagi-Type".to_string(), kind.to_string()),
                ("Suite".to_string(), suite_name.to_string()),
                ("Created-Unix".to_string(), now().to_string()),
                ("Fingerprint".to_string(), fp.clone()),
            ];
            let priv_armor = if insecure_no_passphrase {
                Armored {
                    label: keystore::LABEL_PLAINTEXT.into(),
                    headers: headers.clone(),
                    body: secret.to_vec(),
                }
            } else {
                keystore::seal(
                    &secret,
                    &passphrase(true)?,
                    headers.clone(),
                    keystore::DEFAULT_KDF,
                )?
            };
            let pub_armor = Armored {
                label: "PUBLIC KEY".into(),
                headers,
                body: public,
            };
            let kp = out.with_extension("key");
            let pp = out.with_extension("pub");
            create(&kp, force, true)?
                .write_all(armor::encode(&priv_armor).as_bytes())
                .map_err(|e| e.to_string())?;
            create(&pp, force, false)?
                .write_all(armor::encode(&pub_armor).as_bytes())
                .map_err(|e| e.to_string())?;
            println!("{} {}  fingerprint {fp}", kp.display(), pp.display());
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Pubkey { ref key } => {
            let (k, a) = load_private(key, &pol)?;
            let body = match &k {
                Private::Kem(sk) => sk.public_key().to_bytes(),
                Private::Sign(sk) => sk.public_key().to_bytes(),
            };
            let headers = a
                .headers
                .iter()
                .filter(|(h, _)| h != "Encrypted")
                .cloned()
                .collect();
            print!(
                "{}",
                armor::encode(&Armored {
                    label: "PUBLIC KEY".into(),
                    headers,
                    body
                })
            );
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Encrypt {
            ref to,
            ref input,
            ref out,
            ref info,
            chunk,
            force,
        } => {
            let a = read_armor(to)?;
            let pk = kem::PublicKey::from_bytes(&a.body)
                .map_err(|_| format!("{} is not a Kagi encryption public key", to.display()))?;
            pol.check_kem(pk.kem())?;
            let suite = match pk.kem() {
                Kem::XWing => hpke::LEVEL3,
                Kem::MlKem1024P384 => hpke::LEVEL5,
            };
            let mut r =
                BufReader::new(File::open(input).map_err(|e| format!("{}: {e}", input.display()))?);
            let mut w = BufWriter::new(create(out, force, false)?);
            let n = filecrypt::encrypt(&pk, suite, info.as_bytes(), chunk, &mut r, &mut w)?;
            eprintln!(
                "encrypted {n} bytes to {} ({})",
                fingerprint(&pk.to_bytes()),
                kem_name(pk.kem())
            );
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Decrypt {
            ref key,
            ref input,
            ref out,
            ref info,
            force,
        } => {
            let (k, _) = load_private(key, &pol)?;
            let Private::Kem(sk) = k else {
                return Err("decrypt needs an encryption (kem) key".into());
            };
            pol.check_kem(sk.kem())?;
            let mut r =
                BufReader::new(File::open(input).map_err(|e| format!("{}: {e}", input.display()))?);
            if out.exists() && !force {
                return Err(format!(
                    "{} exists (use --force to overwrite)",
                    out.display()
                ));
            }
            let tmp = out.with_extension("kagi-partial");
            let res = {
                let mut w = BufWriter::new(create(&tmp, true, true)?);
                filecrypt::decrypt(&*sk, info.as_bytes(), &mut r, &mut w)
            };
            match res {
                Ok((_, n)) => {
                    fs::rename(&tmp, out).map_err(|e| e.to_string())?;
                    eprintln!("decrypted {n} bytes");
                    Ok(ExitCode::SUCCESS)
                }
                Err(e) => {
                    let _ = fs::remove_file(&tmp);
                    Err(e)
                }
            }
        }
        Cmd::Sign {
            ref key,
            ref input,
            ref out,
            ref ctx,
            force,
        } => {
            pol.check_signature()?;
            let (k, a) = load_private(key, &pol)?;
            let Private::Sign(sk) = k else {
                return Err("sign needs a signing key".into());
            };
            let digest = sha512_file(input)?;
            let sig =
                sign::sign_digest_with(&*sk, &digest, ctx.as_bytes()).map_err(|e| e.to_string())?;
            let path = out.clone().unwrap_or_else(|| {
                let mut p = input.clone().into_os_string();
                p.push(".sig");
                PathBuf::from(p)
            });
            let mut headers = vec![(
                "Signer".to_string(),
                fingerprint(&sk.public_key().to_bytes()),
            )];
            if !ctx.is_empty() {
                headers.push(("Context".to_string(), ctx.clone()));
            }
            if let Some(s) = a.header("Suite") {
                headers.push(("Suite".to_string(), s.to_string()));
            }
            create(&path, force, false)?
                .write_all(
                    armor::encode(&Armored {
                        label: "SIGNATURE".into(),
                        headers,
                        body: sig,
                    })
                    .as_bytes(),
                )
                .map_err(|e| e.to_string())?;
            eprintln!("signed {} -> {}", input.display(), path.display());
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Verify {
            ref public,
            ref input,
            ref sig,
            ref ctx,
        } => {
            pol.check_signature()?;
            let a = read_armor(public)?;
            let pk = sign::PublicKey::from_bytes(&a.body)
                .map_err(|_| format!("{} is not a Kagi signing public key", public.display()))?;
            let s = read_armor(sig)?;
            if s.label != "SIGNATURE" {
                return Err(format!("{} is not a Kagi signature", sig.display()));
            }
            let digest = sha512_file(input)?;
            if sign::verify_digest(&pk, &digest, &s.body, ctx.as_bytes()) {
                println!("OK: valid signature by {}", fingerprint(&pk.to_bytes()));
                Ok(ExitCode::SUCCESS)
            } else {
                println!("BAD: signature is not valid for this file, key and context");
                Ok(ExitCode::from(1))
            }
        }
        Cmd::Suites { json } => {
            let rows = suites_table();
            if json {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&rows).map_err(|e| e.to_string())?
                );
            } else {
                for r in rows.as_array().into_iter().flatten() {
                    println!(
                        "{:<18} {:<10} level {}  {}",
                        r["name"].as_str().unwrap_or_default(),
                        r["kind"].as_str().unwrap_or_default(),
                        r["nist_level"],
                        r["standards"].as_str().unwrap_or_default()
                    );
                    println!(
                        "{:<18} CNSA 2.0: {}",
                        "",
                        r["cnsa2"].as_str().unwrap_or_default()
                    );
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Inspect { ref file, cbom } => {
            let v = inspect(file)?;
            let out = if cbom { to_cbom(&v) } else { v };
            println!(
                "{}",
                serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
            );
            Ok(ExitCode::SUCCESS)
        }
        Cmd::Policy { ref cmd } => match cmd {
            PolicyCmd::Show => {
                println!(
                    "{}",
                    serde_json::to_string_pretty(&pol).map_err(|e| e.to_string())?
                );
                Ok(ExitCode::SUCCESS)
            }
            PolicyCmd::Init { out } => {
                create(out, false, false)?
                    .write_all(
                        (serde_json::to_string_pretty(&pol).map_err(|e| e.to_string())? + "\n")
                            .as_bytes(),
                    )
                    .map_err(|e| e.to_string())?;
                Ok(ExitCode::SUCCESS)
            }
            PolicyCmd::Check { key } => {
                let a = read_armor(key)?;
                let mut problems = Vec::new();
                if a.label == keystore::LABEL_PLAINTEXT && pol.require_encrypted_private_keys {
                    problems.push("private key is stored unencrypted".to_string());
                }
                if let Err(e) = pol.check_age(created(&a), now()) {
                    problems.push(e);
                }
                match a.header("Kagi-Type") {
                    Some("kem") => {
                        let k = a
                            .header("Suite")
                            .and_then(kem_from_name)
                            .ok_or("unknown suite")?;
                        if let Err(e) = pol.check_kem(k) {
                            problems.push(e);
                        }
                    }
                    Some("sign") => {
                        if let Err(e) = pol.check_signature() {
                            problems.push(e);
                        }
                    }
                    _ => problems.push("not a Kagi key file".into()),
                }
                if problems.is_empty() {
                    println!("OK: {} complies with policy '{}'", key.display(), pol.name);
                    Ok(ExitCode::SUCCESS)
                } else {
                    for p in &problems {
                        println!("FAIL: {p}");
                    }
                    Ok(ExitCode::from(1))
                }
            }
        },
    }
}

fn sha512_file(path: &Path) -> R<[u8; 64]> {
    let mut f = File::open(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut h = Sha512::new();
    let mut buf = vec![0u8; 1 << 16];
    loop {
        let n = f.read(&mut buf).map_err(|e| e.to_string())?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(h.finalize().into())
}

fn suites_table() -> serde_json::Value {
    json!([
        {
            "name": "X-Wing", "kind": "kem", "nist_level": 3, "hpke_kem_id": "0x647a",
            "components": "ML-KEM-768 (FIPS 203) + X25519",
            "standards": "draft-connolly-cfrg-xwing-kem, draft-irtf-cfrg-concrete-hybrid-kems, RFC 9180 + draft-ietf-hpke-pq",
            "hpke": "HKDF-SHA256, ChaCha20-Poly1305",
            "cnsa2": "no (CNSA 2.0 requires ML-KEM-1024)"
        },
        {
            "name": "MLKEM1024-P384", "kind": "kem", "nist_level": 5, "hpke_kem_id": "0x0051",
            "components": "ML-KEM-1024 (FIPS 203) + P-384 ECDH",
            "standards": "draft-irtf-cfrg-concrete-hybrid-kems, RFC 9180 + draft-ietf-hpke-pq",
            "hpke": "HKDF-SHA384, AES-256-GCM",
            "cnsa2": "transition hybrid: ML-KEM-1024 is CNSA 2.0, P-384 is CNSA 1.0; needs CMVP-validated modules for NSS"
        },
        {
            "name": "MLDSA65-Ed25519", "kind": "signature", "nist_level": 3,
            "components": "ML-DSA-65 (FIPS 204) + Ed25519, SHA-512 prehash",
            "standards": "RFC 10073 (OID 1.3.6.1.5.5.7.6.48)",
            "cnsa2": "no (CNSA 2.0 requires ML-DSA-87; EdDSA is not a CNSA algorithm)"
        }
    ])
}

fn inspect(path: &Path) -> R<serde_json::Value> {
    let raw = fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?;
    if raw.starts_with(filecrypt::MAGIC) {
        let (h, _) = filecrypt::read_header(&mut &raw[..])?;
        return Ok(json!({
            "type": "encrypted-file",
            "kem": kem_name(h.suite.kem()),
            "nist_level": h.suite.kem().nist_level(),
            "kdf_id": h.suite.kdf(),
            "aead_id": h.suite.aead(),
            "chunk_size": h.chunk,
        }));
    }
    let a = armor::decode(&String::from_utf8_lossy(&raw))
        .map_err(|e| format!("{}: {e}", path.display()))?;
    let headers: serde_json::Map<String, serde_json::Value> = a
        .headers
        .iter()
        .map(|(k, v)| (k.clone(), json!(v)))
        .collect();
    let mut v = json!({ "type": a.label.to_lowercase().replace(' ', "-"), "headers": headers });
    if a.label == "PUBLIC KEY" {
        if let Ok(pk) = kem::PublicKey::from_bytes(&a.body) {
            v["algorithm"] = json!(kem_name(pk.kem()));
            v["nist_level"] = json!(pk.kem().nist_level());
            v["fingerprint"] = json!(fingerprint(&a.body));
            v["size_bytes"] = json!(pk.raw().len());
        } else if sign::PublicKey::from_bytes(&a.body).is_ok() {
            v["algorithm"] = json!(policy::SIG_MLDSA65_ED25519);
            v["nist_level"] = json!(3);
            v["fingerprint"] = json!(fingerprint(&a.body));
            v["size_bytes"] = json!(sign::RAW_PUBLIC_KEY_LEN);
        }
    }
    Ok(v)
}

fn to_cbom(v: &serde_json::Value) -> serde_json::Value {
    let alg = v["algorithm"].as_str().unwrap_or("unknown");
    let (prim, oid, funcs) = match alg {
        "MLDSA65-Ed25519" => (
            "signature",
            "1.3.6.1.5.5.7.6.48",
            json!(["keygen", "sign", "verify"]),
        ),
        _ => ("kem", "", json!(["keygen", "encapsulate", "decapsulate"])),
    };
    let alg_ref = format!("crypto/algorithm/{}", alg.to_lowercase());
    let mut alg_comp = json!({
        "type": "cryptographic-asset",
        "bom-ref": alg_ref,
        "name": alg,
        "cryptoProperties": {
            "assetType": "algorithm",
            "algorithmProperties": {
                "primitive": prim,
                "nistQuantumSecurityLevel": v["nist_level"],
                "executionEnvironment": "software-plain-ram",
                "implementationPlatform": "generic",
                "cryptoFunctions": funcs
            }
        }
    });
    if !oid.is_empty() {
        alg_comp["cryptoProperties"]["oid"] = json!(oid);
    }
    let key_comp = json!({
        "type": "cryptographic-asset",
        "bom-ref": format!("crypto/key/{}", v["fingerprint"].as_str().unwrap_or("unknown")),
        "name": format!("{alg} public key"),
        "cryptoProperties": {
            "assetType": "related-crypto-material",
            "relatedCryptoMaterialProperties": {
                "type": "public-key",
                "id": v["fingerprint"],
                "algorithmRef": alg_ref,
                "size": v["size_bytes"],
                "state": "active"
            }
        }
    });
    json!({
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "metadata": { "tools": { "components": [ { "type": "application", "name": "kagi", "version": env!("CARGO_PKG_VERSION") } ] } },
        "components": [alg_comp, key_comp]
    })
}
