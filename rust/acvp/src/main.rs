// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Runs NIST ACVP (ACVP-Server `internalProjection.json` files) and C2SP
//! Wycheproof test vectors against the exact cryptographic crates Kagi
//! links, and prints a pass/fail table.
//!
//! This is the maintainers' own pre-lab check. It is not CAVP testing: only
//! an accredited laboratory can submit ACVP results to NIST and obtain
//! algorithm certificates.
//!
//! Usage: `cargo run --release -- <vector-dir>` after
//! `scripts/fetch_acvp_vectors.sh <vector-dir>`.

#![allow(deprecated)] // expanded-key decoding is needed for ACVP dk/sk inputs

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use serde_json::Value;

type Res = Result<bool, String>;

#[derive(Default)]
struct Tally {
    pass: usize,
    fail: usize,
    skipped: usize,
    failures: Vec<String>,
}

struct Report {
    rows: BTreeMap<String, Tally>,
}

impl Report {
    fn record(&mut self, set: &str, id: String, r: Res) {
        let t = self.rows.entry(set.to_string()).or_default();
        match r {
            Ok(true) => t.pass += 1,
            Ok(false) => {
                t.fail += 1;
                if t.failures.len() < 10 {
                    t.failures.push(id);
                }
            }
            Err(e) => {
                t.fail += 1;
                if t.failures.len() < 10 {
                    t.failures.push(format!("{id}: {e}"));
                }
            }
        }
    }
    fn skip(&mut self, set: &str, n: usize) {
        self.rows.entry(set.to_string()).or_default().skipped += n;
    }
}

fn h(v: &Value, k: &str) -> Result<Vec<u8>, String> {
    let s = v
        .get(k)
        .and_then(Value::as_str)
        .ok_or_else(|| format!("missing {k}"))?;
    hex::decode(s).map_err(|e| format!("{k}: {e}"))
}

fn b(v: &Value, k: &str) -> Result<bool, String> {
    v.get(k)
        .and_then(Value::as_bool)
        .ok_or_else(|| format!("missing {k}"))
}

fn u(v: &Value, k: &str) -> Result<u64, String> {
    v.get(k)
        .and_then(Value::as_u64)
        .ok_or_else(|| format!("missing {k}"))
}

fn s<'a>(v: &'a Value, k: &str) -> &'a str {
    v.get(k).and_then(Value::as_str).unwrap_or("")
}

fn load(dir: &Path, name: &str) -> Option<Value> {
    let p = dir.join(format!("{name}.json"));
    let txt = std::fs::read_to_string(&p).ok()?;
    serde_json::from_str(&txt).ok()
}

fn groups(v: &Value) -> impl Iterator<Item = &Value> {
    v.get("testGroups")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn tests(g: &Value) -> impl Iterator<Item = &Value> {
    g.get("tests")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
}

fn arr<T: for<'a> TryFrom<&'a [u8]>>(x: &[u8], what: &str) -> Result<T, String> {
    T::try_from(x).map_err(|_| format!("{what}: wrong length {}", x.len()))
}

// ---------------------------------------------------------------- ML-KEM

mod mlkem {
    use super::*;
    use ml_kem::{B32, Decapsulate, ExpandedKeyEncoding, KeyExport, Seed};

    macro_rules! suite {
        ($m:ident, $p:ty) => {
            mod $m {
                use super::*;
                type Dk = ml_kem::DecapsulationKey<$p>;
                type Ek = ml_kem::EncapsulationKey<$p>;
                type Ct = ml_kem::kem::Ciphertext<$p>;

                pub fn keygen(t: &Value) -> Res {
                    let mut seed = h(t, "d")?;
                    seed.extend(h(t, "z")?);
                    let seed: Seed = arr(&seed, "seed")?;
                    let dk = Dk::from_seed(seed);
                    let ek = dk.encapsulation_key().to_bytes();
                    let dkx = dk.to_expanded_bytes();
                    Ok(ek.as_slice() == h(t, "ek")?.as_slice()
                        && dkx.as_slice() == h(t, "dk")?.as_slice())
                }

                pub fn encap(t: &Value) -> Res {
                    let ek = Ek::new(&arr(&h(t, "ek")?, "ek")?).map_err(|_| "ek rejected")?;
                    let m: B32 = arr(&h(t, "m")?, "m")?;
                    let (c, k) = ek.encapsulate_deterministic(&m);
                    Ok(c.as_slice() == h(t, "c")?.as_slice()
                        && k.as_slice() == h(t, "k")?.as_slice())
                }

                pub fn decap(t: &Value) -> Res {
                    let dk = Dk::from_expanded_bytes(&arr(&h(t, "dk")?, "dk")?)
                        .map_err(|_| "dk rejected")?;
                    let c: Ct = arr(&h(t, "c")?, "c")?;
                    let k = dk.decapsulate(&c);
                    // FIPS 203 decapsulation never fails: for a modified
                    // ciphertext (testPassed = false) the vector's k is the
                    // implicit-rejection key J(z || c), which must match too.
                    Ok(k.as_slice() == h(t, "k")?.as_slice())
                }

                pub fn ek_check(t: &Value) -> Res {
                    let ek = h(t, "ek")?;
                    let ok = arr(&ek, "ek").map(|a| Ek::new(&a).is_ok()).unwrap_or(false);
                    Ok(ok == b(t, "testPassed")?)
                }

                pub fn dk_check(t: &Value) -> Res {
                    let dk = h(t, "dk")?;
                    let ok = arr(&dk, "dk")
                        .map(|a| Dk::from_expanded_bytes(&a).is_ok())
                        .unwrap_or(false);
                    Ok(ok == b(t, "testPassed")?)
                }
            }
        };
    }
    suite!(k768, ml_kem::MlKem768);
    suite!(k1024, ml_kem::MlKem1024);

    pub fn run(dir: &Path, r: &mut Report) {
        if let Some(v) = load(dir, "ML-KEM-keyGen-FIPS203") {
            for g in groups(&v) {
                let ps = s(g, "parameterSet");
                for t in tests(g) {
                    let id = format!("{ps} tc{}", t["tcId"]);
                    match ps {
                        "ML-KEM-768" => r.record("ML-KEM keyGen", id, k768::keygen(t)),
                        "ML-KEM-1024" => r.record("ML-KEM keyGen", id, k1024::keygen(t)),
                        _ => r.skip("ML-KEM keyGen", 1),
                    }
                }
            }
        }
        if let Some(v) = load(dir, "ML-KEM-encapDecap-FIPS203") {
            for g in groups(&v) {
                let ps = s(g, "parameterSet");
                let f = s(g, "function");
                let big = match ps {
                    "ML-KEM-768" => false,
                    "ML-KEM-1024" => true,
                    _ => {
                        r.skip("ML-KEM other sets", tests(g).count());
                        continue;
                    }
                };
                for t in tests(g) {
                    let id = format!("{ps} {f} tc{}", t["tcId"]);
                    let (set, res) = match (f, big) {
                        ("encapsulation", false) => ("ML-KEM encap", k768::encap(t)),
                        ("encapsulation", true) => ("ML-KEM encap", k1024::encap(t)),
                        ("decapsulation", false) => ("ML-KEM decap", k768::decap(t)),
                        ("decapsulation", true) => ("ML-KEM decap", k1024::decap(t)),
                        ("encapsulationKeyCheck", false) => ("ML-KEM ek check", k768::ek_check(t)),
                        ("encapsulationKeyCheck", true) => ("ML-KEM ek check", k1024::ek_check(t)),
                        ("decapsulationKeyCheck", false) => ("ML-KEM dk check", k768::dk_check(t)),
                        ("decapsulationKeyCheck", true) => ("ML-KEM dk check", k1024::dk_check(t)),
                        _ => {
                            r.skip("ML-KEM other functions", 1);
                            continue;
                        }
                    };
                    r.record(set, id, res);
                }
            }
        }
    }
}

// ---------------------------------------------------------------- ML-DSA

mod mldsa {
    use super::*;
    use hybrid_array::{Array, sizes::U64};
    use ml_dsa::{
        EncodedSignature, EncodedVerifyingKey, ExpandedSigningKey, Keypair, MlDsa65, MlDsa87,
        MlDsaParams, Seed, Signature, SigningKey, VerifyingKey,
    };

    /// Returns the ACVP-supplied `rnd` bytes, so randomised signing is
    /// reproducible.
    struct Fixed(Vec<u8>);
    impl rand_core::TryRng for Fixed {
        type Error = core::convert::Infallible;
        fn try_next_u32(&mut self) -> Result<u32, Self::Error> {
            unreachable!()
        }
        fn try_next_u64(&mut self) -> Result<u64, Self::Error> {
            unreachable!()
        }
        fn try_fill_bytes(&mut self, dst: &mut [u8]) -> Result<(), Self::Error> {
            let n = dst.len();
            dst.copy_from_slice(&self.0[..n]);
            self.0.drain(..n);
            Ok(())
        }
    }
    impl rand_core::TryCryptoRng for Fixed {}

    fn keygen<P: MlDsaParams>(t: &Value) -> Res {
        let seed: Seed = arr(&h(t, "seed")?, "seed")?;
        let sk = SigningKey::<P>::from_seed(&seed);
        let pk = sk.verifying_key().encode();
        let skx = sk.expanded_key().to_expanded();
        Ok(pk.to_vec() == h(t, "pk")? && skx.to_vec() == h(t, "sk")?)
    }

    fn sign<P: MlDsaParams>(g: &Value, t: &Value) -> Res {
        let sk = ExpandedSigningKey::<P>::from_expanded(&arr(&h(t, "sk")?, "sk")?);
        let det = b(g, "deterministic")?;
        let rnd = if det { vec![0u8; 32] } else { h(t, "rnd")? };
        let rnd32: ml_dsa::B32 = arr(&rnd, "rnd")?;
        let sig: Signature<P> = match (s(g, "signatureInterface"), b(g, "externalMu")?) {
            ("internal", true) => {
                let mu: Array<u8, U64> = arr(&h(t, "mu")?, "mu")?;
                if det {
                    sk.sign_mu_deterministic(&mu)
                } else {
                    sk.sign_mu_randomized(&mu, &mut Fixed(rnd))
                        .map_err(|_| "sign_mu".to_string())?
                }
            }
            ("internal", false) => sk.sign_internal(&[&h(t, "message")?], &rnd32),
            ("external", false) => {
                let ctx = h(t, "context")?;
                let m = h(t, "message")?;
                if ctx.len() > 255 {
                    return Err("context too long".into());
                }
                let pre = [0u8, ctx.len() as u8];
                sk.sign_internal(&[&pre, &ctx, &m], &rnd32)
            }
            _ => return Err("unsupported group".into()),
        };
        Ok(sig.encode().to_vec() == h(t, "signature")?)
    }

    fn verify<P: MlDsaParams>(g: &Value, t: &Value) -> Res {
        let pk = VerifyingKey::<P>::decode(&arr::<EncodedVerifyingKey<P>>(&h(t, "pk")?, "pk")?);
        let want = b(t, "testPassed")?;
        let sig_bytes = h(t, "signature")?;
        let sig = match EncodedSignature::<P>::try_from(sig_bytes.as_slice())
            .ok()
            .and_then(|e| Signature::<P>::decode(&e))
        {
            Some(s) => s,
            None => return Ok(!want),
        };
        let ok = match (s(g, "signatureInterface"), b(g, "externalMu")?) {
            ("internal", true) => {
                let mu: Array<u8, U64> = arr(&h(t, "mu")?, "mu")?;
                pk.verify_mu(&mu, &sig)
            }
            ("internal", false) => pk.verify_internal(&h(t, "message")?, &sig),
            ("external", false) => {
                pk.verify_with_context(&h(t, "message")?, &h(t, "context")?, &sig)
            }
            _ => return Err("unsupported group".into()),
        };
        Ok(ok == want)
    }

    pub fn run(dir: &Path, r: &mut Report) {
        if let Some(v) = load(dir, "ML-DSA-keyGen-FIPS204") {
            for g in groups(&v) {
                let ps = s(g, "parameterSet");
                for t in tests(g) {
                    let id = format!("{ps} tc{}", t["tcId"]);
                    match ps {
                        "ML-DSA-65" => r.record("ML-DSA keyGen", id, keygen::<MlDsa65>(t)),
                        "ML-DSA-87" => r.record("ML-DSA keyGen", id, keygen::<MlDsa87>(t)),
                        _ => r.skip("ML-DSA keyGen", 1),
                    }
                }
            }
        }
        for (file, set, f) in [
            (
                "ML-DSA-sigGen-FIPS204",
                "ML-DSA sigGen",
                (
                    sign::<MlDsa65> as fn(&Value, &Value) -> Res,
                    sign::<MlDsa87> as fn(&Value, &Value) -> Res,
                ),
            ),
            (
                "ML-DSA-sigVer-FIPS204",
                "ML-DSA sigVer",
                (
                    verify::<MlDsa65> as fn(&Value, &Value) -> Res,
                    verify::<MlDsa87> as fn(&Value, &Value) -> Res,
                ),
            ),
        ] {
            let Some(v) = load(dir, file) else { continue };
            for g in groups(&v) {
                let ps = s(g, "parameterSet");
                let n = tests(g).count();
                // HashML-DSA (preHash) is not used by Kagi or RFC 10073.
                if s(g, "preHash") == "preHash" || !matches!(ps, "ML-DSA-65" | "ML-DSA-87") {
                    r.skip(set, n);
                    continue;
                }
                for t in tests(g) {
                    let id = format!(
                        "{ps} {} mu={} tc{}",
                        s(g, "signatureInterface"),
                        g["externalMu"],
                        t["tcId"]
                    );
                    let res = if ps == "ML-DSA-65" {
                        f.0(g, t)
                    } else {
                        f.1(g, t)
                    };
                    r.record(set, id, res);
                }
            }
        }
    }
}

// ---------------------------------------------------------------- hashes, HMAC, HKDF

mod hashes {
    use super::*;
    use hmac::{KeyInit, Mac};
    use sha2::Digest;
    use shake::{ExtendableOutput, Update, XofReader};

    fn digest<D: Digest>(m: &[u8]) -> Vec<u8> {
        D::digest(m).to_vec()
    }

    fn sha(name: &str, m: &[u8]) -> Option<Vec<u8>> {
        Some(match name {
            "SHA2-256" => digest::<sha2::Sha256>(m),
            "SHA2-384" => digest::<sha2::Sha384>(m),
            "SHA2-512" => digest::<sha2::Sha512>(m),
            "SHA3-256" => digest::<sha3::Sha3_256>(m),
            _ => return None,
        })
    }

    /// SHA-2 Monte Carlo test, "alternate" and "standard" variants
    /// (ACVP SHA spec, section 6.2).
    fn sha2_mct(name: &str, g: &Value, t: &Value) -> Res {
        let seed = h(t, "msg")?;
        let alt = s(g, "mctVersion") == "alternate";
        let results = t["resultsArray"].as_array().ok_or("resultsArray")?;
        let mut md = seed.clone();
        let len = seed.len();
        for res in results {
            let (mut a, mut b_, mut c) = (md.clone(), md.clone(), md.clone());
            for _ in 0..1000 {
                let mut msg = Vec::new();
                msg.extend(&a);
                msg.extend(&b_);
                msg.extend(&c);
                if alt {
                    msg.resize(len, 0);
                }
                let out = sha(name, &msg).ok_or("alg")?;
                a = b_;
                b_ = c;
                c = out;
            }
            md = c;
            if md != h(res, "md")? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// SHA-3 Monte Carlo test (ACVP SHA-3 spec).
    fn sha3_mct(name: &str, t: &Value) -> Res {
        let mut md = h(t, "msg")?;
        let results = t["resultsArray"].as_array().ok_or("resultsArray")?;
        for res in results {
            for _ in 0..1000 {
                md = sha(name, &md).ok_or("alg")?;
            }
            if md != h(res, "md")? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn shake256(m: &[u8], out_bits: usize) -> Vec<u8> {
        let mut x = shake::Shake256::default();
        x.update(m);
        let mut r = x.finalize_xof();
        let mut o = vec![0u8; out_bits / 8];
        r.read(&mut o);
        o
    }

    fn shake_mct(g: &Value, t: &Value) -> Res {
        // ACVP SHAKE MCT (SHA-3 spec, section 6.3).
        let min = u(g, "minOutLen")? as usize;
        let max = u(g, "maxOutLen")? as usize;
        let range = max / 8 - min / 8 + 1;
        let mut out_len = max / 8;
        let mut msg = h(t, "msg")?;
        let results = t["resultsArray"].as_array().ok_or("resultsArray")?;
        for res in results {
            let mut out = Vec::new();
            for _ in 0..1000 {
                let mut m = msg.clone();
                m.resize(16, 0);
                out = shake256(&m, out_len * 8);
                let rb = u16::from_be_bytes([out[out.len() - 2], out[out.len() - 1]]) as usize;
                out_len = min / 8 + (rb % range);
                msg = out.clone();
            }
            if out != h(res, "md")? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn hmac(name: &str, key: &[u8], m: &[u8]) -> Option<Vec<u8>> {
        Some(match name {
            "HMAC-SHA2-256" => {
                let mut x = hmac::Hmac::<sha2::Sha256>::new_from_slice(key).ok()?;
                Mac::update(&mut x, m);
                x.finalize().into_bytes().to_vec()
            }
            "HMAC-SHA2-384" => {
                let mut x = hmac::Hmac::<sha2::Sha384>::new_from_slice(key).ok()?;
                Mac::update(&mut x, m);
                x.finalize().into_bytes().to_vec()
            }
            _ => return None,
        })
    }

    fn hkdf(alg: &str, salt: &[u8], ikm: &[u8], info: &[u8], len: usize) -> Option<Vec<u8>> {
        let mut out = vec![0u8; len];
        match alg {
            "SHA2-256" => hkdf::Hkdf::<sha2::Sha256>::new(Some(salt), ikm)
                .expand(info, &mut out)
                .ok()?,
            "SHA2-384" => hkdf::Hkdf::<sha2::Sha384>::new(Some(salt), ikm)
                .expand(info, &mut out)
                .ok()?,
            _ => return None,
        }
        Some(out)
    }

    fn party(v: &Value) -> Result<Vec<u8>, String> {
        let mut o = h(v, "partyId")?;
        if v.get("ephemeralData").is_some() {
            o.extend(h(v, "ephemeralData")?);
        }
        Ok(o)
    }

    fn kda(t: &Value, uses_hybrid: bool) -> Res {
        let p = &t["kdfParameter"];
        if s(p, "fixedInfoPattern") != "uPartyInfo||vPartyInfo||l" {
            return Err("pattern".into());
        }
        let l = u(p, "l")? as usize;
        let mut z = h(p, "z")?;
        if uses_hybrid {
            z.extend(h(p, "t")?);
        }
        let mut info = party(&t["fixedInfoPartyU"])?;
        info.extend(party(&t["fixedInfoPartyV"])?);
        info.extend((l as u32).to_be_bytes());
        let dkm = hkdf(s(p, "hmacAlg"), &h(p, "salt")?, &z, &info, l / 8).ok_or("alg")?;
        let same = dkm == h(t, "dkm")?;
        Ok(same == t.get("testPassed").and_then(Value::as_bool).unwrap_or(true))
    }

    pub fn run(dir: &Path, r: &mut Report) {
        for (file, name) in [
            ("SHA2-256-1.0", "SHA2-256"),
            ("SHA2-384-1.0", "SHA2-384"),
            ("SHA2-512-1.0", "SHA2-512"),
            ("SHA3-256-2.0", "SHA3-256"),
        ] {
            let Some(v) = load(dir, file) else { continue };
            for g in groups(&v) {
                let tt = s(g, "testType");
                let set = format!("{name} {tt}");
                for t in tests(g) {
                    let id = format!("tc{}", t["tcId"]);
                    match tt {
                        "AFT" => {
                            if !u(t, "len").unwrap_or(1).is_multiple_of(8) {
                                r.skip(&set, 1); // Kagi hashes whole bytes only
                                continue;
                            }
                            let res = (|| Ok(sha(name, &h(t, "msg")?) == Some(h(t, "md")?)))();
                            r.record(&set, id, res);
                        }
                        "MCT" if name.starts_with("SHA2") => {
                            r.record(&set, id, sha2_mct(name, g, t))
                        }
                        "MCT" => r.record(&set, id, sha3_mct(name, t)),
                        _ => r.skip(&set, 1), // LDT: multi-gigabyte inputs
                    }
                }
            }
        }
        if let Some(v) = load(dir, "SHAKE-256-1.0") {
            for g in groups(&v) {
                let tt = s(g, "testType");
                let set = format!("SHAKE-256 {tt}");
                for t in tests(g) {
                    let id = format!("tc{}", t["tcId"]);
                    match tt {
                        "AFT" | "VOT" => {
                            let ob = u(t, "outLen").unwrap_or(1) as usize;
                            if !u(t, "len").unwrap_or(1).is_multiple_of(8) || !ob.is_multiple_of(8)
                            {
                                r.skip(&set, 1);
                                continue;
                            }
                            let res = (|| Ok(shake256(&h(t, "msg")?, ob) == h(t, "md")?))();
                            r.record(&set, id, res);
                        }
                        "MCT" => r.record(&set, id, shake_mct(g, t)),
                        _ => r.skip(&set, 1),
                    }
                }
            }
        }
        for (file, name) in [
            ("HMAC-SHA2-256-2.0", "HMAC-SHA2-256"),
            ("HMAC-SHA2-384-2.0", "HMAC-SHA2-384"),
        ] {
            let Some(v) = load(dir, file) else { continue };
            for g in groups(&v) {
                let mac_len = u(g, "macLen").unwrap_or(0) as usize / 8;
                for t in tests(g) {
                    let id = format!("tc{}", t["tcId"]);
                    let res = (|| {
                        let full = hmac(name, &h(t, "key")?, &h(t, "msg")?).ok_or("alg")?;
                        let want = h(t, "mac")?;
                        let n = if mac_len > 0 { mac_len } else { want.len() };
                        Ok(full[..n] == want[..])
                    })();
                    r.record(name, id, res);
                }
            }
        }
        if let Some(v) = load(dir, "KDA-HKDF-Sp800-56Cr2") {
            for g in groups(&v) {
                let Some(cfg) = g.get("kdfConfiguration") else {
                    r.skip("HKDF (SP 800-56C)", tests(g).count());
                    continue;
                };
                let alg = s(cfg, "hmacAlg");
                if !matches!(alg, "SHA2-256" | "SHA2-384") {
                    r.skip("HKDF (SP 800-56C)", tests(g).count());
                    continue;
                }
                let hybrid = g
                    .get("usesHybridSharedSecret")
                    .and_then(Value::as_bool)
                    .unwrap_or(false);
                for t in tests(g) {
                    let id = format!("{alg} tg{} tc{}", g["tgId"], t["tcId"]);
                    r.record("HKDF (SP 800-56C)", id, kda(t, hybrid));
                }
            }
        }
    }
}

// ---------------------------------------------------------------- AES-GCM

mod gcm {
    use super::*;
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    use aes_gcm::{Aes128Gcm, Aes256Gcm};

    fn run_one(key: &[u8], iv: &[u8], aad: &[u8], pt: &[u8], ct_tag: &[u8], enc: bool) -> Res {
        macro_rules! go {
            ($c:ty) => {{
                let c = <$c>::new_from_slice(key).map_err(|_| "key")?;
                let n = arr::<aes_gcm::Nonce<_>>(iv, "iv")?;
                if enc {
                    let out = c
                        .encrypt(&n, Payload { msg: pt, aad })
                        .map_err(|_| "encrypt")?;
                    Ok(out == ct_tag)
                } else {
                    match c.decrypt(&n, Payload { msg: ct_tag, aad }) {
                        Ok(p) => Ok(p == pt),
                        Err(_) => Ok(false),
                    }
                }
            }};
        }
        match key.len() {
            16 => go!(Aes128Gcm),
            32 => go!(Aes256Gcm),
            _ => Err("key length".into()),
        }
    }

    pub fn run(dir: &Path, r: &mut Report) {
        let set = "AES-GCM (ACVP)";
        if let Some(v) = load(dir, "ACVP-AES-GCM-1.0") {
            for g in groups(&v) {
                let n = tests(g).count();
                // Kagi uses 96-bit IVs, 128-bit tags, AES-128 and AES-256.
                if u(g, "ivLen").ok() != Some(96)
                    || u(g, "tagLen").ok() != Some(128)
                    || !matches!(u(g, "keyLen").ok(), Some(128 | 256))
                {
                    r.skip(set, n);
                    continue;
                }
                let enc = s(g, "direction") == "encrypt";
                for t in tests(g) {
                    let id = format!("tg{} tc{}", g["tgId"], t["tcId"]);
                    let res = (|| {
                        let mut ct = h(t, "ct")?;
                        ct.extend(h(t, "tag")?);
                        let pt = if enc || b(t, "testPassed").unwrap_or(true) {
                            h(t, "pt").unwrap_or_default()
                        } else {
                            Vec::new()
                        };
                        let got =
                            run_one(&h(t, "key")?, &h(t, "iv")?, &h(t, "aad")?, &pt, &ct, enc)?;
                        Ok(if enc {
                            got
                        } else {
                            got == b(t, "testPassed").unwrap_or(true)
                        })
                    })();
                    r.record(set, id, res);
                }
            }
        }
        // Wycheproof: many invalid-tag and edge cases.
        let set = "AES-GCM (Wycheproof)";
        if let Some(v) = load(dir, "wp_aes_gcm_test") {
            for g in groups(&v) {
                let n = tests(g).count();
                if u(g, "ivSize").ok() != Some(96)
                    || u(g, "tagSize").ok() != Some(128)
                    || !matches!(u(g, "keySize").ok(), Some(128 | 256))
                {
                    r.skip(set, n);
                    continue;
                }
                for t in tests(g) {
                    let id = format!("tc{}", t["tcId"]);
                    let res = (|| {
                        let mut ct = h(t, "ct")?;
                        ct.extend(h(t, "tag")?);
                        let ok = run_one(
                            &h(t, "key")?,
                            &h(t, "iv")?,
                            &h(t, "aad")?,
                            &h(t, "msg")?,
                            &ct,
                            false,
                        )?;
                        Ok(ok == (s(t, "result") != "invalid"))
                    })();
                    r.record(set, id, res);
                }
            }
        }
    }
}

// ---------------------------------------------------------------- classical curves

mod curves {
    use super::*;
    use ed25519_dalek::{Signature as EdSig, SigningKey as EdSk, VerifyingKey as EdPk};

    pub fn run(dir: &Path, r: &mut Report) {
        // ACVP EdDSA keyGen: d -> q.
        if let Some(v) = load(dir, "EDDSA-KeyGen-1.0") {
            for g in groups(&v) {
                if s(g, "curve") != "ED-25519" {
                    r.skip("Ed25519 keyGen (ACVP)", tests(g).count());
                    continue;
                }
                for t in tests(g) {
                    let res = (|| {
                        let d: [u8; 32] = arr(&h(t, "d")?, "d")?;
                        Ok(EdSk::from_bytes(&d).verifying_key().to_bytes().to_vec() == h(t, "q")?)
                    })();
                    r.record("Ed25519 keyGen (ACVP)", format!("tc{}", t["tcId"]), res);
                }
            }
        }
        // ACVP EdDSA sigVer (pure Ed25519 only).
        if let Some(v) = load(dir, "EDDSA-SigVer-1.0") {
            for g in groups(&v) {
                if s(g, "curve") != "ED-25519" || b(g, "preHash").unwrap_or(true) {
                    r.skip("Ed25519 sigVer (ACVP)", tests(g).count());
                    continue;
                }
                for t in tests(g) {
                    let res = (|| {
                        let q: [u8; 32] = arr(&h(t, "q")?, "q")?;
                        let sig: [u8; 64] = arr(&h(t, "signature")?, "sig")?;
                        let msg = h(t, "message")?;
                        let ok = EdPk::from_bytes(&q)
                            .map(|pk| pk.verify_strict(&msg, &EdSig::from_bytes(&sig)).is_ok())
                            .unwrap_or(false);
                        Ok(ok == b(t, "testPassed")?)
                    })();
                    r.record("Ed25519 sigVer (ACVP)", format!("tc{}", t["tcId"]), res);
                }
            }
        }
        // Wycheproof Ed25519. Kagi verifies with verify_strict, which also
        // rejects some signatures Wycheproof marks valid-but-unusual
        // ("acceptable"); those are counted as passes either way.
        if let Some(v) = load(dir, "wp_ed25519_test") {
            for g in groups(&v) {
                let pk_hex = g["publicKey"]["pk"].as_str().unwrap_or("");
                let pk = hex::decode(pk_hex)
                    .ok()
                    .and_then(|b| <[u8; 32]>::try_from(b).ok());
                for t in tests(g) {
                    let res = (|| {
                        let sig = h(t, "sig")?;
                        let msg = h(t, "msg")?;
                        let ok = match (pk, <[u8; 64]>::try_from(sig.as_slice())) {
                            (Some(pk), Ok(sb)) => EdPk::from_bytes(&pk)
                                .map(|pk| pk.verify_strict(&msg, &EdSig::from_bytes(&sb)).is_ok())
                                .unwrap_or(false),
                            _ => false,
                        };
                        Ok(match s(t, "result") {
                            "valid" => ok,
                            "invalid" => !ok,
                            _ => true,
                        })
                    })();
                    r.record("Ed25519 (Wycheproof)", format!("tc{}", t["tcId"]), res);
                }
            }
        }
        // Wycheproof X25519. Kagi rejects non-contributory (all-zero)
        // results, so "acceptable" low-order cases must not yield a usable
        // secret through Kagi; here we check the raw function's output.
        if let Some(v) = load(dir, "wp_x25519_test") {
            for g in groups(&v) {
                for t in tests(g) {
                    let res = (|| {
                        let sk: [u8; 32] = arr(&h(t, "private")?, "private")?;
                        let pk: [u8; 32] = arr(&h(t, "public")?, "public")?;
                        let ss = x25519_dalek::StaticSecret::from(sk)
                            .diffie_hellman(&x25519_dalek::PublicKey::from(pk));
                        let same = ss.as_bytes().to_vec() == h(t, "shared")?;
                        Ok(match s(t, "result") {
                            "invalid" => !same || !ss.was_contributory(),
                            _ => same,
                        })
                    })();
                    r.record("X25519 (Wycheproof)", format!("tc{}", t["tcId"]), res);
                }
            }
        }
        // Wycheproof ECDH P-384 with uncompressed points: Kagi's encoding.
        if let Some(v) = load(dir, "wp_ecdh_secp384r1_ecpoint_test") {
            for g in groups(&v) {
                for t in tests(g) {
                    let res = (|| {
                        let pub_b = h(t, "public")?;
                        let mut priv_b = h(t, "private")?;
                        while priv_b.len() > 48 && priv_b[0] == 0 {
                            priv_b.remove(0);
                        }
                        let mut p48 = vec![0u8; 48usize.saturating_sub(priv_b.len())];
                        p48.extend(&priv_b);
                        let sk = p384::SecretKey::from_slice(&p48);
                        // Kagi accepts only 97-byte uncompressed points.
                        let pk = if pub_b.len() == 97 && pub_b[0] == 4 {
                            p384::PublicKey::from_sec1_bytes(&pub_b).ok()
                        } else {
                            None
                        };
                        let got = match (sk, pk) {
                            (Ok(sk), Some(pk)) => Some(
                                p384::ecdh::diffie_hellman(sk.to_nonzero_scalar(), pk.as_affine())
                                    .raw_secret_bytes()
                                    .to_vec(),
                            ),
                            _ => None,
                        };
                        let want = h(t, "shared")?;
                        Ok(match s(t, "result") {
                            "valid" => got.as_deref() == Some(want.as_slice()),
                            "invalid" => got.is_none(),
                            // "acceptable": either outcome is allowed, but a
                            // computed secret must be the right one.
                            _ => got.is_none() || got.as_deref() == Some(want.as_slice()),
                        })
                    })();
                    r.record("ECDH P-384 (Wycheproof)", format!("tc{}", t["tcId"]), res);
                }
            }
        }
    }
}

// ---------------------------------------------------------------- Kagi's DRBG

mod drbg {
    use super::*;
    use kagi::fips::drbg::HmacDrbg;

    fn one(g: &Value, t: &Value) -> Res {
        let pr = b(g, "predResistance")?;
        let n = u(g, "returnedBitsLen")? as usize / 8;
        let mut d = HmacDrbg::instantiate(
            &h(t, "entropyInput")?,
            &h(t, "nonce")?,
            &h(t, "persoString")?,
        )
        .map_err(|e| format!("{e:?}"))?;
        let other = t["otherInput"].as_array().ok_or("otherInput")?;
        let mut out = vec![0u8; n];
        for o in other {
            let add = h(o, "additionalInput")?;
            match s(o, "intendedUse") {
                "reSeed" => d
                    .reseed(&h(o, "entropyInput")?, &add)
                    .map_err(|e| format!("{e:?}"))?,
                "generate" if pr => {
                    // SP 800-90A 9.3.1: with prediction resistance, reseed
                    // with the additional input, then generate without it.
                    d.reseed(&h(o, "entropyInput")?, &add)
                        .map_err(|e| format!("{e:?}"))?;
                    d.generate(&mut out, &[]).map_err(|e| format!("{e:?}"))?;
                }
                "generate" => d.generate(&mut out, &add).map_err(|e| format!("{e:?}"))?,
                x => return Err(format!("intendedUse {x}")),
            }
        }
        Ok(out == h(t, "returnedBits")?)
    }

    pub fn run(dir: &Path, r: &mut Report) {
        let set = "Kagi HMAC_DRBG SHA-512 (ACVP)";
        let Some(v) = load(dir, "hmacDRBG-1.0") else {
            return;
        };
        for g in groups(&v) {
            if s(g, "mode") != "SHA2-512" {
                r.skip(set, tests(g).count());
                continue;
            }
            for t in tests(g) {
                let id = format!("pr={} tc{}", g["predResistance"], t["tcId"]);
                r.record(set, id, one(g, t));
            }
        }
    }
}

fn main() -> ExitCode {
    let dir: PathBuf = std::env::args()
        .nth(1)
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("vectors"));
    let mut r = Report {
        rows: BTreeMap::new(),
    };
    mlkem::run(&dir, &mut r);
    mldsa::run(&dir, &mut r);
    hashes::run(&dir, &mut r);
    gcm::run(&dir, &mut r);
    curves::run(&dir, &mut r);
    drbg::run(&dir, &mut r);

    if r.rows.is_empty() {
        eprintln!("no vectors found in {}", dir.display());
        return ExitCode::from(2);
    }
    println!("| Test set | Passed | Failed | Skipped |");
    println!("|---|---:|---:|---:|");
    let (mut p, mut f) = (0, 0);
    for (k, t) in &r.rows {
        println!("| {k} | {} | {} | {} |", t.pass, t.fail, t.skipped);
        p += t.pass;
        f += t.fail;
    }
    println!("| **Total** | **{p}** | **{f}** | |");
    for (k, t) in &r.rows {
        for x in &t.failures {
            eprintln!("FAIL {k}: {x}");
        }
    }
    if f == 0 {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}
