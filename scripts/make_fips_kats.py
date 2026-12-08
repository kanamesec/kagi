#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Generate the FIPS self-test (CAST) data in rust/src/fips/kat* from the
pinned NIST ACVP and Wycheproof vector files.

Every expected value comes from NIST or Wycheproof, never from Kagi's own
output. Large outputs are stored as their SHA3-256 hash.

Usage: scripts/make_fips_kats.py <vector-dir>   (see fetch_acvp_vectors.sh)
"""
import hashlib, json, pathlib, sys

vec = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else "rust/acvp/vectors")
out = pathlib.Path(__file__).resolve().parent.parent / "rust/src/fips"
bins = out / "kat"
bins.mkdir(parents=True, exist_ok=True)
for f in bins.glob("*.bin"):
    f.unlink()

def load(name):
    return json.load(open(vec / f"{name}.json"))

def h3(b):
    return hashlib.sha3_256(b).digest()

consts, provenance = [], []

def const(name, data, src):
    consts.append((name, bytes(data)))
    provenance.append((name, src))

def binfile(name, data, src):
    (bins / f"{name.lower()}.bin").write_bytes(bytes(data))
    consts.append((name, None))
    provenance.append((name, src))

def first(file, gpred, tpred=lambda t: True):
    d = load(file)
    for g in d["testGroups"]:
        if gpred(g):
            for t in g["tests"]:
                if tpred(t):
                    return g, t
    raise SystemExit(f"no case in {file}")

X = bytes.fromhex

# Hashes: shortest whole-byte AFT message > 0.
for file, name in [("SHA2-256-1.0", "SHA256"), ("SHA2-384-1.0", "SHA384"), ("SHA3-256-2.0", "SHA3_256")]:
    d = load(file)
    best = min((t for g in d["testGroups"] if g["testType"] == "AFT" for t in g["tests"]
                if t["len"] % 8 == 0 and t["len"] > 0), key=lambda t: t["len"])
    const(f"{name}_MSG", X(best["msg"]), f"{file} tc{best['tcId']}")
    const(f"{name}_MD", X(best["md"]), f"{file} tc{best['tcId']}")
g, t = first("SHAKE-256-1.0", lambda g: g["testType"] == "AFT",
             lambda t: t["len"] % 8 == 0 and t["len"] > 0 and t["outLen"] == 256)
const("SHAKE256_MSG", X(t["msg"]), f"SHAKE-256-1.0 tc{t['tcId']}")
const("SHAKE256_MD", X(t["md"]), f"SHAKE-256-1.0 tc{t['tcId']}")

# HMAC-SHA2-256 (full-length tag).
d = load("HMAC-SHA2-256-2.0")
# ACVP truncates tags; take the longest and compare that many bytes.
t = max((t for g in d["testGroups"] for t in g["tests"]), key=lambda t: (len(t["mac"]), -len(t["key"])))
for k, v in [("KEY", t["key"]), ("MSG", t["msg"]), ("MAC", t["mac"])]:
    const(f"HMAC256_{k}", X(v), f"HMAC-SHA2-256-2.0 tc{t['tcId']}")

# HKDF-SHA256 per SP 800-56C with a hybrid shared secret (smallest case).
d = load("KDA-HKDF-Sp800-56Cr2")
cands = [(g, t) for g in d["testGroups"] if g.get("kdfConfiguration", {}).get("hmacAlg") == "SHA2-256"
         and g["testType"] == "AFT" for t in g["tests"]]
g, t = min(cands, key=lambda gt: len(gt[1]["kdfParameter"]["t"]) + len(gt[1]["kdfParameter"]["z"]))
p = t["kdfParameter"]
ikm = X(p["z"]) + (X(p["t"]) if g.get("usesHybridSharedSecret") else b"")
def party(v):
    return X(v["partyId"]) + (X(v["ephemeralData"]) if "ephemeralData" in v else b"")
info = party(t["fixedInfoPartyU"]) + party(t["fixedInfoPartyV"]) + p["l"].to_bytes(4, "big")
src = f"KDA-HKDF-Sp800-56Cr2 tg{g['tgId']} tc{t['tcId']}"
const("HKDF256_SALT", X(p["salt"]), src); const("HKDF256_IKM", ikm, src)
const("HKDF256_INFO", info, src); const("HKDF256_OKM", X(t["dkm"]), src)

# AES-256-GCM, 96-bit IV, 128-bit tag, non-empty plaintext. The ACVP
# sample file has AES-128 only, so this case comes from Wycheproof.
d = load("wp_aes_gcm_test")
g, t = next((g, t) for g in d["testGroups"] if g["keySize"] == 256 and g["ivSize"] == 96
            and g["tagSize"] == 128 for t in g["tests"]
            if t["result"] == "valid" and t["msg"] and t["aad"])
src = f"Wycheproof aes_gcm_test tc{t['tcId']}"
const("GCM_KEY", X(t["key"]), src); const("GCM_IV", X(t["iv"]), src)
const("GCM_AAD", X(t["aad"]), src); const("GCM_PT", X(t["msg"]), src)
const("GCM_CT_TAG", X(t["ct"]) + X(t["tag"]), src)

# ML-KEM-768 and ML-KEM-1024.
for ps, tag in [("ML-KEM-768", "MLKEM768"), ("ML-KEM-1024", "MLKEM1024")]:
    g, t = first("ML-KEM-keyGen-FIPS203", lambda g: g["parameterSet"] == ps)
    src = f"ML-KEM-keyGen-FIPS203 tc{t['tcId']}"
    const(f"{tag}_KG_SEED", X(t["d"]) + X(t["z"]), src)
    const(f"{tag}_KG_EK_H", h3(X(t["ek"])), src)
    const(f"{tag}_KG_DK_H", h3(X(t["dk"])), src)
    g, t = first("ML-KEM-encapDecap-FIPS203", lambda g: g["parameterSet"] == ps and g["function"] == "encapsulation")
    src = f"ML-KEM-encapDecap-FIPS203 tc{t['tcId']}"
    binfile(f"{tag}_ENC_EK", X(t["ek"]), src)
    const(f"{tag}_ENC_M", X(t["m"]), src)
    const(f"{tag}_ENC_C_H", h3(X(t["c"])), src)
    const(f"{tag}_ENC_K", X(t["k"]), src)
    # Decapsulation of a modified ciphertext: exercises implicit rejection.
    g, t = first("ML-KEM-encapDecap-FIPS203", lambda g: g["parameterSet"] == ps and g["function"] == "decapsulation",
                 lambda t: t["testPassed"] is False)
    src = f"ML-KEM-encapDecap-FIPS203 tc{t['tcId']} (implicit rejection)"
    binfile(f"{tag}_DEC_DK", X(t["dk"]), src)
    binfile(f"{tag}_DEC_C", X(t["c"]), src)
    const(f"{tag}_DEC_K", X(t["k"]), src)

# ML-DSA-65: keyGen, deterministic sigGen (pure, external, with context), sigVer.
g, t = first("ML-DSA-keyGen-FIPS204", lambda g: g["parameterSet"] == "ML-DSA-65")
src = f"ML-DSA-keyGen-FIPS204 tc{t['tcId']}"
const("MLDSA65_KG_SEED", X(t["seed"]), src)
const("MLDSA65_KG_PK_H", h3(X(t["pk"])), src)
const("MLDSA65_KG_SK_H", h3(X(t["sk"])), src)
g, t = first("ML-DSA-sigGen-FIPS204", lambda g: g["parameterSet"] == "ML-DSA-65" and g["deterministic"]
             and g["signatureInterface"] == "external" and g["preHash"] == "pure",
             lambda t: len(t["message"]) <= 512)
src = f"ML-DSA-sigGen-FIPS204 tc{t['tcId']}"
binfile("MLDSA65_SIG_SK", X(t["sk"]), src)
binfile("MLDSA65_SIG_PK", X(t["pk"]), src)
const("MLDSA65_SIG_MSG", X(t["message"]), src)
const("MLDSA65_SIG_CTX", X(t["context"]), src)
binfile("MLDSA65_SIG", X(t["signature"]), src)

# Ed25519: RFC 8032 section 7.1, TEST 2 (Wycheproof has no private keys).
src = "RFC 8032 section 7.1 TEST 2"
const("ED25519_SK", X("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb"), src)
const("ED25519_PK", X("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c"), src)
const("ED25519_MSG", X("72"), src)
const("ED25519_SIG", X("92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                       "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"), src)

# ECDH P-384 from a Wycheproof valid case.
d = load("wp_ecdh_secp384r1_ecpoint_test")
t = next(t for g in d["testGroups"] for t in g["tests"] if t["result"] == "valid" and len(t["private"]) == 96)
src = f"Wycheproof ecdh_secp384r1_ecpoint_test tc{t['tcId']}"
const("P384_PRIV", X(t["private"]), src); const("P384_PEER", X(t["public"]), src)
const("P384_SHARED", X(t["shared"]), src)

# HMAC_DRBG with SHA-512, no prediction resistance, with reseed.
g, t = first("hmacDRBG-1.0", lambda g: g["mode"] == "SHA2-512" and not g["predResistance"])
src = f"hmacDRBG-1.0 tc{t['tcId']}"
o = t["otherInput"]
assert [x["intendedUse"] for x in o] == ["reSeed", "generate", "generate"]
const("DRBG_ENTROPY", X(t["entropyInput"]), src); const("DRBG_NONCE", X(t["nonce"]), src)
const("DRBG_PERS", X(t["persoString"]), src)
const("DRBG_RESEED_ENTROPY", X(o[0]["entropyInput"]), src)
const("DRBG_RESEED_ADD", X(o[0]["additionalInput"]), src)
const("DRBG_ADD1", X(o[1]["additionalInput"]), src); const("DRBG_ADD2", X(o[2]["additionalInput"]), src)
const("DRBG_RETURNED", X(t["returnedBits"]), src)

lines = ["// SPDX-License-Identifier: AGPL-3.0-only",
         "// @generated by scripts/make_fips_kats.py from NIST ACVP and Wycheproof",
         "// vectors. Do not edit by hand. Sources:"]
lines += [f"//   {n}: {s}" for n, s in provenance]
lines += ["", "#![allow(dead_code)]", ""]
for name, data in consts:
    if data is None:
        lines.append(f'pub(super) const {name}: &[u8] = include_bytes!("kat/{name.lower()}.bin");')
    else:
        body = ", ".join(f"0x{b:02x}" for b in data)
        lines.append(f"pub(super) const {name}: &[u8] = &[{body}];")
(out / "kat.rs").write_text("\n".join(lines) + "\n")
print(f"wrote {len(consts)} constants, {len(list(bins.glob('*.bin')))} binary files")
