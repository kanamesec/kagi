# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Rasen v2: hybrid KEMs, HPKE, RFC 10073 composites, suite negotiation."""

import json
from pathlib import Path

import pytest

from rasen import kem as kem_v1
from rasen import sign as sign_v1
from rasen.v2 import hpke, kem, sign, suites

VEC = Path(__file__).parent / "vectors"


def load(name):
    return json.loads((VEC / name).read_text())


# --- official vectors -------------------------------------------------------

@pytest.mark.parametrize("v", load("xwing_draft.json")["vectors"])
def test_xwing_draft_vectors(v):
    seed = bytes.fromhex(v["sk"])
    assert kem.public_key_from_seed(seed, suites.XWING).hex() == v["pk"]
    assert kem.decapsulate_raw(seed, bytes.fromhex(v["ct"]), suites.XWING).hex() == v["ss"]


@pytest.mark.parametrize("v", load("hpke_pq.json")["vectors"], ids=lambda v: hex(v["kem_id"]))
def test_hpke_pq_vectors(v):
    s = suites.HPKESuite(v["kem_id"], v["kdf_id"], v["aead_id"])
    seed = bytes.fromhex(v["skRm"])
    assert kem.public_key_from_seed(seed, s.kem_id).hex() == v["pkRm"]
    ss = kem.decapsulate_raw(seed, bytes.fromhex(v["enc"]), s.kem_id)
    assert ss.hex() == v["shared_secret"]
    assert hpke.suite_id(s).hex() == v["suite_id"]
    ctx = hpke.key_schedule(s, ss, bytes.fromhex(v["info"]))
    assert (ctx.key.hex(), ctx.base_nonce.hex(), ctx.exporter_secret.hex()) == (
        v["key"], v["base_nonce"], v["exporter_secret"])
    for e in v["encryptions"]:
        assert ctx.open(bytes.fromhex(e["ct"]), bytes.fromhex(e["aad"])).hex() == e["pt"]
    for e in v["exports"]:
        assert ctx.export(bytes.fromhex(e["exporter_context"]), e["L"]).hex() == e["exported_value"]
    # The same vector through the typed API.
    sk = kem.PrivateKey(s.kem, seed)
    rx = hpke.setup_receiver(sk, bytes.fromhex(v["enc"]), bytes.fromhex(v["info"]), s)
    first = v["encryptions"][0]
    assert rx.open(bytes.fromhex(first["ct"]), bytes.fromhex(first["aad"])).hex() == first["pt"]


COMPOSITE = load("composite_rfc10073.json")


@pytest.mark.parametrize("v", COMPOSITE["vectors"], ids=lambda v: v["tcId"])
def test_composite_rfc10073_vectors(v):
    m, c = bytes.fromhex(COMPOSITE["message"]), bytes.fromhex(COMPOSITE["context"])
    pk, sk = bytes.fromhex(v["pk"]), bytes.fromhex(v["sk"])
    sid = v["suite"]
    assert sign.public_from_private_raw(sk, sid) == pk
    assert sign.verify_raw(pk, m, bytes.fromhex(v["s"]), b"", sid)
    assert sign.verify_raw(pk, m, bytes.fromhex(v["sWithContext"]), c, sid)
    assert not sign.verify_raw(pk, m, bytes.fromhex(v["s"]), c, sid)
    assert not sign.verify_raw(pk, m + b"x", bytes.fromhex(v["s"]), b"", sid)


# --- Rasen v2 KATs (typed framing, shared with Rust) ---------------------------

KAT = load("rasen_v2_kat.json")


@pytest.mark.parametrize("v", KAT["kem"], ids=lambda v: v["name"])
def test_hpke_kat(v):
    sk = kem.PrivateKey.decode(bytes.fromhex(v["private_key"]))
    assert sk.public_key().encoded().hex() == v["public_key"]
    assert kem.PublicKey.decode(bytes.fromhex(v["public_key"])) == sk.public_key()
    s = suites.HPKESuite(v["kem_id"], v["kdf_id"], v["aead_id"])
    pt = hpke.open(sk, bytes.fromhex(v["enc"]), bytes.fromhex(v["ciphertext"]),
                   bytes.fromhex(v["info"]), bytes.fromhex(v["aad"]), s)
    assert pt.hex() == v["plaintext"]


@pytest.mark.parametrize("v", KAT["sign"], ids=lambda v: v["name"])
def test_sign_kat(v):
    sk = sign.PrivateKey.decode(bytes.fromhex(v["private_key"]))
    pk = sign.PublicKey.decode(bytes.fromhex(v["public_key"]))
    assert sk.public_key() == pk
    assert sign.verify(pk, bytes.fromhex(v["message"]), bytes.fromhex(v["signature"]),
                       bytes.fromhex(v["context"]))


# --- behaviour --------------------------------------------------------------

LEVELS = [suites.HPKE_LEVEL3, suites.HPKE_LEVEL5]


@pytest.mark.parametrize("s", LEVELS, ids=["level3", "level5"])
def test_hpke_roundtrip_multi_message_and_export(s):
    pk, sk = kem.keygen(s.kem_id)
    pk = kem.PublicKey.decode(pk.encoded())
    enc, tx = hpke.setup_sender(pk, b"app/v1", s)
    assert len(enc) == s.kem.ciphertext_len
    rx = hpke.setup_receiver(sk, enc, b"app/v1", s)
    for i in range(3):
        assert rx.open(tx.seal(b"msg%d" % i, b"aad"), b"aad") == b"msg%d" % i
    assert tx.export(b"channel", 32) == rx.export(b"channel", 32)
    enc, k1 = hpke.send_export(pk, b"app/v1", b"key", 32, s)
    assert hpke.receive_export(sk, enc, b"app/v1", b"key", 32, s) == k1


@pytest.mark.parametrize("s", LEVELS, ids=["level3", "level5"])
def test_hpke_rejects_tamper_info_aad_and_wrong_key(s):
    pk, sk = kem.keygen(s.kem_id)
    _, other = kem.keygen(s.kem_id)
    enc, ct = hpke.seal(pk, b"secret", b"info", b"aad", s)
    assert hpke.open(sk, enc, ct, b"info", b"aad", s) == b"secret"
    for i in (0, len(enc) // 2, len(enc) - 1):
        bad = bytearray(enc)
        bad[i] ^= 1
        with pytest.raises(hpke.OpenError):
            hpke.open(sk, bytes(bad), ct, b"info", b"aad", s)
    bad = bytearray(ct)
    bad[0] ^= 1
    for args in ((enc, bytes(bad), b"info", b"aad"), (enc, ct, b"other", b"aad"),
                 (enc, ct, b"info", b"other"), (enc[:-1], ct, b"info", b"aad")):
        with pytest.raises(hpke.OpenError):
            hpke.open(sk, *args, suite=s)
    with pytest.raises(hpke.OpenError):
        hpke.open(other, enc, ct, b"info", b"aad", s)


def test_low_order_x25519_is_rejected():
    pk, sk = kem.keygen(suites.XWING)
    enc, ct = hpke.seal(pk, b"m")
    bad = enc[:1088] + bytes(32)
    with pytest.raises(hpke.OpenError):
        hpke.open(sk, bad, ct)


def test_off_curve_p384_is_rejected():
    pk, sk = kem.keygen(suites.MLKEM1024_P384)
    enc, ct = hpke.seal(pk, b"m", suite=suites.HPKE_LEVEL5)
    bad = enc[:1568] + b"\x04" + bytes(96)
    with pytest.raises(hpke.OpenError):
        hpke.open(sk, bad, ct, suite=suites.HPKE_LEVEL5)


def test_suite_must_match_key():
    pk, _ = kem.keygen(suites.XWING)
    with pytest.raises(ValueError):
        hpke.seal(pk, b"m", suite=suites.HPKE_LEVEL5)


def test_export_only_suite_cannot_encrypt():
    s = suites.HPKESuite(suites.XWING, suites.HKDF_SHA256, suites.EXPORT_ONLY)
    pk, sk = kem.keygen()
    enc, tx = hpke.setup_sender(pk, b"", s)
    with pytest.raises(ValueError):
        tx.seal(b"m")
    assert hpke.setup_receiver(sk, enc, b"", s).export(b"x", 16) == tx.export(b"x", 16)


@pytest.mark.parametrize("sid", [1, 2])
def test_sign_roundtrip_and_rejections(sid):
    s = suites.sign_suite(sid)
    pk, sk = sign.keygen(sid)
    sig = sign.sign(sk, b"msg", b"ctx")
    assert len(sig) == 5 + s.signature_len
    assert sign.verify(pk, b"msg", sig, b"ctx")
    assert not sign.verify(pk, b"msg", sig, b"other")
    assert not sign.verify(pk, b"msg2", sig, b"ctx")
    assert not sign.verify(pk, b"msg", sig[:-1], b"ctx")
    other, _ = sign.keygen(sid)
    assert not sign.verify(other, b"msg", sig, b"ctx")
    pl = {1: 3309, 2: 4627}[sid]
    for i in (5 + 10, 5 + pl + 10):  # both strands are required
        bad = bytearray(sig)
        bad[i] ^= 1
        assert not sign.verify(pk, b"msg", bytes(bad), b"ctx")
    with pytest.raises(ValueError):
        sign.sign(sk, b"msg", b"x" * 256)
    assert not sign.verify(pk, b"msg", sig, b"x" * 256)


def test_signature_suite_relabel_fails():
    pk1, sk1 = sign.keygen(1)
    sig = bytearray(sign.sign(sk1, b"m"))
    sig[4] = 2
    assert not sign.verify(pk1, b"m", bytes(sig))


def test_v1_and_v2_encodings_do_not_cross_parse():
    pk1, _ = kem_v1.keygen()
    with pytest.raises(ValueError):
        kem.PublicKey.decode(pk1.encoded())
    pk2, _ = kem.keygen()
    with pytest.raises(ValueError):
        kem_v1.RasenPublicKey.decode(pk2.encoded())
    spk1, _ = sign_v1.keygen()
    with pytest.raises(ValueError):
        sign.PublicKey.decode(spk1.encoded())


def test_private_key_repr_is_redacted():
    _, sk = kem.keygen()
    assert sk.seed.hex() not in repr(sk)
    _, ssk = sign.keygen()
    assert ssk.raw.hex() not in repr(ssk)


def test_negotiation():
    assert suites.choose_kem([suites.XWING, suites.MLKEM1024_P384]).kem_id == suites.MLKEM1024_P384
    assert suites.choose_kem([suites.XWING, 0x9999]).kem_id == suites.XWING
    with pytest.raises(suites.UnknownSuite):
        suites.choose_kem([suites.XWING], minimum_level=5)
    assert suites.choose_signature([1, 2]).sid == 2
    with pytest.raises(suites.UnknownSuite):
        suites.choose_signature([1], minimum_level=5)
    with pytest.raises(suites.UnknownSuite):
        suites.choose_kem([0x9999])
