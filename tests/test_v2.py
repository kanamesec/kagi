# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Rasen v2: X-Wing, Rasen v2 KEM, RFC 10073 composites, suite negotiation."""

import json
from pathlib import Path

import pytest

from rasen import kem as kem_v1
from rasen import sign as sign_v1
from rasen.v2 import kem, sign, suites, xwing

VEC = Path(__file__).parent / "vectors"


def load(name):
    return json.loads((VEC / name).read_text())


# --- official vectors -------------------------------------------------------

@pytest.mark.parametrize("v", load("xwing_draft.json")["vectors"])
def test_xwing_draft_vectors(v):
    seed = bytes.fromhex(v["sk"])
    assert xwing.public_key_from_seed(seed).hex() == v["pk"]
    assert xwing.decapsulate(seed, bytes.fromhex(v["ct"])).hex() == v["ss"]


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


# --- Rasen v2 KATs ----------------------------------------------------------

KAT = load("rasen_v2_kat.json")


@pytest.mark.parametrize("v", KAT["kem"], ids=lambda v: v["name"])
def test_kem_kat(v):
    sk = kem.PrivateKey.decode(bytes.fromhex(v["private_key"]))
    assert sk.public_key().encoded().hex() == v["public_key"]
    assert kem.PublicKey.decode(bytes.fromhex(v["public_key"])) == sk.public_key()
    ss = kem.decapsulate(sk, bytes.fromhex(v["ciphertext"]), bytes.fromhex(v["context"]))
    assert ss.hex() == v["shared_secret"]


@pytest.mark.parametrize("v", KAT["sign"], ids=lambda v: v["name"])
def test_sign_kat(v):
    sk = sign.PrivateKey.decode(bytes.fromhex(v["private_key"]))
    pk = sign.PublicKey.decode(bytes.fromhex(v["public_key"]))
    assert sk.public_key() == pk
    assert sign.verify(pk, bytes.fromhex(v["message"]), bytes.fromhex(v["signature"]),
                       bytes.fromhex(v["context"]))


# --- behaviour --------------------------------------------------------------

@pytest.mark.parametrize("sid", [1, 2])
def test_kem_roundtrip_and_sizes(sid):
    s = suites.kem_suite(sid)
    pk, sk = kem.keygen(sid)
    pk = kem.PublicKey.decode(pk.encoded())
    enc = kem.encapsulate(pk, b"ctx")
    assert len(pk.encoded()) == kem.public_key_len(s)
    assert len(enc.ciphertext) == kem.ciphertext_len(s)
    assert kem.decapsulate(sk, enc.ciphertext, b"ctx") == enc.shared_secret
    assert len(enc.shared_secret) == 32


@pytest.mark.parametrize("sid", [1, 2])
def test_kem_rejects_tamper_context_and_wrong_key(sid):
    pk, sk = kem.keygen(sid)
    _, other = kem.keygen(sid)
    ct = kem.encapsulate(pk, b"ctx").ciphertext
    for i in (0, 4, 5, len(ct) // 2, len(ct) - 33, len(ct) - 1):
        bad = bytearray(ct)
        bad[i] ^= 1
        with pytest.raises(kem.DecapsulationError):
            kem.decapsulate(sk, bytes(bad), b"ctx")
    for bad in (ct[:-1], ct + b"\0", b""):
        with pytest.raises(kem.DecapsulationError):
            kem.decapsulate(sk, bad, b"ctx")
    with pytest.raises(kem.DecapsulationError):
        kem.decapsulate(sk, ct, b"other")
    with pytest.raises(kem.DecapsulationError):
        kem.decapsulate(other, ct, b"ctx")


def test_kem_suite_mismatch_is_rejected():
    pk1, _ = kem.keygen(1)
    _, sk2 = kem.keygen(2)
    ct = kem.encapsulate(pk1, b"").ciphertext
    with pytest.raises(kem.DecapsulationError):
        kem.decapsulate(sk2, ct, b"")


def test_kem_low_order_x25519_is_rejected():
    pk, sk = kem.keygen(1)
    ct = bytearray(kem.encapsulate(pk, b"").ciphertext)
    ct[5 + 1088:5 + 1120] = bytes(32)  # the all-zero point
    with pytest.raises(kem.DecapsulationError):
        kem.decapsulate(sk, bytes(ct), b"")


def test_xwing_layer_matches_rasen_inner_secret():
    pk, seed = xwing.keygen()
    ss, ct = xwing.encapsulate(pk)
    assert xwing.decapsulate(seed, ct) == ss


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
    # Both strands are required.
    pl = {1: 3309, 2: 4627}[sid]
    for i in (5 + 10, 5 + pl + 10):
        bad = bytearray(sig)
        bad[i] ^= 1
        assert not sign.verify(pk, b"msg", bytes(bad), b"ctx")
    with pytest.raises(ValueError):
        sign.sign(sk, b"msg", b"x" * 256)
    assert not sign.verify(pk, b"msg", sig, b"x" * 256)


def test_suite_downgrade_by_relabelling_fails():
    pk1, sk1 = sign.keygen(1)
    sig = bytearray(sign.sign(sk1, b"m"))
    sig[4] = 2
    assert not sign.verify(pk1, b"m", bytes(sig))


def test_v1_and_v2_encodings_do_not_cross_parse():
    pk1, sk1 = kem_v1.keygen()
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
    assert suites.choose_kem([1, 2]).sid == 1  # experimental is opt-in
    assert suites.choose_kem([1, 2], allow_experimental=True).sid == 2
    assert suites.choose_signature([1, 2]).sid == 2  # Level 5 standard wins
    assert suites.choose_signature([2, 1], minimum_level=5).sid == 2
    with pytest.raises(suites.UnknownSuite):
        suites.choose_signature([1], minimum_level=5)
    with pytest.raises(suites.UnknownSuite):
        suites.choose_kem([1, 2], minimum_level=5)
    with pytest.raises(suites.UnknownSuite):
        suites.choose_kem([99])
