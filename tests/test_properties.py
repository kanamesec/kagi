# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Property tests: round trips, bit-flip rejection, and no unexpected
exceptions from decoders on arbitrary bytes."""

import functools

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from kagi import hpke, kem, sign, suites

SETTINGS = settings(max_examples=60, deadline=None,
                    suppress_health_check=[HealthCheck.too_slow])


@functools.cache
def kem_pair(level5: bool):
    return kem.keygen(suites.MLKEM1024_P384 if level5 else suites.XWING)


@functools.cache
def sig_pair():
    return sign.keygen()


def hsuite(level5: bool):
    return suites.HPKE_LEVEL5 if level5 else suites.HPKE_LEVEL3


@SETTINGS
@given(st.booleans(), st.binary(max_size=2048), st.binary(max_size=128), st.binary(max_size=128))
def test_hpke_roundtrip(level5, pt, info, aad):
    pk, sk = kem_pair(level5)
    s = hsuite(level5)
    enc, ct = hpke.seal(pk, pt, info=info, aad=aad, suite=s)
    assert hpke.open(sk, enc, ct, info=info, aad=aad, suite=s) == pt


@SETTINGS
@given(st.booleans(), st.binary(min_size=1, max_size=256), st.integers(0, 3),
       st.integers(min_value=0), st.integers(0, 7))
def test_hpke_bit_flip_rejected(level5, pt, which, pos, bit):
    pk, sk = kem_pair(level5)
    s = hsuite(level5)
    parts = [*hpke.seal(pk, pt, info=b"info", aad=b"aad", suite=s), b"info", b"aad"]
    target = bytearray(parts[which])
    target[pos % len(target)] ^= 1 << bit
    parts[which] = bytes(target)
    enc, ct, info, aad = parts
    with pytest.raises(hpke.OpenError):
        hpke.open(sk, enc, ct, info=info, aad=aad, suite=s)


@SETTINGS
@given(st.booleans(), st.binary(max_size=64), st.integers(0, 20_000))
def test_export_limit(level5, ctx, length):
    pk, sk = kem_pair(level5)
    s = hsuite(level5)
    nh = 48 if level5 else 32
    if length > 255 * nh:
        with pytest.raises(ValueError):
            hpke.send_export(pk, b"i", ctx, length, s)
    else:
        enc, k1 = hpke.send_export(pk, b"i", ctx, length, s)
        assert len(k1) == length
        assert hpke.receive_export(sk, enc, b"i", ctx, length, s) == k1


@SETTINGS
@given(st.binary(max_size=1024), st.binary(max_size=255), st.integers(min_value=0), st.integers(0, 7))
def test_sign_roundtrip_and_flip(msg, ctx, pos, bit):
    pk, sk = sig_pair()
    sig = sign.sign(sk, msg, ctx)
    assert sign.verify(pk, msg, sig, ctx)
    bad = bytearray(sig)
    bad[pos % len(bad)] ^= 1 << bit
    assert not sign.verify(pk, msg, bytes(bad), ctx)


@SETTINGS
@given(st.binary(max_size=5000))
def test_decoders_only_raise_value_error(blob):
    for decode in (kem.PublicKey.decode, kem.PrivateKey.decode,
                   sign.PublicKey.decode, sign.PrivateKey.decode):
        try:
            decode(blob)
        except ValueError:
            pass


@SETTINGS
@given(st.booleans(), st.binary(max_size=2000), st.binary(max_size=200), st.binary(max_size=4000))
def test_open_and_verify_reject_garbage(level5, enc, ct, sig):
    _, sk = kem_pair(level5)
    with pytest.raises(hpke.OpenError):
        hpke.open(sk, enc, ct, suite=hsuite(level5))
    assert not sign.verify(sig_pair()[0], b"m", sig)


def test_contexts_are_one_way():
    pk, sk = kem_pair(False)
    enc, tx = hpke.setup_sender(pk, b"", suites.HPKE_LEVEL3)
    rx = hpke.setup_receiver(sk, enc, b"", suites.HPKE_LEVEL3)
    assert not hasattr(tx, "open") and not hasattr(rx, "seal")
    c = tx.seal(b"first")
    assert rx.open(c) == b"first"
    with pytest.raises(hpke.OpenError):
        rx.open(c)  # replay
    assert "secret" in repr(tx) and tx._s.key.hex() not in repr(tx)
