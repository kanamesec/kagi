# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
import pytest

from rasen import sign


def test_sign_verify_from_public_bytes():
    pk, sk = sign.keygen()
    out = sign.sign(sk, b"message", b"ctx")
    verifier_view = sign.RasenPublicKey.decode(pk.encoded())
    assert sign.verify(verifier_view, b"message", out.signature, b"ctx")
    assert sign.verify(verifier_view, b"message", out.signature.encoded(), b"ctx")


def test_private_key_persistence_roundtrip():
    pk, sk = sign.keygen()
    restored = sign.RasenPrivateKey.decode(sk.encoded())
    assert restored.public_key() == pk
    assert sign.verify(pk, b"m", sign.sign(restored, b"m").signature)


def test_sizes():
    pk, sk = sign.keygen()
    assert len(pk.encoded()) == sign.PUBLIC_KEY_LEN == 1988
    assert len(sign.sign(sk, b"m").signature.encoded()) == sign.SIGNATURE_LEN == 3417


def test_context_and_message_are_bound():
    pk, sk = sign.keygen()
    out = sign.sign(sk, b"message", b"ctx")
    assert not sign.verify(pk, b"message", out.signature, b"other")
    assert not sign.verify(pk, b"messagf", out.signature, b"ctx")


def test_key_substitution_is_rejected():
    _, sk = sign.keygen()
    other_pk, _ = sign.keygen()
    out = sign.sign(sk, b"message", b"ctx")
    assert not sign.verify(other_pk, b"message", out.signature, b"ctx")


@pytest.mark.parametrize("part", ["mldsa", "ed25519"])
def test_tampering_either_strand_is_rejected(part):
    pk, sk = sign.keygen()
    s = sign.sign(sk, b"message", b"ctx").signature
    if part == "mldsa":
        b = bytearray(s.mldsa_sig); b[0] ^= 1
        bad = sign.RasenSignature(s.pk_hash, bytes(b), s.ed25519_sig)
    else:
        b = bytearray(s.ed25519_sig); b[0] ^= 1
        bad = sign.RasenSignature(s.pk_hash, s.mldsa_sig, bytes(b))
    assert not sign.verify(pk, b"message", bad, b"ctx")


def test_stripping_a_strand_is_rejected():
    pk, sk = sign.keygen()
    s = sign.sign(sk, b"message", b"ctx").signature
    assert not sign.verify(pk, b"message", sign.RasenSignature(s.pk_hash, s.mldsa_sig, b""), b"ctx")
    assert not sign.verify(pk, b"message", sign.RasenSignature(s.pk_hash, b"", s.ed25519_sig), b"ctx")


def test_strand_swap_between_signatures_is_rejected():
    pk, sk = sign.keygen()
    a = sign.sign(sk, b"pay alice", b"ctx").signature
    b = sign.sign(sk, b"pay bob", b"ctx").signature
    mixed = sign.RasenSignature(a.pk_hash, a.mldsa_sig, b.ed25519_sig)
    assert not sign.verify(pk, b"pay alice", mixed, b"ctx")
    assert not sign.verify(pk, b"pay bob", mixed, b"ctx")


@pytest.mark.parametrize("blob", [b"", b"RSG1", b"RSG1" + bytes(3413), b"XXXX" + bytes(3413)])
def test_malformed_signature_returns_false(blob):
    pk, _ = sign.keygen()
    assert sign.verify(pk, b"m", blob) is False
