# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""A public key alone must never be able to decrypt or sign."""
import dataclasses
import pickle

import pytest

from rasen import kem, sign


def _public_fields_are_bytes(pk):
    return all(isinstance(getattr(pk, f.name), bytes) for f in dataclasses.fields(pk))


@pytest.mark.parametrize("mod", [kem, sign])
def test_public_key_holds_only_public_bytes(mod):
    pk, sk = mod.keygen()
    assert _public_fields_are_bytes(pk)
    blob = pickle.dumps(pk)
    secret = sk.encoded()[4:]
    assert b"PRIVATE KEY" not in blob
    # No part of the secret seed (checked in 16-byte windows) appears.
    for i in range(0, len(secret) - 16, 8):
        assert secret[i:i + 16] not in blob
    assert secret[-16:] not in pk.encoded()


@pytest.mark.parametrize("mod", [kem, sign])
def test_private_key_repr_does_not_leak(mod):
    _, sk = mod.keygen()
    assert "secret" in repr(sk)
    assert sk.encoded().hex()[:16] not in repr(sk)


def test_public_key_cannot_decapsulate():
    pk, _ = kem.keygen()
    enc = kem.encapsulate(pk)
    with pytest.raises(TypeError):
        kem.decapsulate(pk, enc.ciphertext)
    decoded = kem.RasenPublicKey.decode(pk.encoded())
    with pytest.raises(TypeError):
        kem.decapsulate(decoded, enc.ciphertext)
    assert not hasattr(pk, "decapsulate")


def test_public_key_cannot_sign():
    pk, _ = sign.keygen()
    with pytest.raises(TypeError):
        sign.sign(pk, b"pay mallory")
    with pytest.raises(TypeError):
        sign.sign(sign.RasenPublicKey.decode(pk.encoded()), b"pay mallory")
    assert not hasattr(pk, "sign")


def test_cannot_build_private_key_from_public_key():
    pk, _ = kem.keygen()
    with pytest.raises(ValueError):
        kem.RasenPrivateKey.decode(pk.encoded())
    spk, _ = sign.keygen()
    with pytest.raises(ValueError):
        sign.RasenPrivateKey.decode(spk.encoded())
