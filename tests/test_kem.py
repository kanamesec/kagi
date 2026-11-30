# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
import pytest

from rasen import kem

LOW_ORDER_X25519 = [
    bytes(32),                                     # 0
    b"\x01" + bytes(31),                           # 1
    bytes.fromhex("e0eb7a7c3b41b8ae1656e3faf19fc46ada098deb9c32b1fd866205165f49b800"),  # order 8
    bytes.fromhex("5f9c95bca3508c24b1d0b1559c83ef5b04445cc4581c8e86d8224eddd09f1157"),  # order 8
]


def two_party(context=b"ctx"):
    """Bob publishes only bytes; Alice encapsulates from those bytes alone."""
    bob_pk, bob_sk = kem.keygen()
    wire_pk = bob_pk.encoded()
    alice_view = kem.RasenPublicKey.decode(wire_pk)
    enc = kem.encapsulate(alice_view, context)
    return bob_sk, enc, enc.ciphertext.encoded()


def test_two_party_roundtrip_from_bytes():
    bob_sk, enc, wire_ct = two_party()
    dec = kem.decapsulate(bob_sk, wire_ct, b"ctx")
    assert dec.shared_secret == enc.shared_secret
    assert dec.transcript_fingerprint == enc.transcript_fingerprint


def test_private_key_persistence_roundtrip():
    bob_sk, enc, wire_ct = two_party()
    restored = kem.RasenPrivateKey.decode(bob_sk.encoded())
    assert kem.decapsulate(restored, wire_ct, b"ctx").shared_secret == enc.shared_secret


def test_sizes():
    pk, _ = kem.keygen()
    assert len(pk.encoded()) == kem.PUBLIC_KEY_LEN == 1220
    enc = kem.encapsulate(pk)
    assert len(enc.ciphertext.encoded()) == kem.CIPHERTEXT_LEN == 1156
    assert len(enc.shared_secret) == 32


def test_context_mismatch_is_rejected():
    bob_sk, _, wire_ct = two_party(b"ctx-a")
    with pytest.raises(kem.DecapsulationError):
        kem.decapsulate(bob_sk, wire_ct, b"ctx-b")


def test_wrong_key_is_rejected():
    _, _, wire_ct = two_party()
    _, other = kem.keygen()
    with pytest.raises(kem.DecapsulationError):
        kem.decapsulate(other, wire_ct, b"ctx")


@pytest.mark.parametrize("offset", [4, 4 + 500, 4 + 1087, 4 + 1088, 4 + 1119, 4 + 1120, 1155])
def test_any_tampered_byte_is_rejected(offset):
    """Covers the ML-KEM ciphertext, the ephemeral key and the confirmation tag."""
    bob_sk, _, wire_ct = two_party()
    blob = bytearray(wire_ct)
    blob[offset] ^= 1
    with pytest.raises(kem.DecapsulationError):
        kem.decapsulate(bob_sk, bytes(blob), b"ctx")


@pytest.mark.parametrize("point", LOW_ORDER_X25519)
def test_low_order_ephemeral_is_rejected_uniformly(point):
    bob_sk, enc, _ = two_party()
    ct = enc.ciphertext
    bad = kem.RasenCiphertext(ct.mlkem_ct, point, ct.tag).encoded()
    with pytest.raises(kem.DecapsulationError) as exc:
        kem.decapsulate(bob_sk, bad, b"ctx")
    assert str(exc.value) == "Rasen-768 decapsulation failed"   # no OpenSSL detail, no paths


@pytest.mark.parametrize("point", LOW_ORDER_X25519[:2])
def test_low_order_recipient_key_is_refused(point):
    pk, _ = kem.keygen()
    with pytest.raises(ValueError):
        kem.encapsulate(kem.RasenPublicKey(pk.mlkem, point))


@pytest.mark.parametrize("blob", [
    b"",
    b"RSC1" + bytes(5),                 # short ML-KEM ciphertext
    b"RSC0" + bytes(1152),              # old version
    b"RSC1" + bytes(1153),              # one byte too long
])
def test_malformed_ciphertext_is_rejected(blob):
    _, sk = kem.keygen()
    with pytest.raises(ValueError):
        kem.RasenCiphertext.decode(blob)
    with pytest.raises(kem.DecapsulationError):
        kem.decapsulate(sk, blob)


@pytest.mark.parametrize("blob", [b"", b"RPK1" + bytes(10), b"RPK0" + bytes(1216)])
def test_malformed_public_key_is_rejected(blob):
    with pytest.raises(ValueError):
        kem.RasenPublicKey.decode(blob)


def test_ciphertext_encoding_roundtrip():
    pk, _ = kem.keygen()
    enc = kem.encapsulate(pk)
    assert kem.RasenCiphertext.decode(enc.ciphertext.encoded()) == enc.ciphertext
