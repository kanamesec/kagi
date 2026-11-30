# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Rasen-768 v1: an experimental two-strand hybrid KEM.

The two strands are ML-KEM-768 (post-quantum) and X25519 (classical), joined
by a SHA3-256 combiner, like the two strands of a double helix. Post-quantum
security comes from ML-KEM-768 alone; X25519 is a hedge in case ML-KEM or its
implementation breaks before large quantum computers exist.

All fields after a label are length-prefixed with a 4-byte big-endian length
(``lp``)::

    tr  = SHA3-256("RASEN-768/v1/transcript" || lp(context) || lp(pk_mlkem) ||
                   lp(pk_x25519) || lp(ct_mlkem) || lp(pk_eph))
    prk = SHA3-256("RASEN-768/v1/combine" || lp(ss_mlkem) || lp(ss_x25519) || lp(tr))
    key = SHA3-256("RASEN-768/v1/key" || lp(prk))
    tag = SHA3-256("RASEN-768/v1/confirm" || lp(prk))

    ciphertext = "RSC1" || ct_mlkem (1088 B) || pk_eph (32 B) || tag (32 B)

Decapsulation recomputes ``tag`` and rejects the ciphertext if it does not
match. Every rejection raises the same :class:`DecapsulationError`.

Research code: no proof, no audit, no side-channel evaluation.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field

from . import dna
from .backend import (
    MLKEM768_CT,
    MLKEM768_PK,
    MLKEM768_SEED,
    X25519_LEN,
    mlkem,
    x25519,
)

DOMAIN = b"RASEN-768/v1"
CT_MAGIC = b"RSC1"
PK_MAGIC = b"RPK1"
SK_MAGIC = b"RSK1"
TAG_LEN = 32
CIPHERTEXT_LEN = len(CT_MAGIC) + MLKEM768_CT + X25519_LEN + TAG_LEN
PUBLIC_KEY_LEN = len(PK_MAGIC) + MLKEM768_PK + X25519_LEN
PRIVATE_KEY_LEN = len(SK_MAGIC) + MLKEM768_SEED + X25519_LEN


class DecapsulationError(Exception):
    """Raised for every decapsulation failure, with no further detail."""

    def __init__(self) -> None:
        super().__init__("Rasen-768 decapsulation failed")


def _lp(data: bytes) -> bytes:
    if len(data) > 0xFFFFFFFF:
        raise ValueError("field too long")
    return len(data).to_bytes(4, "big") + data


def _h(label: bytes, *parts: bytes) -> bytes:
    h = hashlib.sha3_256()
    h.update(label)
    for p in parts:
        h.update(_lp(p))
    return h.digest()


def transcript(context: bytes, pk_mlkem: bytes, pk_x25519: bytes,
               ct_mlkem: bytes, pk_eph: bytes) -> bytes:
    return _h(DOMAIN + b"/transcript", context, pk_mlkem, pk_x25519, ct_mlkem, pk_eph)


def combine(ss_mlkem: bytes, ss_x25519: bytes, tr: bytes) -> tuple[bytes, bytes]:
    """Return ``(key, tag)``. Key and tag are independent outputs of ``prk``."""
    prk = _h(DOMAIN + b"/combine", ss_mlkem, ss_x25519, tr)
    return _h(DOMAIN + b"/key", prk), _h(DOMAIN + b"/confirm", prk)


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RasenPublicKey:
    """Public key: raw bytes only. Safe to share, log or serialize."""

    mlkem: bytes
    x25519: bytes

    def __post_init__(self) -> None:
        if len(self.mlkem) != MLKEM768_PK or len(self.x25519) != X25519_LEN:
            raise ValueError("bad Rasen-768 public key length")
        mlkem.MLKEM768PublicKey.from_public_bytes(self.mlkem)  # validates encoding

    def encoded(self) -> bytes:
        return PK_MAGIC + self.mlkem + self.x25519

    @classmethod
    def decode(cls, blob: bytes) -> "RasenPublicKey":
        if len(blob) != PUBLIC_KEY_LEN or blob[:4] != PK_MAGIC:
            raise ValueError("bad Rasen-768 public key")
        return cls(blob[4:4 + MLKEM768_PK], blob[4 + MLKEM768_PK:])


@dataclass(frozen=True, repr=False)
class RasenPrivateKey:
    """Private key. Never send this to anyone; use :meth:`public_key`."""

    _mlkem: mlkem.MLKEM768PrivateKey = field(compare=False)
    _x25519: x25519.X25519PrivateKey = field(compare=False)

    def __repr__(self) -> str:
        return "RasenPrivateKey(<secret>)"

    def public_key(self) -> RasenPublicKey:
        return RasenPublicKey(
            self._mlkem.public_key().public_bytes_raw(),
            self._x25519.public_key().public_bytes_raw(),
        )

    def encoded(self) -> bytes:
        """Secret seed encoding. Store it like any other private key."""
        return SK_MAGIC + self._mlkem.private_bytes_raw() + self._x25519.private_bytes_raw()

    @classmethod
    def decode(cls, blob: bytes) -> "RasenPrivateKey":
        if len(blob) != PRIVATE_KEY_LEN or blob[:4] != SK_MAGIC:
            raise ValueError("bad Rasen-768 private key")
        return cls(
            mlkem.MLKEM768PrivateKey.from_seed_bytes(blob[4:4 + MLKEM768_SEED]),
            x25519.X25519PrivateKey.from_private_bytes(blob[4 + MLKEM768_SEED:]),
        )


# ---------------------------------------------------------------------------
# Ciphertext
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RasenCiphertext:
    mlkem_ct: bytes
    eph_pub: bytes
    tag: bytes

    def encoded(self) -> bytes:
        return CT_MAGIC + self.mlkem_ct + self.eph_pub + self.tag

    @classmethod
    def decode(cls, blob: bytes) -> "RasenCiphertext":
        if len(blob) != CIPHERTEXT_LEN or blob[:4] != CT_MAGIC:
            raise ValueError("bad Rasen-768 ciphertext")
        a = 4 + MLKEM768_CT
        b = a + X25519_LEN
        return cls(blob[4:a], blob[a:b], blob[b:])


@dataclass(frozen=True)
class Encapsulation:
    ciphertext: RasenCiphertext
    shared_secret: bytes
    transcript_fingerprint: str


@dataclass(frozen=True)
class Decapsulation:
    shared_secret: bytes
    transcript_fingerprint: str


# ---------------------------------------------------------------------------
# KEM
# ---------------------------------------------------------------------------

def keygen() -> tuple[RasenPublicKey, RasenPrivateKey]:
    sk = RasenPrivateKey(mlkem.MLKEM768PrivateKey.generate(),
                         x25519.X25519PrivateKey.generate())
    return sk.public_key(), sk


def encapsulate(pk: RasenPublicKey, context: bytes = b"") -> Encapsulation:
    if not isinstance(pk, RasenPublicKey):
        raise TypeError("encapsulate() needs a RasenPublicKey")
    ss_mlkem, ct_mlkem = mlkem.MLKEM768PublicKey.from_public_bytes(pk.mlkem).encapsulate()
    eph = x25519.X25519PrivateKey.generate()
    eph_pub = eph.public_key().public_bytes_raw()
    try:
        ss_x = eph.exchange(x25519.X25519PublicKey.from_public_bytes(pk.x25519))
    except ValueError:
        raise ValueError("invalid recipient X25519 public key") from None

    tr = transcript(context, pk.mlkem, pk.x25519, ct_mlkem, eph_pub)
    key, tag = combine(ss_mlkem, ss_x, tr)
    return Encapsulation(RasenCiphertext(ct_mlkem, eph_pub, tag), key,
                         dna.fingerprint(tr, n_bytes=8))


def decapsulate(sk: RasenPrivateKey, ct: RasenCiphertext | bytes,
                context: bytes = b"") -> Decapsulation:
    """Recover the shared secret, or raise :class:`DecapsulationError`."""
    if not isinstance(sk, RasenPrivateKey):
        raise TypeError("decapsulate() needs a RasenPrivateKey")
    try:
        if isinstance(ct, (bytes, bytearray)):
            ct = RasenCiphertext.decode(bytes(ct))
        if (len(ct.mlkem_ct) != MLKEM768_CT or len(ct.eph_pub) != X25519_LEN
                or len(ct.tag) != TAG_LEN):
            raise ValueError
        pk = sk.public_key()
        ss_mlkem = sk._mlkem.decapsulate(ct.mlkem_ct)
        ss_x = sk._x25519.exchange(x25519.X25519PublicKey.from_public_bytes(ct.eph_pub))
    except Exception:
        raise DecapsulationError() from None

    tr = transcript(context, pk.mlkem, pk.x25519, ct.mlkem_ct, ct.eph_pub)
    key, tag = combine(ss_mlkem, ss_x, tr)
    if not hmac.compare_digest(tag, ct.tag):
        raise DecapsulationError()
    return Decapsulation(key, dna.fingerprint(tr, n_bytes=8))
