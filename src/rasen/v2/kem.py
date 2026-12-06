# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Rasen v2 KEM: X-Wing plus Rasen's context binding and confirmation tag.

The inner KEM is unmodified X-Wing (:mod:`.xwing`). Rasen adds the same two
things v1 had, on top of the X-Wing secret ``ss_xw``::

    tr  = H("RASEN/v2/kem/transcript", suite_id, context, pk, ct)
    key = H("RASEN/v2/kem/key",     ss_xw, tr)
    tag = H("RASEN/v2/kem/confirm", ss_xw, tr)

``H(label, a, b, ...) = SHA3-256(label || lp(a) || lp(b) || ...)`` as in v1,
``suite_id`` is one byte and ``pk`` / ``ct`` are the raw X-Wing encodings.

Wire format (fixed length per suite, 4-byte magic, 1-byte suite ID)::

    public key  = "R2PK" || sid || pk          XWING-768: 1221 B
    private key = "R2SK" || sid || seed (32)   37 B, secret
    ciphertext  = "R2CT" || sid || ct || tag   XWING-768: 1157 B

Every decapsulation failure raises the same :class:`DecapsulationError`.
Callers who need plain X-Wing interop use :mod:`.xwing` directly.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field

from .. import dna
from . import xwing
from .suites import KEMSuite, kem_suite

PK_MAGIC = b"R2PK"
SK_MAGIC = b"R2SK"
CT_MAGIC = b"R2CT"
TAG_LEN = 32
DOMAIN = b"RASEN/v2/kem"


class DecapsulationError(Exception):
    """Raised for every Rasen v2 decapsulation failure, with no detail."""

    def __init__(self) -> None:
        super().__init__("Rasen v2 decapsulation failed")


def _lp(b: bytes) -> bytes:
    return len(b).to_bytes(4, "big") + b


def _h(label: bytes, *parts: bytes) -> bytes:
    m = hashlib.sha3_256(label)
    for p in parts:
        m.update(_lp(p))
    return m.digest()


def transcript(sid: int, context: bytes, pk: bytes, ct: bytes) -> bytes:
    return _h(DOMAIN + b"/transcript", bytes([sid]), context, pk, ct)


def derive(ss_xw: bytes, tr: bytes) -> tuple[bytes, bytes]:
    """Return ``(key, tag)``."""
    return _h(DOMAIN + b"/key", ss_xw, tr), _h(DOMAIN + b"/confirm", ss_xw, tr)


def public_key_len(s: KEMSuite) -> int:
    return 5 + s.public_key_len


def ciphertext_len(s: KEMSuite) -> int:
    return 5 + s.ciphertext_len + TAG_LEN


@dataclass(frozen=True)
class PublicKey:
    """Public key: raw X-Wing bytes plus the suite. Safe to share."""

    suite: KEMSuite
    raw: bytes

    def __post_init__(self) -> None:
        if len(self.raw) != self.suite.public_key_len:
            raise ValueError("bad Rasen v2 public key length")
        xwing._split_pk(self.suite, xwing._P[self.suite.sid], self.raw)

    def encoded(self) -> bytes:
        return PK_MAGIC + bytes([self.suite.sid]) + self.raw

    @classmethod
    def decode(cls, blob: bytes) -> "PublicKey":
        if len(blob) < 5 or blob[:4] != PK_MAGIC:
            raise ValueError("bad Rasen v2 public key")
        return cls(kem_suite(blob[4]), blob[5:])

    def fingerprint(self, n_bytes: int = 8) -> str:
        return dna.fingerprint(self.encoded(), n_bytes)


@dataclass(frozen=True)
class PrivateKey:
    """Private key: the 32-byte X-Wing seed. ``repr`` never shows it."""

    suite: KEMSuite
    seed: bytes = field(repr=False)
    _pk: PublicKey = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        if len(self.seed) != self.suite.seed_len:
            raise ValueError("bad Rasen v2 private key length")
        object.__setattr__(
            self, "_pk", PublicKey(self.suite, xwing.public_key_from_seed(self.seed, self.suite))
        )

    def public_key(self) -> PublicKey:
        return self._pk

    def encoded(self) -> bytes:
        return SK_MAGIC + bytes([self.suite.sid]) + self.seed

    @classmethod
    def decode(cls, blob: bytes) -> "PrivateKey":
        if len(blob) < 5 or blob[:4] != SK_MAGIC:
            raise ValueError("bad Rasen v2 private key")
        return cls(kem_suite(blob[4]), blob[5:])

    def __repr__(self) -> str:
        return f"PrivateKey(suite={self.suite.name}, <secret>)"


def keygen(suite: KEMSuite | int = 1) -> tuple[PublicKey, PrivateKey]:
    s = kem_suite(suite) if isinstance(suite, int) else suite
    _, seed = xwing.keygen(s)
    sk = PrivateKey(s, seed)
    return sk.public_key(), sk


@dataclass(frozen=True)
class Encapsulation:
    ciphertext: bytes
    shared_secret: bytes = field(repr=False)


def encapsulate(pk: PublicKey, context: bytes = b"") -> Encapsulation:
    if not isinstance(pk, PublicKey):
        raise TypeError("encapsulate needs a Rasen v2 PublicKey")
    if not isinstance(context, bytes):
        raise TypeError("context must be bytes")
    ss_xw, ct = xwing.encapsulate(pk.raw, pk.suite)
    key, tag = derive(ss_xw, transcript(pk.suite.sid, context, pk.raw, ct))
    return Encapsulation(CT_MAGIC + bytes([pk.suite.sid]) + ct + tag, key)


def decapsulate(sk: PrivateKey, ciphertext: bytes, context: bytes = b"") -> bytes:
    if not isinstance(sk, PrivateKey):
        raise TypeError("decapsulate needs a Rasen v2 PrivateKey")
    s = sk.suite
    if (len(ciphertext) != ciphertext_len(s) or ciphertext[:4] != CT_MAGIC
            or ciphertext[4] != s.sid):
        raise DecapsulationError()
    ct, tag = ciphertext[5:-TAG_LEN], ciphertext[-TAG_LEN:]
    try:
        ss_xw = xwing.decapsulate(sk.seed, ct, s)
    except Exception:
        raise DecapsulationError() from None
    key, expected = derive(ss_xw, transcript(s.sid, context, sk.public_key().raw, ct))
    if not hmac.compare_digest(expected, tag):
        raise DecapsulationError()
    return key
