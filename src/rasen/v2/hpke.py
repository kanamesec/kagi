# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""HPKE (RFC 9180) base mode over the Rasen v2 hybrid KEMs.

This replaces both the v1-style "Rasen layer" and HELIX's custom AES-GCM
envelope with the IETF standard:

  - application context goes in ``info`` (bound into every key),
  - message encryption is HPKE's AEAD (fails closed on any tampering),
  - a context-bound shared key for your own protocol comes from the
    exporter (:func:`send_export` / :func:`receive_export`), which is the
    standard replacement for a "KEM with context and confirmation".

KEM IDs come from draft-ietf-hpke-pq. KDFs: HKDF-SHA256 (1), HKDF-SHA384 (2).
AEADs: AES-128-GCM (1), AES-256-GCM (2), ChaCha20-Poly1305 (3), export-only
(0xFFFF). Checked against the draft's official vectors
(``tests/vectors/hpke_pq.json``).

Every failure to open raises the same :class:`OpenError`.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

from . import kem
from .suites import (
    AES_128_GCM,
    AES_256_GCM,
    CHACHA20_POLY1305,
    EXPORT_ONLY,
    HKDF_SHA256,
    HKDF_SHA384,
    HPKE_LEVEL3,
    HPKESuite,
)

MODE_BASE = 0x00
_KDF = {HKDF_SHA256: hashlib.sha256, HKDF_SHA384: hashlib.sha384}
_AEAD = {  # id: (class, Nk, Nn)
    AES_128_GCM: (AESGCM, 16, 12),
    AES_256_GCM: (AESGCM, 32, 12),
    CHACHA20_POLY1305: (ChaCha20Poly1305, 32, 12),
}


class OpenError(Exception):
    """Every HPKE receive-side failure, with no further detail."""

    def __init__(self) -> None:
        super().__init__("HPKE open failed")


def _i2osp(n: int, w: int) -> bytes:
    return n.to_bytes(w, "big")


def suite_id(s: HPKESuite) -> bytes:
    return b"HPKE" + _i2osp(s.kem_id, 2) + _i2osp(s.kdf_id, 2) + _i2osp(s.aead_id, 2)


def _check(s: HPKESuite) -> None:
    s.kem  # raises UnknownSuite
    if s.kdf_id not in _KDF or (s.aead_id not in _AEAD and s.aead_id != EXPORT_ONLY):
        raise ValueError("unsupported HPKE suite")


def _extract(h, salt: bytes, ikm: bytes) -> bytes:
    return hmac.new(salt or bytes(h().digest_size), ikm, h).digest()


def _expand(h, prk: bytes, info: bytes, n: int) -> bytes:
    out, t, i = b"", b"", 1
    while len(out) < n:
        t = hmac.new(prk, t + info + bytes([i]), h).digest()
        out += t
        i += 1
    return out[:n]


def _lextract(s, salt, label, ikm):
    return _extract(_KDF[s.kdf_id], salt, b"HPKE-v1" + suite_id(s) + label + ikm)


def _lexpand(s, prk, label, info, n):
    return _expand(_KDF[s.kdf_id], prk, _i2osp(n, 2) + b"HPKE-v1" + suite_id(s) + label + info, n)


@dataclass
class Context:
    """An HPKE context. Sequence numbers advance on each seal/open."""

    suite: HPKESuite
    key: bytes = field(repr=False)
    base_nonce: bytes = field(repr=False)
    exporter_secret: bytes = field(repr=False)
    seq: int = 0

    def _nonce(self) -> bytes:
        n = len(self.base_nonce)
        if self.seq >= 1 << (8 * n) - 1:
            raise OverflowError("HPKE message limit reached")
        return bytes(a ^ b for a, b in zip(self.base_nonce, _i2osp(self.seq, n)))

    def _aead(self):
        if self.suite.aead_id == EXPORT_ONLY:
            raise ValueError("export-only HPKE suite cannot encrypt")
        return _AEAD[self.suite.aead_id][0](self.key)

    def seal(self, plaintext: bytes, aad: bytes = b"") -> bytes:
        ct = self._aead().encrypt(self._nonce(), plaintext, aad)
        self.seq += 1
        return ct

    def open(self, ciphertext: bytes, aad: bytes = b"") -> bytes:
        try:
            pt = self._aead().decrypt(self._nonce(), ciphertext, aad)
        except (InvalidTag, ValueError):
            raise OpenError() from None
        self.seq += 1
        return pt

    def export(self, exporter_context: bytes, length: int) -> bytes:
        return _lexpand(self.suite, self.exporter_secret, b"sec", exporter_context, length)


def key_schedule(s: HPKESuite, shared_secret: bytes, info: bytes) -> Context:
    _check(s)
    psk_id_hash = _lextract(s, b"", b"psk_id_hash", b"")
    info_hash = _lextract(s, b"", b"info_hash", info)
    ksc = bytes([MODE_BASE]) + psk_id_hash + info_hash
    secret = _lextract(s, shared_secret, b"secret", b"")
    nh = _KDF[s.kdf_id]().digest_size
    if s.aead_id == EXPORT_ONLY:
        key = nonce = b""
    else:
        _, nk, nn = _AEAD[s.aead_id]
        key = _lexpand(s, secret, b"key", ksc, nk)
        nonce = _lexpand(s, secret, b"base_nonce", ksc, nn)
    return Context(s, key, nonce, _lexpand(s, secret, b"exp", ksc, nh))


def _suite_for(key, suite: HPKESuite | None) -> HPKESuite:
    s = suite or HPKESuite(key.suite.kem_id, HPKE_LEVEL3.kdf_id, HPKE_LEVEL3.aead_id)
    if s.kem_id != key.suite.kem_id:
        raise ValueError("HPKE suite does not match the key's KEM")
    return s


def setup_sender(pk: kem.PublicKey, info: bytes = b"",
                 suite: HPKESuite | None = None) -> tuple[bytes, Context]:
    """Return ``(enc, context)``. Send ``enc`` to the receiver."""
    if not isinstance(pk, kem.PublicKey):
        raise TypeError("setup_sender needs a Rasen v2 kem.PublicKey")
    s = _suite_for(pk, suite)
    ss, enc = kem.encapsulate_raw(pk.raw, pk.suite)
    return enc, key_schedule(s, ss, info)


def setup_receiver(sk: kem.PrivateKey, enc: bytes, info: bytes = b"",
                   suite: HPKESuite | None = None) -> Context:
    if not isinstance(sk, kem.PrivateKey):
        raise TypeError("setup_receiver needs a Rasen v2 kem.PrivateKey")
    s = _suite_for(sk, suite)
    try:
        ss = kem.decapsulate_raw(sk.seed, enc, sk.suite)
    except Exception:
        raise OpenError() from None
    return key_schedule(s, ss, info)


def seal(pk: kem.PublicKey, plaintext: bytes, info: bytes = b"", aad: bytes = b"",
         suite: HPKESuite | None = None) -> tuple[bytes, bytes]:
    """Single-shot encryption. Returns ``(enc, ciphertext)``."""
    enc, ctx = setup_sender(pk, info, suite)
    return enc, ctx.seal(plaintext, aad)


def open(sk: kem.PrivateKey, enc: bytes, ciphertext: bytes, info: bytes = b"",  # noqa: A001
         aad: bytes = b"", suite: HPKESuite | None = None) -> bytes:
    return setup_receiver(sk, enc, info, suite).open(ciphertext, aad)


def send_export(pk: kem.PublicKey, info: bytes, exporter_context: bytes, length: int = 32,
                suite: HPKESuite | None = None) -> tuple[bytes, bytes]:
    """A context-bound shared key: returns ``(enc, key)``."""
    enc, ctx = setup_sender(pk, info, suite)
    return enc, ctx.export(exporter_context, length)


def receive_export(sk: kem.PrivateKey, enc: bytes, info: bytes, exporter_context: bytes,
                   length: int = 32, suite: HPKESuite | None = None) -> bytes:
    return setup_receiver(sk, enc, info, suite).export(exporter_context, length)
