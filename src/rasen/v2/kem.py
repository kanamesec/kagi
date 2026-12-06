# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Standard hybrid KEMs (draft-irtf-cfrg-concrete-hybrid-kems, CG framework).

Both KEMs are the same construction with different parts::

    seed_full      = SHAKE256(seed, Nseed_PQ + Nseed_T)      seed: 32 B, the private key
    (seed_PQ, seed_T) = split(64, Nseed_T, seed_full)
    (dk_PQ, ek_PQ) = ML-KEM.KeyGen_internal(seed_PQ[0:32], seed_PQ[32:64])
    dk_T           = RandomScalar(seed_T);  ek_T = g^dk_T
    ek             = ek_PQ || ek_T
    ct             = ct_PQ || ct_T          ct_T = g^eph
    ss             = SHA3-256(ss_PQ || ss_T || ct_T || ek_T || Label)

====================  ======  ===========  =====  ======  ======
KEM                   HPKE    Group        Level  ek      ct
====================  ======  ===========  =====  ======  ======
MLKEM768-X25519       0x647a  X25519       3      1216 B  1120 B
(X-Wing)
MLKEM1024-P384        0x0051  P-384        5      1665 B  1665 B
====================  ======  ===========  =====  ======  ======

X-Wing's Label is ``5c2e2f2f5e5c`` and its RandomScalar is the identity. For
P-384, RandomScalar reads the 48-byte seed big-endian and rejects 0 and
values >= n (probability < 2^-192), points are uncompressed SEC1 (97 B) and
``ss_T`` is the 48-byte x-coordinate.

One deliberate difference from the drafts: an all-zero X25519 output (a
low-order point from a malicious peer) is rejected. Honest inputs never
produce it.

Rasen's typed keys (:class:`PublicKey`, :class:`PrivateKey`) wrap the raw
values as ``"R2PK" / "R2SK" || u16(kem_id) || raw`` so a key can never be
used with the wrong KEM or in the wrong role.
"""

from __future__ import annotations

import hashlib
import os
from dataclasses import dataclass, field

from cryptography.hazmat.primitives import serialization as _ser
from cryptography.hazmat.primitives.asymmetric import ec, mlkem, x25519

from .. import dna
from .suites import MLKEM1024_P384, XWING, KEMSuite, kem_suite

PK_MAGIC = b"R2PK"
SK_MAGIC = b"R2SK"

_P384_N = int(
    "ffffffffffffffffffffffffffffffffffffffffffffffffc7634d81f4372ddf"
    "581a0db248b0a77aecec196accc52973", 16)
_RAW = (_ser.Encoding.Raw, _ser.PublicFormat.Raw)
_SEC1 = (_ser.Encoding.X962, _ser.PublicFormat.UncompressedPoint)


class KEMError(ValueError):
    """Malformed input or an invalid/low-order traditional element."""


def _s(suite: KEMSuite | int) -> KEMSuite:
    return kem_suite(suite) if isinstance(suite, int) else suite


# --- traditional groups -----------------------------------------------------

class _X25519:
    nseed, nelem = 32, 32

    @staticmethod
    def scalar(seed):
        return x25519.X25519PrivateKey.from_private_bytes(seed)

    @staticmethod
    def generate():
        return x25519.X25519PrivateKey.generate()

    @staticmethod
    def element(sk):
        return sk.public_key().public_bytes(*_RAW)

    @staticmethod
    def dh(sk, elem):
        try:
            return sk.exchange(x25519.X25519PublicKey.from_public_bytes(elem))
        except ValueError as exc:  # all-zero output
            raise KEMError("low-order X25519 element") from exc


class _P384:
    nseed, nelem = 48, 97

    @staticmethod
    def scalar(seed):
        k = int.from_bytes(seed, "big")
        if k == 0 or k >= _P384_N:
            raise KEMError("P-384 rejection sampling failed")
        return ec.derive_private_key(k, ec.SECP384R1())

    @staticmethod
    def generate():
        return ec.generate_private_key(ec.SECP384R1())

    @staticmethod
    def element(sk):
        return sk.public_key().public_bytes(*_SEC1)

    @staticmethod
    def dh(sk, elem):
        if len(elem) != 97 or elem[0] != 4:
            raise KEMError("bad P-384 element")
        try:
            pub = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), elem)
            return sk.exchange(ec.ECDH(), pub)
        except ValueError as exc:
            raise KEMError("bad P-384 element") from exc


_PARTS = {
    XWING: (mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey, 1184, 1088, _X25519),
    MLKEM1024_P384: (mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey, 1568, 1568, _P384),
}


def _expand(s: KEMSuite, seed: bytes):
    if len(seed) != s.seed_len:
        raise KEMError("bad hybrid KEM seed length")
    MK, _, _, _, G = _PARTS[s.kem_id]
    full = hashlib.shake_256(seed).digest(64 + G.nseed)
    dk_pq = MK.from_seed_bytes(full[:64])
    dk_t = G.scalar(full[64:])
    ek = dk_pq.public_key().public_bytes(*_RAW) + G.element(dk_t)
    return dk_pq, dk_t, ek


def combiner(s: KEMSuite, ss_pq: bytes, ss_t: bytes, ct_t: bytes, ek_t: bytes) -> bytes:
    return hashlib.sha3_256(ss_pq + ss_t + ct_t + ek_t + s.label).digest()


# --- raw API (interop) --------------------------------------------------------

def public_key_from_seed(seed: bytes, suite: KEMSuite | int = XWING) -> bytes:
    return _expand(_s(suite), seed)[2]


def encapsulate_raw(ek: bytes, suite: KEMSuite | int = XWING) -> tuple[bytes, bytes]:
    """Return ``(shared_secret, ciphertext)`` for a raw encapsulation key."""
    s = _s(suite)
    _, MP, npk, _, G = _PARTS[s.kem_id]
    if len(ek) != s.public_key_len:
        raise KEMError("bad hybrid KEM public key length")
    try:
        ek_pq = MP.from_public_bytes(ek[:npk])
    except ValueError as exc:
        raise KEMError("bad ML-KEM public key") from exc
    ek_t = ek[npk:]
    eph = G.generate()
    ct_t = G.element(eph)
    ss_t = G.dh(eph, ek_t)
    ss_pq, ct_pq = ek_pq.encapsulate()
    return combiner(s, ss_pq, ss_t, ct_t, ek_t), ct_pq + ct_t


def decapsulate_raw(seed: bytes, ct: bytes, suite: KEMSuite | int = XWING) -> bytes:
    s = _s(suite)
    _, _, npk, nct, G = _PARTS[s.kem_id]
    if len(ct) != s.ciphertext_len:
        raise KEMError("bad hybrid KEM ciphertext length")
    dk_pq, dk_t, ek = _expand(s, seed)
    ct_t = ct[nct:]
    ss_t = G.dh(dk_t, ct_t)
    ss_pq = dk_pq.decapsulate(ct[:nct])
    return combiner(s, ss_pq, ss_t, ct_t, ek[npk:])


# --- typed keys ---------------------------------------------------------------

def _frame(magic: bytes, s: KEMSuite, raw: bytes) -> bytes:
    return magic + s.kem_id.to_bytes(2, "big") + raw


def _unframe(blob: bytes, magic: bytes) -> tuple[KEMSuite, bytes]:
    if len(blob) < 6 or blob[:4] != magic:
        raise ValueError("bad Rasen v2 KEM key encoding")
    return kem_suite(int.from_bytes(blob[4:6], "big")), blob[6:]


@dataclass(frozen=True)
class PublicKey:
    """Encapsulation key. Safe to share."""

    suite: KEMSuite
    raw: bytes

    def __post_init__(self) -> None:
        s = self.suite
        if len(self.raw) != s.public_key_len:
            raise ValueError("bad Rasen v2 KEM public key length")
        _, MP, npk, _, G = _PARTS[s.kem_id]
        MP.from_public_bytes(self.raw[:npk])
        if G is _P384:
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP384R1(), self.raw[npk:])

    def encoded(self) -> bytes:
        return _frame(PK_MAGIC, self.suite, self.raw)

    @classmethod
    def decode(cls, blob: bytes) -> "PublicKey":
        return cls(*_unframe(blob, PK_MAGIC))

    def fingerprint(self, n_bytes: int = 8) -> str:
        return dna.fingerprint(self.encoded(), n_bytes)


@dataclass(frozen=True)
class PrivateKey:
    """Decapsulation key: the 32-byte seed. ``repr`` never shows it."""

    suite: KEMSuite
    seed: bytes = field(repr=False)
    _pk: PublicKey = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(self, "_pk", PublicKey(self.suite, public_key_from_seed(self.seed, self.suite)))

    def public_key(self) -> PublicKey:
        return self._pk

    def encoded(self) -> bytes:
        return _frame(SK_MAGIC, self.suite, self.seed)

    @classmethod
    def decode(cls, blob: bytes) -> "PrivateKey":
        return cls(*_unframe(blob, SK_MAGIC))

    def __repr__(self) -> str:
        return f"PrivateKey(suite={self.suite.name}, <secret>)"


def keygen(suite: KEMSuite | int = XWING) -> tuple[PublicKey, PrivateKey]:
    s = _s(suite)
    while True:  # P-384 rejection sampling fails with probability < 2^-192
        try:
            sk = PrivateKey(s, os.urandom(s.seed_len))
            return sk.public_key(), sk
        except KEMError:  # pragma: no cover
            continue
