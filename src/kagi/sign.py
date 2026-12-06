# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Kagi signatures: RFC 10073 composite ML-DSA, byte-exact.

::

    M'        = "CompositeAlgorithmSignatures2025" || Label || u8(len(ctx)) || ctx || PH(M)
    mldsa_sig = ML-DSA.Sign(sk_mldsa, M', ctx=Label)      ; hedged
    trad_sig  = EdDSA.Sign(sk_trad, M')
    signature = mldsa_sig || trad_sig      (raw, as in RFC 10073)
    public    = mldsaPK || tradPK
    private   = mldsaSeed (32) || tradSK

=====  =========================  ===========  ======  =======  =======
Suite  Label                      PH           pk      sk       sig
=====  =========================  ===========  ======  =======  =======
1      COMPSIG-MLDSA65-Ed25519-   SHA-512      1984 B  64 B     3373 B
       SHA512
2      COMPSIG-MLDSA87-Ed448-     SHAKE256/64  2649 B  89 B     4741 B
       SHAKE256
=====  =========================  ===========  ======  =======  =======

``tests/vectors/composite_rfc10073.json`` holds the LAMPS WG vectors for both.

Kagi frames each raw value as ``magic || sid || raw`` with the magics
``R2SP`` (public key), ``R2SS`` (private key) and ``R2SG`` (signature), kept from the
Rasen v2 preview so existing encodings stay valid. :func:`verify` returns a
bool and never raises on a bad signature. ``ctx`` is at most 255 bytes.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass, field

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization as _ser
from cryptography.hazmat.primitives.asymmetric import ed448, ed25519, mldsa

from . import dna
from .suites import SignatureSuite, sign_suite

PREFIX = b"CompositeAlgorithmSignatures2025"
PK_MAGIC = b"R2SP"
SK_MAGIC = b"R2SS"
SIG_MAGIC = b"R2SG"

_RAW = (_ser.Encoding.Raw, _ser.PublicFormat.Raw)

# sid: (ML-DSA priv, ML-DSA pub, pk len, sig len, trad priv, trad pub, trad sk len)
_P = {
    1: (mldsa.MLDSA65PrivateKey, mldsa.MLDSA65PublicKey, 1952, 3309,
        ed25519.Ed25519PrivateKey, ed25519.Ed25519PublicKey, 32),
    2: (mldsa.MLDSA87PrivateKey, mldsa.MLDSA87PublicKey, 2592, 4627,
        ed448.Ed448PrivateKey, ed448.Ed448PublicKey, 57),
}


def _suite(s: SignatureSuite | int) -> SignatureSuite:
    return sign_suite(s) if isinstance(s, int) else s


def _prehash(s: SignatureSuite, message: bytes) -> bytes:
    if s.prehash == "sha512":
        return hashlib.sha512(message).digest()
    return hashlib.shake_256(message).digest(64)


def message_representative(s: SignatureSuite, message: bytes, ctx: bytes) -> bytes:
    if len(ctx) > 255:
        raise ValueError("composite context is at most 255 bytes")
    return PREFIX + s.label + bytes([len(ctx)]) + ctx + _prehash(s, message)


# --- raw RFC 10073 layer ----------------------------------------------------

def public_from_private_raw(sk: bytes, suite: SignatureSuite | int = 1) -> bytes:
    s = _suite(suite)
    if len(sk) != s.private_key_len:
        raise ValueError("bad composite private key length")
    MK, _, _, _, TK, _, _ = _P[s.sid]
    m = MK.from_seed_bytes(sk[:32]).public_key().public_bytes(*_RAW)
    t = TK.from_private_bytes(sk[32:]).public_key().public_bytes(*_RAW)
    return m + t


def sign_raw(sk: bytes, message: bytes, ctx: bytes = b"",
             suite: SignatureSuite | int = 1) -> bytes:
    s = _suite(suite)
    if len(sk) != s.private_key_len:
        raise ValueError("bad composite private key length")
    MK, _, _, _, TK, _, _ = _P[s.sid]
    mp = message_representative(s, message, ctx)
    msk, tsk = MK.from_seed_bytes(sk[:32]), TK.from_private_bytes(sk[32:])
    sig = msk.sign(mp, s.label) + tsk.sign(mp)
    # Verify before release: a signature corrupted by a fault is never
    # returned, which blocks fault attacks on deterministic EdDSA.
    pub = msk.public_key().public_bytes(*_RAW) + tsk.public_key().public_bytes(*_RAW)
    if not verify_raw(pub, message, sig, ctx, s):
        raise FaultDetected()
    return sig


class FaultDetected(RuntimeError):
    """A freshly made signature failed its own verification and was withheld.
    Treat this as a hardware fault or an attack in progress."""

    def __init__(self) -> None:
        super().__init__("fault detected: signature withheld")


def verify_raw(pk: bytes, message: bytes, sig: bytes, ctx: bytes = b"",
               suite: SignatureSuite | int = 1) -> bool:
    s = _suite(suite)
    _, MP, pkl, sigl, _, TP, _ = _P[s.sid]
    if len(pk) != s.public_key_len or len(sig) != s.signature_len or len(ctx) > 255:
        return False
    try:
        mpk, tpk = MP.from_public_bytes(pk[:pkl]), TP.from_public_bytes(pk[pkl:])
        mp = message_representative(s, message, ctx)
        mpk.verify(sig[:sigl], mp, s.label)
        tpk.verify(sig[sigl:], mp)
    except (InvalidSignature, ValueError):
        return False
    return True


# --- Kagi framing - ----------------------------------------------------------

def _decode(blob: bytes, magic: bytes) -> tuple[SignatureSuite, bytes]:
    if len(blob) < 5 or blob[:4] != magic:
        raise ValueError("bad Kagi signature encoding")
    return sign_suite(blob[4]), blob[5:]


@dataclass(frozen=True)
class PublicKey:
    suite: SignatureSuite
    raw: bytes

    def __post_init__(self) -> None:
        if len(self.raw) != self.suite.public_key_len:
            raise ValueError("bad Kagi signature public key length")
        _, MP, pkl, _, _, TP, _ = _P[self.suite.sid]
        MP.from_public_bytes(self.raw[:pkl])
        TP.from_public_bytes(self.raw[pkl:])

    def encoded(self) -> bytes:
        return PK_MAGIC + bytes([self.suite.sid]) + self.raw

    @classmethod
    def decode(cls, blob: bytes) -> "PublicKey":
        return cls(*_decode(blob, PK_MAGIC))

    def fingerprint(self, n_bytes: int = 8) -> str:
        return dna.fingerprint(self.encoded(), n_bytes)


@dataclass(frozen=True)
class PrivateKey:
    suite: SignatureSuite
    raw: bytes = field(repr=False)
    _pk: PublicKey = field(init=False, repr=False, compare=False)

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "_pk", PublicKey(self.suite, public_from_private_raw(self.raw, self.suite))
        )

    def public_key(self) -> PublicKey:
        return self._pk

    def encoded(self) -> bytes:
        return SK_MAGIC + bytes([self.suite.sid]) + self.raw

    @classmethod
    def decode(cls, blob: bytes) -> "PrivateKey":
        return cls(*_decode(blob, SK_MAGIC))

    def __repr__(self) -> str:
        return f"PrivateKey(suite={self.suite.name}, <secret>)"


def keygen(suite: SignatureSuite | int = 1) -> tuple[PublicKey, PrivateKey]:
    import os

    s = _suite(suite)
    sk = PrivateKey(s, os.urandom(32) + os.urandom(s.private_key_len - 32))
    return sk.public_key(), sk


def sign(sk: PrivateKey, message: bytes, ctx: bytes = b"") -> bytes:
    """Return ``"R2SG" || sid || mldsa_sig || trad_sig``."""
    if not isinstance(sk, PrivateKey):
        raise TypeError("sign needs a Kagi PrivateKey")
    return SIG_MAGIC + bytes([sk.suite.sid]) + sign_raw(sk.raw, message, ctx, sk.suite)


def verify(pk: PublicKey, message: bytes, signature: bytes, ctx: bytes = b"") -> bool:
    if not isinstance(pk, PublicKey):
        return False
    if len(signature) < 5 or signature[:4] != SIG_MAGIC or signature[4] != pk.suite.sid:
        return False
    return verify_raw(pk.raw, message, signature[5:], ctx, pk.suite)
