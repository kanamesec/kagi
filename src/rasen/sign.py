# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Rasen-Sign v1: an experimental two-strand dual signature.

Strands: ML-DSA-65 (post-quantum) and Ed25519 (classical). Both sign the same
domain-separated message and both must verify. Against a quantum attacker the
security is that of ML-DSA-65 alone; Ed25519 is a hedge in case ML-DSA or its
implementation breaks before large quantum computers exist.

Exact encoding (``lp`` = 4-byte big-endian length prefix; the labels are
**not** length-prefixed)::

    pk_hash = SHA3-256("RASEN-SIGN/v1/pk" || lp(pk_mldsa) || lp(pk_ed25519))
    M       = "RASEN-SIGN/v1/msg" || lp(pk_hash) || lp(context) || message
    sig     = "RSG1" || u16(32) || pk_hash || u32(3309) || ML-DSA-65.Sign(M)
                     || u16(64) || Ed25519.Sign(M)

ML-DSA is called with an empty context string (FIPS 204 default).

Research code: no proof, no audit, no side-channel evaluation.
"""

from __future__ import annotations

import hashlib
import hmac
from dataclasses import dataclass, field

from . import dna
from .backend import (
    ED25519_PK,
    ED25519_SIG,
    MLDSA65_PK,
    MLDSA65_SEED,
    MLDSA65_SIG,
    ed25519,
    mldsa,
)
from cryptography.exceptions import InvalidSignature

VERSION = b"RSG1"
PK_MAGIC = b"RSP1"
SK_MAGIC = b"RSS1"
DOMAIN = b"RASEN-SIGN/v1"
PUBLIC_KEY_LEN = len(PK_MAGIC) + MLDSA65_PK + ED25519_PK
PRIVATE_KEY_LEN = len(SK_MAGIC) + MLDSA65_SEED + 32
SIGNATURE_LEN = 4 + 2 + 32 + 4 + MLDSA65_SIG + 2 + ED25519_SIG


def _lp(data: bytes) -> bytes:
    return len(data).to_bytes(4, "big") + data


def pk_hash(mldsa_raw: bytes, ed_raw: bytes) -> bytes:
    h = hashlib.sha3_256()
    h.update(DOMAIN + b"/pk")
    h.update(_lp(mldsa_raw))
    h.update(_lp(ed_raw))
    return h.digest()


def signed_message(pk_hash_: bytes, context: bytes, message: bytes) -> bytes:
    return DOMAIN + b"/msg" + _lp(pk_hash_) + _lp(context) + message


# ---------------------------------------------------------------------------
# Keys
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RasenPublicKey:
    """Public key: raw bytes only. Safe to share, log or serialize."""

    mldsa: bytes
    ed25519: bytes

    def __post_init__(self) -> None:
        if len(self.mldsa) != MLDSA65_PK or len(self.ed25519) != ED25519_PK:
            raise ValueError("bad Rasen-Sign public key length")
        mldsa.MLDSA65PublicKey.from_public_bytes(self.mldsa)
        ed25519.Ed25519PublicKey.from_public_bytes(self.ed25519)

    def key_hash(self) -> bytes:
        return pk_hash(self.mldsa, self.ed25519)

    def encoded(self) -> bytes:
        return PK_MAGIC + self.mldsa + self.ed25519

    @classmethod
    def decode(cls, blob: bytes) -> "RasenPublicKey":
        if len(blob) != PUBLIC_KEY_LEN or blob[:4] != PK_MAGIC:
            raise ValueError("bad Rasen-Sign public key")
        return cls(blob[4:4 + MLDSA65_PK], blob[4 + MLDSA65_PK:])


@dataclass(frozen=True, repr=False)
class RasenPrivateKey:
    """Private signing key. Never send this to anyone; use :meth:`public_key`."""

    _mldsa: mldsa.MLDSA65PrivateKey = field(compare=False)
    _ed25519: ed25519.Ed25519PrivateKey = field(compare=False)

    def __repr__(self) -> str:
        return "RasenPrivateKey(<secret>)"

    def public_key(self) -> RasenPublicKey:
        return RasenPublicKey(
            self._mldsa.public_key().public_bytes_raw(),
            self._ed25519.public_key().public_bytes_raw(),
        )

    def encoded(self) -> bytes:
        """Secret seed encoding. Store it like any other private key."""
        return SK_MAGIC + self._mldsa.private_bytes_raw() + self._ed25519.private_bytes_raw()

    @classmethod
    def decode(cls, blob: bytes) -> "RasenPrivateKey":
        if len(blob) != PRIVATE_KEY_LEN or blob[:4] != SK_MAGIC:
            raise ValueError("bad Rasen-Sign private key")
        return cls(
            mldsa.MLDSA65PrivateKey.from_seed_bytes(blob[4:4 + MLDSA65_SEED]),
            ed25519.Ed25519PrivateKey.from_private_bytes(blob[4 + MLDSA65_SEED:]),
        )


# ---------------------------------------------------------------------------
# Signature
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class RasenSignature:
    pk_hash: bytes
    mldsa_sig: bytes
    ed25519_sig: bytes

    def encoded(self) -> bytes:
        return (
            VERSION
            + len(self.pk_hash).to_bytes(2, "big") + self.pk_hash
            + len(self.mldsa_sig).to_bytes(4, "big") + self.mldsa_sig
            + len(self.ed25519_sig).to_bytes(2, "big") + self.ed25519_sig
        )

    @classmethod
    def decode(cls, blob: bytes) -> "RasenSignature":
        if len(blob) != SIGNATURE_LEN or blob[:4] != VERSION:
            raise ValueError("bad Rasen signature")
        off = 4
        n = int.from_bytes(blob[off:off + 2], "big"); off += 2
        if n != 32:
            raise ValueError("bad Rasen signature")
        ph = blob[off:off + n]; off += n
        n = int.from_bytes(blob[off:off + 4], "big"); off += 4
        if n != MLDSA65_SIG:
            raise ValueError("bad Rasen signature")
        ms = blob[off:off + n]; off += n
        n = int.from_bytes(blob[off:off + 2], "big"); off += 2
        if n != ED25519_SIG or off + n != len(blob):
            raise ValueError("bad Rasen signature")
        return cls(ph, ms, blob[off:])


@dataclass(frozen=True)
class SignatureResult:
    signature: RasenSignature
    fingerprint: str


def keygen() -> tuple[RasenPublicKey, RasenPrivateKey]:
    sk = RasenPrivateKey(mldsa.MLDSA65PrivateKey.generate(),
                         ed25519.Ed25519PrivateKey.generate())
    return sk.public_key(), sk


def sign(sk: RasenPrivateKey, message: bytes, context: bytes = b"") -> SignatureResult:
    if not isinstance(sk, RasenPrivateKey):
        raise TypeError("sign() needs a RasenPrivateKey")
    ph = sk.public_key().key_hash()
    m = signed_message(ph, context, message)
    sig = RasenSignature(ph, sk._mldsa.sign(m), sk._ed25519.sign(m))
    return SignatureResult(sig, dna.fingerprint(sig.encoded(), n_bytes=8))


def verify(pk: RasenPublicKey, message: bytes, sig: RasenSignature | bytes,
           context: bytes = b"") -> bool:
    """Return True only if both signatures verify. Never raises on bad input."""
    if not isinstance(pk, RasenPublicKey):
        raise TypeError("verify() needs a RasenPublicKey")
    try:
        if isinstance(sig, (bytes, bytearray)):
            sig = RasenSignature.decode(bytes(sig))
        expected = pk.key_hash()
        if len(sig.pk_hash) != 32 or not hmac.compare_digest(expected, sig.pk_hash):
            return False
        if len(sig.mldsa_sig) != MLDSA65_SIG or len(sig.ed25519_sig) != ED25519_SIG:
            return False
        m = signed_message(expected, context, message)
        mldsa.MLDSA65PublicKey.from_public_bytes(pk.mldsa).verify(sig.mldsa_sig, m)
        ed25519.Ed25519PublicKey.from_public_bytes(pk.ed25519).verify(sig.ed25519_sig, m)
        return True
    except (InvalidSignature, ValueError):
        return False
