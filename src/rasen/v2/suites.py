# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Rasen v2 suite registry.

Suite IDs are part of the wire format. Never reuse an ID for a different
algorithm combination.

Standard suites are on by default. Experimental suites (Rasen-defined, not
published by any standards body) are only chosen when the caller passes
``allow_experimental=True``.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class KEMSuite:
    sid: int
    name: str
    mlkem: str
    ecdh: str
    nist_level: int
    standard: str | None  # None = experimental, Rasen-defined
    seed_len: int
    public_key_len: int  # raw pk_M || pk_X
    ciphertext_len: int  # raw ct_M || ct_X


@dataclass(frozen=True)
class SignatureSuite:
    sid: int
    name: str
    mldsa: str
    trad: str
    nist_level: int
    standard: str | None
    label: bytes
    prehash: str
    public_key_len: int  # raw mldsaPK || tradPK
    private_key_len: int  # raw mldsaSeed || tradSK
    signature_len: int  # raw mldsaSig || tradSig


KEM_SUITES: dict[int, KEMSuite] = {
    1: KEMSuite(1, "XWING-768", "ML-KEM-768", "X25519", 3,
                "draft-connolly-cfrg-xwing-kem", 32, 1216, 1120),
    2: KEMSuite(2, "XWING-1024-X448", "ML-KEM-1024", "X448", 5,
                None, 32, 1624, 1624),
}

SIGN_SUITES: dict[int, SignatureSuite] = {
    1: SignatureSuite(1, "MLDSA65-Ed25519-SHA512", "ML-DSA-65", "Ed25519", 3,
                      "RFC 10073", b"COMPSIG-MLDSA65-Ed25519-SHA512", "sha512",
                      1952 + 32, 32 + 32, 3309 + 64),
    2: SignatureSuite(2, "MLDSA87-Ed448-SHAKE256", "ML-DSA-87", "Ed448", 5,
                      "RFC 10073", b"COMPSIG-MLDSA87-Ed448-SHAKE256", "shake256-64",
                      2592 + 57, 32 + 57, 4627 + 114),
}


class UnknownSuite(ValueError):
    pass


def kem_suite(sid: int) -> KEMSuite:
    try:
        return KEM_SUITES[sid]
    except KeyError:
        raise UnknownSuite(f"unknown Rasen v2 KEM suite {sid}") from None


def sign_suite(sid: int) -> SignatureSuite:
    try:
        return SIGN_SUITES[sid]
    except KeyError:
        raise UnknownSuite(f"unknown Rasen v2 signature suite {sid}") from None


def _choose(registry, offered, minimum_level, allow_experimental):
    cands = [registry[i] for i in offered if i in registry]
    cands = [s for s in cands if s.nist_level >= minimum_level]
    if not allow_experimental:
        cands = [s for s in cands if s.standard is not None]
    if not cands:
        raise UnknownSuite("no acceptable Rasen v2 suite offered")
    # Highest level wins; ties go to a standard suite, then the lower ID.
    return max(cands, key=lambda s: (s.nist_level, s.standard is not None, -s.sid))


def choose_kem(offered: list[int], minimum_level: int = 3,
               allow_experimental: bool = False) -> KEMSuite:
    """Pick the strongest acceptable KEM suite from a peer's offer.

    Negotiation itself is not authenticated: bind the result into your
    protocol transcript (the Rasen v2 KEM already binds the suite ID).
    """
    return _choose(KEM_SUITES, offered, minimum_level, allow_experimental)


def choose_signature(offered: list[int], minimum_level: int = 3,
                     allow_experimental: bool = False) -> SignatureSuite:
    """Pick the strongest acceptable signature suite from a peer's offer."""
    return _choose(SIGN_SUITES, offered, minimum_level, allow_experimental)
