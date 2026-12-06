# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Rasen v2 suite registry.

Rasen v2 does not invent identifiers. KEMs use their IANA HPKE KEM IDs
(draft-ietf-hpke-pq), HPKE suites are ``(kem_id, kdf_id, aead_id)`` triples as
in RFC 9180, and composite signatures carry their RFC 10073 OIDs. Every suite
here is published by the IETF/IRTF; there are no Rasen-defined suites.
"""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class KEMSuite:
    kem_id: int
    name: str
    mlkem: str
    group: str
    nist_level: int
    label: bytes
    seed_len: int  # Nseed = Ndk
    public_key_len: int  # Nek
    ciphertext_len: int  # Nct
    reference: str


@dataclass(frozen=True)
class SignatureSuite:
    sid: int
    name: str
    oid: str
    mldsa: str
    trad: str
    nist_level: int
    label: bytes
    prehash: str
    public_key_len: int  # raw mldsaPK || tradPK
    private_key_len: int  # raw mldsaSeed || tradSK
    signature_len: int  # raw mldsaSig || tradSig


XWING = 0x647A
MLKEM1024_P384 = 0x0051

KEM_SUITES: dict[int, KEMSuite] = {
    XWING: KEMSuite(XWING, "MLKEM768-X25519 (X-Wing)", "ML-KEM-768", "X25519", 3,
                    bytes.fromhex("5c2e2f2f5e5c"), 32, 1216, 1120,
                    "draft-connolly-cfrg-xwing-kem, draft-irtf-cfrg-concrete-hybrid-kems"),
    MLKEM1024_P384: KEMSuite(MLKEM1024_P384, "MLKEM1024-P384", "ML-KEM-1024", "P-384", 5,
                             b"MLKEM1024-P384", 32, 1665, 1665,
                             "draft-irtf-cfrg-concrete-hybrid-kems"),
}

# HPKE KDF and AEAD IDs (RFC 9180).
HKDF_SHA256, HKDF_SHA384 = 0x0001, 0x0002
AES_128_GCM, AES_256_GCM, CHACHA20_POLY1305, EXPORT_ONLY = 0x0001, 0x0002, 0x0003, 0xFFFF


@dataclass(frozen=True)
class HPKESuite:
    kem_id: int
    kdf_id: int
    aead_id: int

    @property
    def kem(self) -> KEMSuite:
        return kem_suite(self.kem_id)

    @property
    def nist_level(self) -> int:
        return self.kem.nist_level


#: Recommended HPKE suites, strongest last. Each matches an official
#: draft-ietf-hpke-pq test vector.
HPKE_LEVEL3 = HPKESuite(XWING, HKDF_SHA256, CHACHA20_POLY1305)
HPKE_LEVEL5 = HPKESuite(MLKEM1024_P384, HKDF_SHA384, AES_256_GCM)

SIGN_SUITES: dict[int, SignatureSuite] = {
    1: SignatureSuite(1, "MLDSA65-Ed25519-SHA512", "1.3.6.1.5.5.7.6.48", "ML-DSA-65",
                      "Ed25519", 3, b"COMPSIG-MLDSA65-Ed25519-SHA512", "sha512",
                      1952 + 32, 32 + 32, 3309 + 64),
    2: SignatureSuite(2, "MLDSA87-Ed448-SHAKE256", "1.3.6.1.5.5.7.6.51", "ML-DSA-87",
                      "Ed448", 5, b"COMPSIG-MLDSA87-Ed448-SHAKE256", "shake256-64",
                      2592 + 57, 32 + 57, 4627 + 114),
}


class UnknownSuite(ValueError):
    pass


def kem_suite(kem_id: int) -> KEMSuite:
    try:
        return KEM_SUITES[kem_id]
    except KeyError:
        raise UnknownSuite(f"unsupported KEM id 0x{kem_id:04x}") from None


def sign_suite(sid: int) -> SignatureSuite:
    try:
        return SIGN_SUITES[sid]
    except KeyError:
        raise UnknownSuite(f"unknown Rasen v2 signature suite {sid}") from None


def _best(cands, minimum_level):
    cands = [s for s in cands if s.nist_level >= minimum_level]
    if not cands:
        raise UnknownSuite("no acceptable suite offered")
    return max(cands, key=lambda s: s.nist_level)


def choose_kem(offered: list[int], minimum_level: int = 3) -> KEMSuite:
    """Pick the strongest supported KEM from a peer's list of HPKE KEM IDs.

    Negotiation is not authenticated by itself: bind the result into your
    protocol transcript (HPKE ``info`` does this if you put it there).
    """
    return _best([KEM_SUITES[i] for i in offered if i in KEM_SUITES], minimum_level)


def choose_signature(offered: list[int], minimum_level: int = 3) -> SignatureSuite:
    """Pick the strongest supported composite signature from a peer's offer."""
    return _best([SIGN_SUITES[i] for i in offered if i in SIGN_SUITES], minimum_level)
