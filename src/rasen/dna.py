# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""DNA-style encoding used for human-readable transcript fingerprints.

This is *not* a cryptographic primitive.  It is a 2-bit alphabet plus a
codon-based display format, so two parties can compare a short, memorable
"genetic" fingerprint of a handshake transcript.  Security still comes from
SHA3-256 and the constant-time comparison of the underlying digest.

Mapping: 00=A, 01=C, 10=G, 11=T.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass

_BASES = "ACGT"
_TO_BITS = {c: i for i, c in enumerate(_BASES)}


def encode(data: bytes) -> str:
    out: list[str] = []
    for byte in data:
        out.append(_BASES[(byte >> 6) & 3])
        out.append(_BASES[(byte >> 4) & 3])
        out.append(_BASES[(byte >> 2) & 3])
        out.append(_BASES[byte & 3])
    return "".join(out)


def decode(dna: str) -> bytes:
    s = dna.upper().replace("-", "").replace(" ", "")
    if len(s) % 4:
        raise ValueError("DNA length must be a multiple of 4 bases")
    out = bytearray()
    for i in range(0, len(s), 4):
        v = 0
        for c in s[i:i + 4]:
            if c not in _TO_BITS:
                raise ValueError(f"invalid base: {c!r}")
            v = (v << 2) | _TO_BITS[c]
        out.append(v)
    return bytes(out)


def codons(data: bytes, *, per_line: int = 8) -> str:
    dna = encode(data)
    groups = [dna[i:i + 3] for i in range(0, len(dna), 3)]
    lines = ["-".join(groups[i:i + per_line]) for i in range(0, len(groups), per_line)]
    return "\n".join(lines)


def fingerprint(data: bytes, *, n_bytes: int = 8) -> str:
    """A short DNA rendering of SHA3-256(data), for display only."""
    digest = hashlib.sha3_256(data).digest()[:n_bytes]
    return codons(digest, per_line=4)


@dataclass(frozen=True)
class DNAStats:
    length: int
    gc_content: float
    codon_count: int
    unique_codons: int


def stats(dna: str) -> DNAStats:
    s = dna.upper().replace("-", "").replace(" ", "")
    if not set(s) <= set(_BASES):
        raise ValueError("invalid DNA alphabet")
    gc = sum(c in "GC" for c in s) / len(s) if s else 0.0
    cs = [s[i:i + 3] for i in range(0, len(s) - 2, 3)]
    return DNAStats(len(s), gc, len(cs), len(set(cs)))
