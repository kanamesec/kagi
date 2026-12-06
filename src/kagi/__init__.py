# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Kagi: Kaname's standards-only post-quantum hybrid library.

Every construction is published by the IETF or IRTF and checked against its
official test vectors. Kagi adds typed keys, stable suite IDs and
minimum-level negotiation on top; it defines no cryptography of its own.

  - :mod:`.kem`:    hybrid KEMs from draft-irtf-cfrg-concrete-hybrid-kems:
    MLKEM768-X25519 (X-Wing, NIST Level 3) and MLKEM1024-P384 (Level 5).
  - :mod:`.hpke`:   HPKE (RFC 9180) base mode over those KEMs, with the KEM
    IDs from draft-ietf-hpke-pq.
  - :mod:`.sign`:   RFC 10073 composite ML-DSA signatures
    (ML-DSA-65 + Ed25519, ML-DSA-87 + Ed448).
  - :mod:`.suites`: the suite registry and minimum-level negotiation.
  - :mod:`.dna`:    cosmetic A/C/G/T fingerprints (display only).

Pre-release: not audited, no side-channel evaluation.
"""

from . import dna, hpke, kem, sign, suites

__all__ = ["dna", "hpke", "kem", "sign", "suites"]
__version__ = "0.1.0a1"
