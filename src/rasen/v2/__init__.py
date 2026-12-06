# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Rasen v2 profiles: standard hybrids with stable suite IDs.

v2 replaces the v1 hand-rolled combiners with published constructions and
adds a NIST Level 5 option:

  - :mod:`.xwing`:  X-Wing KEM (draft-connolly-cfrg-xwing-kem), byte-exact
    and checked against the draft's official test vectors.
  - :mod:`.kem`:    Rasen v2 KEM. X-Wing plus Rasen's context binding and
    confirmation tag, in Rasen's typed, fixed-length wire format.
  - :mod:`.sign`:   RFC 10073 composite ML-DSA signatures
    (ML-DSA-65 + Ed25519, ML-DSA-87 + Ed448), checked against the LAMPS WG
    test vectors.
  - :mod:`.suites`: the suite registry and minimum-level negotiation.

v1 (:mod:`rasen.kem`, :mod:`rasen.sign`) is unchanged and does not parse v2
encodings, or the other way round.

Research code: no proof of the outer Rasen layer, no audit, no side-channel
evaluation.
"""

from . import kem, sign, suites, xwing

__all__ = ["kem", "sign", "suites", "xwing"]
