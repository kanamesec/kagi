# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Rasen: an experimental two-strand ("double helix") hybrid PQC suite.

Research code. Not for production until it has had public cryptanalysis and
an independent audit.

Modules:
  - kem:  Rasen-768 v1 hybrid KEM (ML-KEM-768 + X25519)
  - sign: Rasen-Sign v1 dual signature (ML-DSA-65 + Ed25519)
  - dna:  cosmetic A/C/G/T fingerprint rendering (not a security control)
  - kaz:  model of the KAZ-style construction from ePrint 2026/064
          (imported on demand; needs the ``kaz`` extra / sympy)
"""

from . import dna, kem, sign

__all__ = ["dna", "kem", "sign", "kaz"]
__version__ = "0.1.0a1"


def __getattr__(name: str):
    if name == "kaz":
        import importlib
        return importlib.import_module(".kaz", __name__)
    raise AttributeError(name)
