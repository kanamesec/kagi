# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""In-process primitive backend.

Rasen does not implement any primitive itself. ML-KEM-768, ML-DSA-65, X25519
and Ed25519 come from `pyca/cryptography`, which calls OpenSSL in-process.
Keys stay in memory: nothing is written to disk and no subprocess is spawned.

This is still research code. Python cannot guarantee that secrets are wiped
from memory, and constant-time behaviour is only what OpenSSL provides.
"""

from __future__ import annotations

import cryptography
from cryptography.exceptions import UnsupportedAlgorithm
from cryptography.hazmat.backends.openssl.backend import backend as _ossl

try:  # pyca/cryptography with ML-KEM / ML-DSA support
    from cryptography.hazmat.primitives.asymmetric import mldsa, mlkem
except ImportError as exc:  # pragma: no cover - depends on installed version
    raise ImportError(
        "Rasen needs a pyca/cryptography build with ML-KEM and ML-DSA "
        "(tested with cryptography 50 on OpenSSL 3.5+)."
    ) from exc

from cryptography.hazmat.primitives.asymmetric import ed25519, x25519

__all__ = ["mlkem", "mldsa", "x25519", "ed25519", "version", "UnsupportedAlgorithm"]

MLKEM768_PK = 1184
MLKEM768_CT = 1088
MLKEM768_SEED = 64
MLDSA65_PK = 1952
MLDSA65_SIG = 3309
MLDSA65_SEED = 32
X25519_LEN = 32
ED25519_PK = 32
ED25519_SIG = 64


def version() -> str:
    return f"cryptography {cryptography.__version__}, {_ossl.openssl_version_text()}"
