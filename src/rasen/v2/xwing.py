# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""X-Wing hybrid KEM, byte-exact with draft-connolly-cfrg-xwing-kem.

Suite 1, ``XWING-768`` (ML-KEM-768 + X25519), is the draft's construction::

    expanded       = SHAKE256(seed, 96 bytes)
    (pk_M, sk_M)   = ML-KEM-768.KeyGen_internal(expanded[0:32], expanded[32:64])
    sk_X           = expanded[64:96];  pk_X = X25519(sk_X, 9)
    pk             = pk_M || pk_X                                  1216 B
    ct             = ct_M || ct_X                                  1120 B
    ss             = SHA3-256(ss_M || ss_X || ct_X || pk_X || XWingLabel)

with ``XWingLabel = 5c2e2f2f5e5c`` (ASCII ``\\./`` ``/^\\``). The private key
is the 32-byte seed. ``tests/vectors/xwing_draft.json`` holds the draft's
official vectors.

Suite 2, ``XWING-1024-X448`` (ML-KEM-1024 + X448), is **experimental and
Rasen-defined**. It has the same shape with SHAKE256 expanded to 120 bytes,
a 56-byte X448 scalar and the label ``RASEN-XWING-1024-X448/v2``. No
standards body has published it and nobody has analysed it.

One deliberate difference from the draft: an all-zero X25519/X448 output
(a low-order point from a malicious peer) is rejected rather than hashed.
Honest inputs never produce it.
"""

from __future__ import annotations

import hashlib

from cryptography.hazmat.primitives import serialization as _ser
from cryptography.hazmat.primitives.asymmetric import mlkem, x448, x25519

from .suites import KEMSuite, kem_suite

XWING_LABEL = bytes.fromhex("5c2e2f2f5e5c")
X448_LABEL = b"RASEN-XWING-1024-X448/v2"

_RAW = (_ser.Encoding.Raw, _ser.PublicFormat.Raw)

# per suite: (ML-KEM class, pk_M len, ct_M len, X class, X public class, X len, label)
_P = {
    1: (mlkem.MLKEM768PrivateKey, mlkem.MLKEM768PublicKey, 1184, 1088,
        x25519.X25519PrivateKey, x25519.X25519PublicKey, 32, XWING_LABEL),
    2: (mlkem.MLKEM1024PrivateKey, mlkem.MLKEM1024PublicKey, 1568, 1568,
        x448.X448PrivateKey, x448.X448PublicKey, 56, X448_LABEL),
}


class XWingError(ValueError):
    """Malformed input or a rejected low-order X25519/X448 point."""


def _params(suite: KEMSuite | int):
    s = kem_suite(suite) if isinstance(suite, int) else suite
    return s, _P[s.sid]


def _expand(s: KEMSuite, seed: bytes):
    if len(seed) != s.seed_len:
        raise XWingError("bad X-Wing seed length")
    _, p = _params(s)
    MK, _, _, _, XK, _, xl, _ = p
    ex = hashlib.shake_256(seed).digest(64 + xl)
    return MK.from_seed_bytes(ex[:64]), XK.from_private_bytes(ex[64:64 + xl])


def combiner(suite: KEMSuite | int, ss_m: bytes, ss_x: bytes, ct_x: bytes,
             pk_x: bytes) -> bytes:
    _, p = _params(suite)
    return hashlib.sha3_256(ss_m + ss_x + ct_x + pk_x + p[7]).digest()


def public_key_from_seed(seed: bytes, suite: KEMSuite | int = 1) -> bytes:
    s, _ = _params(suite)
    sk_m, sk_x = _expand(s, seed)
    return sk_m.public_key().public_bytes(*_RAW) + sk_x.public_key().public_bytes(*_RAW)


def keygen(suite: KEMSuite | int = 1) -> tuple[bytes, bytes]:
    """Return ``(public_key, seed)``. The seed is the private key."""
    import os

    s, _ = _params(suite)
    seed = os.urandom(s.seed_len)
    return public_key_from_seed(seed, s), seed


def _split_pk(s: KEMSuite, p, pk: bytes):
    if len(pk) != s.public_key_len:
        raise XWingError("bad X-Wing public key length")
    _, MP, pkm, _, _, XP, _, _ = p
    try:
        return MP.from_public_bytes(pk[:pkm]), XP.from_public_bytes(pk[pkm:]), pk[pkm:]
    except ValueError as exc:
        raise XWingError("bad X-Wing public key") from exc


def encapsulate(pk: bytes, suite: KEMSuite | int = 1) -> tuple[bytes, bytes]:
    """Return ``(shared_secret, ciphertext)``."""
    s, p = _params(suite)
    pk_m, pk_x_obj, pk_x = _split_pk(s, p, pk)
    XK = p[4]
    ek = XK.generate()
    ct_x = ek.public_key().public_bytes(*_RAW)
    try:
        ss_x = ek.exchange(pk_x_obj)
    except ValueError as exc:  # all-zero output: low-order recipient key
        raise XWingError("low-order X25519/X448 public key") from exc
    ss_m, ct_m = pk_m.encapsulate()
    return combiner(s, ss_m, ss_x, ct_x, pk_x), ct_m + ct_x


def decapsulate(seed: bytes, ct: bytes, suite: KEMSuite | int = 1) -> bytes:
    """Return the 32-byte shared secret. Raises :class:`XWingError` on
    malformed input or a low-order ``ct_X``."""
    s, p = _params(suite)
    if len(ct) != s.ciphertext_len:
        raise XWingError("bad X-Wing ciphertext length")
    sk_m, sk_x = _expand(s, seed)
    ctm = p[3]
    ct_m, ct_x = ct[:ctm], ct[ctm:]
    try:
        ss_x = sk_x.exchange(p[5].from_public_bytes(ct_x))
    except ValueError as exc:
        raise XWingError("low-order X25519/X448 ciphertext") from exc
    ss_m = sk_m.decapsulate(ct_m)
    pk_x = sk_x.public_key().public_bytes(*_RAW)
    return combiner(s, ss_m, ss_x, ct_x, pk_x)
