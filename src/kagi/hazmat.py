# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Raw key-schedule access for conformance testing.

Applications never need this module. It exists so the RFC 9180 test vectors
can check the key, base nonce and exporter secret directly.
"""

from __future__ import annotations

from dataclasses import dataclass

from . import hpke as _hpke
from .suites import HPKESuite


@dataclass(frozen=True)
class KeySchedule:
    key: bytes
    base_nonce: bytes
    exporter_secret: bytes
    receiver: _hpke.ReceiverContext


def key_schedule(suite: HPKESuite, shared_secret: bytes, info: bytes) -> KeySchedule:
    s = _hpke._schedule(suite, shared_secret, info)
    return KeySchedule(s.key, s.base_nonce, s.exporter_secret, _hpke.ReceiverContext(s))
