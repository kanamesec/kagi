# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
import secrets

import pytest

from rasen import kaz


@pytest.mark.parametrize("bits", [128, 512, 2048])
def test_primorial_key_recovery(bits):
    params = kaz.make_params(bits)
    pk, sk = kaz.keygen(params)
    result = kaz.recover_private_key(pk)
    assert result.recovered
    assert result.N_bits >= bits
    assert result.max_prime < 5000
    # The recovered key must decrypt a fresh ciphertext, even when it is an
    # equivalent (rather than byte-identical) representative.
    msg = secrets.randbelow(params.N)
    ct, _ = kaz.encapsulate(pk, msg)
    assert kaz.decapsulate(kaz.PrivateKey(result.a1, result.a2, params), ct) == msg


def test_attack_does_not_factor_modulus():
    params = kaz.make_params(1024)
    # Every factor is already public in this design; the attack never calls a
    # factoring routine.  This is the structural failure in one line.
    assert all(params.N % p == 0 for p in params.primes)
    assert len(params.primes) == 131


def test_wrong_key_fails():
    params = kaz.make_params(256)
    pk, _ = kaz.keygen(params)
    _, other = kaz.keygen(params)
    msg = 12345
    ct, _ = kaz.encapsulate(pk, msg)
    assert kaz.decapsulate(other, ct) != msg
