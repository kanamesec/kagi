# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Independent, clean-room model of the KAZ-style primorial construction.

This module is for cryptanalysis and regression testing only.  It is a
pedagogical reproduction of the public structure described in the KAZ
submission and in the published break (IACR ePrint 2026/064), not a copy of
any proprietary implementation.

The construction:
    N = product of consecutive odd primes (a primorial)
    g1, g2 in Z_N^* with known orders o1, o2
    public key:  e1 = g1^a1 * g2^a2 mod N
                 e2 = g1^a2 * g2^a1 mod N
    ciphertext:  B1 = g1^b1 * g2^b2
                 B2 = g1^b2 * g2^b1
                 c  = m + e1^b1 * e2^b2 mod N

The key property is that phi(N) = prod(p_i - 1) is extremely smooth.
No factoring is required: work modulo each small p_i, solve tiny discrete
logarithms, and CRT the exponents back together.
"""

from __future__ import annotations

import math
import secrets
import time
from dataclasses import dataclass, field
from functools import reduce
from typing import Iterable

from sympy import nextprime
from sympy.ntheory.residue_ntheory import n_order, primitive_root


# ---------------------------------------------------------------------------
# Number theory helpers
# ---------------------------------------------------------------------------

def lcm(a: int, b: int) -> int:
    return a // math.gcd(a, b) * b


def mult_lcm(values: Iterable[int]) -> int:
    return reduce(lcm, values, 1)


def crt_pair(r1: int, m1: int, r2: int, m2: int) -> tuple[int, int] | None:
    """Generalized CRT for non-coprime moduli."""
    g = math.gcd(m1, m2)
    if (r2 - r1) % g:
        return None
    l = m1 // g * m2
    # m1*t == r2-r1 (mod m2)
    t = ((r2 - r1) // g * pow(m1 // g, -1, m2 // g)) % (m2 // g)
    return (r1 + m1 * t) % l, l


def crt(residues: list[tuple[int, int]]) -> tuple[int, int] | None:
    r, m = 0, 1
    for ri, mi in residues:
        out = crt_pair(r, m, ri, mi)
        if out is None:
            return None
        r, m = out
    return r, m


# ---------------------------------------------------------------------------
# Parameters and scheme
# ---------------------------------------------------------------------------

@dataclass(frozen=True)
class PrimorialParams:
    primes: tuple[int, ...]
    N: int
    g1: int
    g2: int
    o1: int
    o2: int

    @property
    def bits(self) -> int:
        return self.N.bit_length()

    @property
    def max_prime(self) -> int:
        return max(self.primes)


def make_params(bits: int = 256, g1: int | None = None, g2: int | None = None) -> PrimorialParams:
    """Build a primorial modulus with at least ``bits`` bits.

    The real KAZ parameter sets are not public in full, so these are synthetic
    parameters with the same algebraic structure.  Timings measure the attack's
    scaling, not the exact published parameters.
    """
    primes: list[int] = []
    n = 1
    p = 2
    while n.bit_length() < bits:
        p = int(nextprime(p))
        primes.append(p)
        n *= p

    # Choose generators outside the primorial factor set, as the KAZ
    # description requires gcd(g_i, N) = 1.
    if g1 is None:
        g1 = int(nextprime(max(primes) + 1))
    if g2 is None:
        g2 = int(nextprime(g1 + 1))
    for g in (g1, g2):
        if math.gcd(g, n) != 1:
            raise ValueError("generator must be coprime to N")

    o1 = mult_lcm(n_order(g1 % p, p) for p in primes)
    o2 = mult_lcm(n_order(g2 % p, p) for p in primes)
    return PrimorialParams(tuple(primes), n, g1, g2, o1, o2)


@dataclass
class PublicKey:
    e1: int
    e2: int
    params: PrimorialParams


@dataclass
class PrivateKey:
    a1: int
    a2: int
    params: PrimorialParams


@dataclass
class Ciphertext:
    B1: int
    B2: int
    c: int


def keygen(params: PrimorialParams) -> tuple[PublicKey, PrivateKey]:
    a1 = secrets.randbelow(params.o1)
    a2 = secrets.randbelow(params.o2)
    e1 = pow(params.g1, a1, params.N) * pow(params.g2, a2, params.N) % params.N
    e2 = pow(params.g1, a2, params.N) * pow(params.g2, a1, params.N) % params.N
    return PublicKey(e1, e2, params), PrivateKey(a1, a2, params)


def encapsulate(pk: PublicKey, message: int) -> tuple[Ciphertext, int]:
    p = pk.params
    if not 0 <= message < p.N:
        raise ValueError("message integer out of range")
    b1 = secrets.randbelow(p.o1)
    b2 = secrets.randbelow(p.o2)
    B1 = pow(p.g1, b1, p.N) * pow(p.g2, b2, p.N) % p.N
    B2 = pow(p.g1, b2, p.N) * pow(p.g2, b1, p.N) % p.N
    K = pow(pk.e1, b1, p.N) * pow(pk.e2, b2, p.N) % p.N
    c = (message + K) % p.N
    return Ciphertext(B1, B2, c), K


def decapsulate(sk: PrivateKey, ct: Ciphertext) -> int:
    p = sk.params
    K = pow(ct.B1, sk.a1, p.N) * pow(ct.B2, sk.a2, p.N) % p.N
    return (ct.c - K) % p.N


# ---------------------------------------------------------------------------
# The attack
# ---------------------------------------------------------------------------

@dataclass
class AttackResult:
    a1: int
    a2: int
    elapsed_s: float
    primes: int
    sum_primes: int
    max_prime: int
    N_bits: int
    recovered: bool
    s: int = 0
    d: int = 0
    Ls_bits: int = 0
    Ld_bits: int = 0


def _dlog_subgroup(base: int, target: int, p: int) -> tuple[int, int]:
    """Return (x, order) with base^x == target mod p, by table lookup.

    p is a small prime (at most a few thousand in the parameter sets modelled
    here), so a table is simpler and faster than BSGS.
    """
    table: dict[int, int] = {}
    v = 1
    for i in range(p):
        if v in table:
            break
        table[v] = i
        v = v * base % p
    order = len(table)
    if target not in table:
        raise ValueError("target not in subgroup generated by base")
    return table[target], order


def recover_private_key(pk: PublicKey, *, verify_with_ciphertext: bool = True) -> AttackResult:
    """Recover (a1, a2) from the public key.

    Instead of solving the full 2x2 system modulo every p_i - 1 (which has a
    large kernel), isolate the two scalar combinations

        s = a1 + a2,   e1*e2 == (g1*g2)^s
        d = a1 - a2,   e1/e2 == (g1/g2)^d

    solve those two DLPs in the smooth subgroups, CRT them, and reconstruct
    a1 = (s+d)/2, a2 = (s-d)/2.  This is still a practical key recovery: no
    factoring and no exponential search in the security parameter.
    """
    t0 = time.perf_counter()
    p = pk.params
    G_plus = p.g1 * p.g2 % p.N
    G_minus = p.g1 * pow(p.g2, -1, p.N) % p.N

    s_res: list[tuple[int, int]] = []
    d_res: list[tuple[int, int]] = []

    for prime in p.primes:
        e1 = pk.e1 % prime
        e2 = pk.e2 % prime
        s_target = e1 * e2 % prime
        d_target = e1 * pow(e2, -1, prime) % prime
        s_i, s_ord = _dlog_subgroup(G_plus % prime, s_target, prime)
        d_i, d_ord = _dlog_subgroup(G_minus % prime, d_target, prime)
        s_res.append((s_i, s_ord))
        d_res.append((d_i, d_ord))

    cs = crt(s_res)
    cd = crt(d_res)
    if cs is None or cd is None:
        raise RuntimeError("CRT failed")

    s0, Ls = cs
    d0, Ld = cd

    # s in [0, o1+o2), d in (-o2, o1).  Ls/Ld are normally at least as large
    # as those ranges, so there is usually exactly one candidate.
    s_candidates = [s0 + k * Ls for k in range(0, (p.o1 + p.o2) // Ls + 2)
                    if 0 <= s0 + k * Ls < p.o1 + p.o2]
    d_candidates = [d0 + k * Ld for k in range(-((p.o2 // Ld) + 2), (p.o1 // Ld) + 2)
                    if -p.o2 < d0 + k * Ld < p.o1]

    # Cheap filters: a wrong candidate almost always fails modulo the first
    # few small primes.  This keeps the full 4096-bit exponentiations rare.
    filters = p.primes[:32]
    found: tuple[int, int] | None = None
    for s in s_candidates:
        for d in d_candidates:
            if (s + d) % 2:
                continue
            a1 = (s + d) // 2
            a2 = (s - d) // 2
            if not (0 <= a1 < p.o1 and 0 <= a2 < p.o2):
                continue
            if any(
                pow(p.g1, a1, q) * pow(p.g2, a2, q) % q != pk.e1 % q
                or pow(p.g1, a2, q) * pow(p.g2, a1, q) % q != pk.e2 % q
                for q in filters
            ):
                continue
            ok = (
                pow(p.g1, a1, p.N) * pow(p.g2, a2, p.N) % p.N == pk.e1
                and pow(p.g1, a2, p.N) * pow(p.g2, a1, p.N) % p.N == pk.e2
            )
            if ok:
                found = (a1, a2)
                break
        if found:
            break
    if found is None:
        raise RuntimeError("key recovery failed")

    a1, a2 = found
    elapsed = time.perf_counter() - t0
    ok = True
    if verify_with_ciphertext:
        msg = secrets.randbelow(p.N)
        ct, _ = encapsulate(pk, msg)
        sk = PrivateKey(a1, a2, p)
        ok = decapsulate(sk, ct) == msg

    return AttackResult(
        a1=a1,
        a2=a2,
        elapsed_s=elapsed,
        primes=len(p.primes),
        sum_primes=sum(p.primes),
        max_prime=p.max_prime,
        N_bits=p.N.bit_length(),
        recovered=ok,
        s=s_candidates[0],
        d=d_candidates[0],
        Ls_bits=Ls.bit_length(),
        Ld_bits=Ld.bit_length(),
    )


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def _main() -> None:
    import argparse
    import json

    ap = argparse.ArgumentParser(description="KAZ-style primorial KEM attack PoC")
    ap.add_argument("--bits", type=int, default=256)
    ap.add_argument("--trials", type=int, default=3)
    args = ap.parse_args()

    params = make_params(args.bits)
    print(f"N={params.N.bit_length()} bits, primes={len(params.primes)}, "
          f"max_prime={params.max_prime}, o1={params.o1.bit_length()} bits")

    for _ in range(args.trials):
        pk, sk = keygen(params)
        res = recover_private_key(pk)
        print(json.dumps({
            "recovered": res.recovered,
            "match": (res.a1, res.a2) == (sk.a1, sk.a2),
            "seconds": round(res.elapsed_s, 6),
            "N_bits": res.N_bits,
            "primes": res.primes,
            "sum_primes": res.sum_primes,
            "max_prime": res.max_prime,
        }))


if __name__ == "__main__":
    _main()
