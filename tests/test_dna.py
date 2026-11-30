# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
from rasen import dna


def test_roundtrip():
    for n in (0, 1, 2, 31, 32, 33):
        data = bytes(range(n))
        assert dna.decode(dna.encode(data)) == data


def test_codons_and_stats():
    s = dna.encode(b"hello world")
    st = dna.stats(s)
    assert st.length == 4 * 11
    assert 0.0 <= st.gc_content <= 1.0
    assert st.codon_count > 0
    assert 0 < st.unique_codons <= st.codon_count


def test_fingerprint_is_deterministic():
    assert dna.fingerprint(b"abc") == dna.fingerprint(b"abc")
    assert dna.fingerprint(b"abc") != dna.fingerprint(b"abd")
