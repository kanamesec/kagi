# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (C) 2026 Mohammad Saad
"""Known-answer tests against tests/vectors/rasen_kat.json."""
import json
from pathlib import Path

from rasen import kem, sign

V = json.loads((Path(__file__).parent / "vectors" / "rasen_kat.json").read_text())
h = bytes.fromhex


def test_kem_kat():
    k = V["kem"]
    sk = kem.RasenPrivateKey.decode(h(k["private_key"]))
    assert sk.public_key().encoded() == h(k["public_key"])
    dec = kem.decapsulate(sk, h(k["ciphertext"]), h(k["context"]))
    assert dec.shared_secret == h(k["shared_secret"])


def test_sign_kat():
    s = V["sign"]
    sk = sign.RasenPrivateKey.decode(h(s["private_key"]))
    pk = sign.RasenPublicKey.decode(h(s["public_key"]))
    assert sk.public_key() == pk
    assert sign.signed_message(pk.key_hash(), h(s["context"]), h(s["message"])) == h(s["signed_message"])
    assert sign.verify(pk, h(s["message"]), h(s["signature"]), h(s["context"]))
