// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Property tests: for random inputs, round trips succeed, any single bit
//! flip is rejected, and no decoder or verifier panics on arbitrary bytes.

use std::sync::OnceLock;

use kagi::hpke::{self, Suite};
use kagi::kem::{self, Kem};
use kagi::sign;
use proptest::prelude::*;

struct Keys {
    l3: (kem::PublicKey, kem::PrivateKey),
    l5: (kem::PublicKey, kem::PrivateKey),
    sig: (sign::PublicKey, sign::PrivateKey),
}

fn keys() -> &'static Keys {
    static K: OnceLock<Keys> = OnceLock::new();
    K.get_or_init(|| Keys {
        l3: kem::keygen(Kem::XWing),
        l5: kem::keygen(Kem::MlKem1024P384),
        sig: sign::keygen(),
    })
}

fn pair(level5: bool) -> (&'static kem::PublicKey, &'static kem::PrivateKey, Suite) {
    let k = keys();
    if level5 {
        (&k.l5.0, &k.l5.1, hpke::LEVEL5)
    } else {
        (&k.l3.0, &k.l3.1, hpke::LEVEL3)
    }
}

fn cfg() -> ProptestConfig {
    ProptestConfig {
        cases: std::env::var("KAGI_PROPTEST_CASES")
            .ok()
            .and_then(|v| v.parse().ok())
            .unwrap_or(64),
        ..ProptestConfig::default()
    }
}

proptest! {
    #![proptest_config(cfg())]

    #[test]
    fn hpke_roundtrip(
        level5 in any::<bool>(),
        pt in proptest::collection::vec(any::<u8>(), 0..2048),
        info in proptest::collection::vec(any::<u8>(), 0..128),
        aad in proptest::collection::vec(any::<u8>(), 0..128),
    ) {
        let (pk, sk, s) = pair(level5);
        let (enc, ct) = hpke::seal(pk, &pt, &info, &aad, s).unwrap();
        prop_assert_eq!(hpke::open(sk, &enc, &ct, &info, &aad, s).unwrap(), pt);
    }

    #[test]
    fn hpke_any_bit_flip_is_rejected(
        level5 in any::<bool>(),
        pt in proptest::collection::vec(any::<u8>(), 1..256),
        which in 0usize..4,
        pos in any::<prop::sample::Index>(),
        bit in 0u8..8,
    ) {
        let (pk, sk, s) = pair(level5);
        let info = b"info".to_vec();
        let aad = b"aad".to_vec();
        let (mut enc, mut ct) = hpke::seal(pk, &pt, &info, &aad, s).unwrap();
        let (mut info2, mut aad2) = (info.clone(), aad.clone());
        let target: &mut Vec<u8> = match which {
            0 => &mut enc,
            1 => &mut ct,
            2 => &mut info2,
            _ => &mut aad2,
        };
        let i = pos.index(target.len());
        target[i] ^= 1 << bit;
        prop_assert!(hpke::open(sk, &enc, &ct, &info2, &aad2, s).is_err());
    }

    #[test]
    fn hpke_wrong_key_is_rejected(level5 in any::<bool>(), pt in proptest::collection::vec(any::<u8>(), 0..64)) {
        let (pk, _, s) = pair(level5);
        let (_, other) = kem::keygen(s.kem());
        let (enc, ct) = hpke::seal(pk, &pt, b"", b"", s).unwrap();
        prop_assert!(hpke::open(&other, &enc, &ct, b"", b"", s).is_err());
    }

    #[test]
    fn export_agrees_and_respects_limit(level5 in any::<bool>(), ctx in proptest::collection::vec(any::<u8>(), 0..64), len in 0usize..20_000) {
        let (pk, sk, s) = pair(level5);
        let r = hpke::send_export(pk, b"i", &ctx, len, s);
        if len > s.max_export_len() {
            prop_assert!(r.is_err());
        } else {
            let (enc, k1) = r.unwrap();
            let k2 = hpke::receive_export(sk, &enc, b"i", &ctx, len, s).unwrap();
            prop_assert_eq!(k1.len(), len);
            prop_assert_eq!(&k1[..], &k2[..]);
        }
    }

    #[test]
    fn sign_roundtrip_and_bit_flips(
        msg in proptest::collection::vec(any::<u8>(), 0..1024),
        ctx in proptest::collection::vec(any::<u8>(), 0..255),
        pos in any::<prop::sample::Index>(),
        bit in 0u8..8,
    ) {
        let (pk, sk) = (&keys().sig.0, &keys().sig.1);
        let sig = sign::sign(sk, &msg, &ctx).unwrap();
        prop_assert!(sign::verify(pk, &msg, &sig, &ctx));
        let mut bad = sig.clone();
        let i = pos.index(bad.len());
        bad[i] ^= 1 << bit;
        prop_assert!(!sign::verify(pk, &msg, &bad, &ctx));
        if !msg.is_empty() {
            let mut m2 = msg.clone();
            let j = pos.index(m2.len());
            m2[j] ^= 1 << bit;
            prop_assert!(!sign::verify(pk, &m2, &sig, &ctx));
        }
    }

    #[test]
    fn decoders_never_panic(blob in proptest::collection::vec(any::<u8>(), 0..5000)) {
        let _ = kem::PublicKey::from_bytes(&blob);
        let _ = kem::PrivateKey::from_bytes(&blob);
        let _ = sign::PublicKey::from_bytes(&blob);
        let _ = sign::PrivateKey::from_bytes(&blob);
        let _ = sign::PublicKey::from_raw(&blob);
        let _ = kagi::dna::decode(&String::from_utf8_lossy(&blob));
    }

    #[test]
    fn open_and_verify_never_panic(
        level5 in any::<bool>(),
        enc in proptest::collection::vec(any::<u8>(), 0..2000),
        ct in proptest::collection::vec(any::<u8>(), 0..200),
        sig in proptest::collection::vec(any::<u8>(), 0..4000),
    ) {
        let (_, sk, s) = pair(level5);
        prop_assert!(hpke::open(sk, &enc, &ct, b"", b"", s).is_err());
        prop_assert!(!sign::verify(&keys().sig.0, b"m", &sig, b""));
        prop_assert!(!sign::verify_raw(&keys().sig.0, b"m", &sig, b""));
    }

    #[test]
    fn typed_keys_round_trip(level5 in any::<bool>()) {
        let (pk, sk, _) = pair(level5);
        prop_assert_eq!(&kem::PublicKey::from_bytes(&pk.to_bytes()).unwrap(), pk);
        let sk2 = kem::PrivateKey::from_bytes(&sk.to_bytes()).unwrap();
        prop_assert_eq!(sk2.public_key(), pk);
    }
}

#[test]
fn sender_and_receiver_contexts_are_one_way() {
    // That a sender cannot open and a receiver cannot seal is checked at
    // compile time by the `compile_fail` doc tests in src/hpke.rs. Here:
    // in-order delivery works and replays are rejected.
    let (pk, sk, s) = pair(false);
    let (enc, mut tx) = hpke::setup_sender(pk, b"", s).unwrap();
    let mut rx = hpke::setup_receiver(sk, &enc, b"", s).unwrap();
    for i in 0..100u32 {
        let ct = tx.seal(&i.to_be_bytes(), b"").unwrap();
        assert_eq!(rx.open(&ct, b"").unwrap(), i.to_be_bytes());
    }
    // Replaying an old message fails: the receiver has moved on.
    let ct0 = {
        let (enc2, mut tx2) = hpke::setup_sender(pk, b"", s).unwrap();
        let mut rx2 = hpke::setup_receiver(sk, &enc2, b"", s).unwrap();
        let c = tx2.seal(b"first", b"").unwrap();
        assert_eq!(rx2.open(&c, b"").unwrap(), b"first");
        assert!(rx2.open(&c, b"").is_err());
        c
    };
    assert!(rx.open(&ct0, b"").is_err());
}
