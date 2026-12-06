// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! HPKE (RFC 9180) base mode over the hybrid KEMs in [`super::kem`].
//!
//! KEM IDs come from draft-ietf-hpke-pq. KDFs: HKDF-SHA256 (1), HKDF-SHA384
//! (2). AEADs: AES-128-GCM (1), AES-256-GCM (2), ChaCha20-Poly1305 (3),
//! export-only (`0xFFFF`). Checked against the draft's official vectors.
//!
//! Application context goes in `info`. Use [`Context::export`] for a
//! context-bound key in your own protocol. Every receive-side failure is the
//! same [`OpenError`].

use core::fmt;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Aes256Gcm};
use chacha20poly1305::ChaCha20Poly1305;
use hkdf::Hkdf;
use sha2::{Sha256, Sha384};
use zeroize::{Zeroize, Zeroizing};

use super::kem::{self, Kem};
use crate::Error;

/// HKDF-SHA256.
pub const HKDF_SHA256: u16 = 0x0001;
/// HKDF-SHA384.
pub const HKDF_SHA384: u16 = 0x0002;
/// AES-128-GCM.
pub const AES_128_GCM: u16 = 0x0001;
/// AES-256-GCM.
pub const AES_256_GCM: u16 = 0x0002;
/// ChaCha20-Poly1305.
pub const CHACHA20_POLY1305: u16 = 0x0003;
/// Export-only (no encryption).
pub const EXPORT_ONLY: u16 = 0xFFFF;

/// An HPKE ciphersuite `(kem, kdf, aead)`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Suite {
    /// KEM.
    pub kem: Kem,
    /// KDF ID.
    pub kdf: u16,
    /// AEAD ID.
    pub aead: u16,
}

/// X-Wing + HKDF-SHA256 + ChaCha20-Poly1305 (NIST Level 3).
pub const LEVEL3: Suite = Suite {
    kem: Kem::XWing,
    kdf: HKDF_SHA256,
    aead: CHACHA20_POLY1305,
};
/// MLKEM1024-P384 + HKDF-SHA384 + AES-256-GCM (NIST Level 5).
pub const LEVEL5: Suite = Suite {
    kem: Kem::MlKem1024P384,
    kdf: HKDF_SHA384,
    aead: AES_256_GCM,
};

impl Suite {
    /// Build a suite, rejecting unsupported KDF or AEAD IDs.
    pub fn new(kem: Kem, kdf: u16, aead: u16) -> Result<Self, Error> {
        let ok_kdf = matches!(kdf, HKDF_SHA256 | HKDF_SHA384);
        let ok_aead = matches!(
            aead,
            AES_128_GCM | AES_256_GCM | CHACHA20_POLY1305 | EXPORT_ONLY
        );
        if ok_kdf && ok_aead {
            Ok(Self { kem, kdf, aead })
        } else {
            Err(Error::InvalidEncoding)
        }
    }

    /// `"HPKE" || I2OSP(kem_id, 2) || I2OSP(kdf_id, 2) || I2OSP(aead_id, 2)`.
    pub fn suite_id(&self) -> [u8; 10] {
        let mut s = [0u8; 10];
        s[..4].copy_from_slice(b"HPKE");
        s[4..6].copy_from_slice(&self.kem.id().to_be_bytes());
        s[6..8].copy_from_slice(&self.kdf.to_be_bytes());
        s[8..].copy_from_slice(&self.aead.to_be_bytes());
        s
    }

    fn nh(&self) -> usize {
        if self.kdf == HKDF_SHA384 { 48 } else { 32 }
    }

    fn nk(&self) -> usize {
        match self.aead {
            AES_128_GCM => 16,
            EXPORT_ONLY => 0,
            _ => 32,
        }
    }

    fn labeled_extract(&self, salt: &[u8], label: &[u8], ikm: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut m = Zeroizing::new(b"HPKE-v1".to_vec());
        m.extend_from_slice(&self.suite_id());
        m.extend_from_slice(label);
        m.extend_from_slice(ikm);
        Zeroizing::new(match self.kdf {
            HKDF_SHA384 => Hkdf::<Sha384>::extract(Some(salt), &m).0.to_vec(),
            _ => Hkdf::<Sha256>::extract(Some(salt), &m).0.to_vec(),
        })
    }

    fn labeled_expand(
        &self,
        prk: &[u8],
        label: &[u8],
        info: &[u8],
        n: usize,
    ) -> Zeroizing<Vec<u8>> {
        let mut li = (n as u16).to_be_bytes().to_vec();
        li.extend_from_slice(b"HPKE-v1");
        li.extend_from_slice(&self.suite_id());
        li.extend_from_slice(label);
        li.extend_from_slice(info);
        let mut out = Zeroizing::new(vec![0u8; n]);
        let r = match self.kdf {
            HKDF_SHA384 => Hkdf::<Sha384>::from_prk(prk)
                .expect("PRK has hash length")
                .expand(&li, &mut out),
            _ => Hkdf::<Sha256>::from_prk(prk)
                .expect("PRK has hash length")
                .expand(&li, &mut out),
        };
        r.expect("HPKE output length within HKDF limit");
        out
    }
}

/// Every HPKE receive-side failure, with no further detail.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OpenError;

impl fmt::Display for OpenError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HPKE open failed")
    }
}

impl std::error::Error for OpenError {}

/// An HPKE encryption context. Secrets are zeroized on drop.
pub struct Context {
    suite: Suite,
    key: Zeroizing<Vec<u8>>,
    base_nonce: Zeroizing<Vec<u8>>,
    exporter_secret: Zeroizing<Vec<u8>>,
    seq: u64,
}

impl fmt::Debug for Context {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "hpke::Context({:?}, <secret>)", self.suite)
    }
}

/// The RFC 9180 base-mode key schedule. Public for test vectors.
pub fn key_schedule(suite: Suite, shared_secret: &[u8], info: &[u8]) -> Context {
    let psk_id_hash = suite.labeled_extract(b"", b"psk_id_hash", b"");
    let info_hash = suite.labeled_extract(b"", b"info_hash", info);
    let mut ksc = vec![0u8]; // mode_base
    ksc.extend_from_slice(&psk_id_hash);
    ksc.extend_from_slice(&info_hash);
    let secret = suite.labeled_extract(shared_secret, b"secret", b"");
    let (key, base_nonce) = if suite.aead == EXPORT_ONLY {
        (Zeroizing::new(vec![]), Zeroizing::new(vec![]))
    } else {
        (
            suite.labeled_expand(&secret, b"key", &ksc, suite.nk()),
            suite.labeled_expand(&secret, b"base_nonce", &ksc, 12),
        )
    };
    let exporter_secret = suite.labeled_expand(&secret, b"exp", &ksc, suite.nh());
    Context {
        suite,
        key,
        base_nonce,
        exporter_secret,
        seq: 0,
    }
}

impl Context {
    /// The key (for test vectors).
    pub fn key(&self) -> &[u8] {
        &self.key
    }
    /// The base nonce (for test vectors).
    pub fn base_nonce(&self) -> &[u8] {
        &self.base_nonce
    }
    /// The exporter secret (for test vectors).
    pub fn exporter_secret(&self) -> &[u8] {
        &self.exporter_secret
    }

    fn nonce(&self) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[4..].copy_from_slice(&self.seq.to_be_bytes());
        for (a, b) in n.iter_mut().zip(self.base_nonce.iter()) {
            *a ^= b;
        }
        n
    }

    fn run(&mut self, data: &[u8], aad: &[u8], encrypt: bool) -> Result<Vec<u8>, ()> {
        if self.suite.aead == EXPORT_ONLY || self.seq == u64::MAX {
            return Err(());
        }
        let n = self.nonce();
        let p = Payload { msg: data, aad };
        macro_rules! go {
            ($t:ty) => {{
                let c = <$t>::new_from_slice(&self.key).map_err(|_| ())?;
                let nonce = (&n).into();
                if encrypt {
                    c.encrypt(nonce, p)
                } else {
                    c.decrypt(nonce, p)
                }
                .map_err(|_| ())
            }};
        }
        let out = match self.suite.aead {
            AES_128_GCM => go!(Aes128Gcm),
            AES_256_GCM => go!(Aes256Gcm),
            _ => go!(ChaCha20Poly1305),
        }?;
        self.seq += 1;
        Ok(out)
    }

    /// Encrypt the next message. Fails on an export-only suite.
    pub fn seal(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        self.run(plaintext, aad, true)
            .map_err(|_| Error::InvalidEncoding)
    }

    /// Decrypt the next message.
    pub fn open(&mut self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, OpenError> {
        self.run(ciphertext, aad, false).map_err(|_| OpenError)
    }

    /// `LabeledExpand(exporter_secret, "sec", exporter_context, len)`.
    pub fn export(&self, exporter_context: &[u8], len: usize) -> Zeroizing<Vec<u8>> {
        self.suite
            .labeled_expand(&self.exporter_secret, b"sec", exporter_context, len)
    }
}

impl Drop for Context {
    fn drop(&mut self) {
        self.seq.zeroize();
    }
}

/// Set up a sender. Returns `(enc, context)`; send `enc` to the receiver.
pub fn setup_sender(
    pk: &kem::PublicKey,
    info: &[u8],
    suite: Suite,
) -> Result<(Vec<u8>, Context), Error> {
    if suite.kem != pk.kem() {
        return Err(Error::InvalidPublicKey);
    }
    let (ss, enc) = kem::encapsulate_raw(pk.kem(), pk.raw())?;
    Ok((enc, key_schedule(suite, &ss[..], info)))
}

/// Set up a receiver from `enc`.
pub fn setup_receiver(
    sk: &kem::PrivateKey,
    enc: &[u8],
    info: &[u8],
    suite: Suite,
) -> Result<Context, OpenError> {
    if suite.kem != sk.kem() {
        return Err(OpenError);
    }
    let ss = sk.sk.decapsulate(enc).map_err(|_| OpenError)?;
    Ok(key_schedule(suite, &ss[..], info))
}

/// Single-shot encryption. Returns `(enc, ciphertext)`.
pub fn seal(
    pk: &kem::PublicKey,
    plaintext: &[u8],
    info: &[u8],
    aad: &[u8],
    suite: Suite,
) -> Result<(Vec<u8>, Vec<u8>), Error> {
    let (enc, mut ctx) = setup_sender(pk, info, suite)?;
    Ok((enc, ctx.seal(plaintext, aad)?))
}

/// Single-shot decryption.
pub fn open(
    sk: &kem::PrivateKey,
    enc: &[u8],
    ciphertext: &[u8],
    info: &[u8],
    aad: &[u8],
    suite: Suite,
) -> Result<Vec<u8>, OpenError> {
    setup_receiver(sk, enc, info, suite)?.open(ciphertext, aad)
}
