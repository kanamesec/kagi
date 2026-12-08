// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! HPKE (RFC 9180) base mode over the hybrid KEMs in [`super::kem`].
//!
//! KEM IDs come from draft-ietf-hpke-pq. KDFs: HKDF-SHA256 (1), HKDF-SHA384
//! (2). AEADs: AES-128-GCM (1), AES-256-GCM (2), ChaCha20-Poly1305 (3),
//! export-only (`0xFFFF`). Checked against the draft's official vectors.
//!
//! Application context goes in `info`. Use [`SenderContext::export`] /
//! [`ReceiverContext::export`] for a context-bound key in your own protocol.
//! Every receive-side failure is the same [`OpenError`].
//!
//! Misuse resistance:
//! - a sender context can only seal and a receiver context can only open,
//!   so the two sides never encrypt under the same key and nonce;
//! - [`Suite`] can only be built from supported IDs, so no unknown KDF or
//!   AEAD can reach the key schedule;
//! - the sequence number is checked before use and a context refuses to
//!   work once it is exhausted;
//! - export lengths above the RFC 9180 limit are an error, not a panic;
//! - the raw key schedule and context secrets are only reachable through
//!   the `hazmat` cargo feature, for test vectors.
//!
//! A sender context cannot decrypt:
//!
//! ```compile_fail
//! use kagi::{hpke, kem};
//! let (pk, _sk) = kem::keygen(kem::Kem::XWing);
//! let (_enc, mut tx) = hpke::setup_sender(&pk, b"", hpke::LEVEL3).unwrap();
//! tx.open(b"ciphertext", b"");
//! ```
//!
//! and a receiver context cannot encrypt:
//!
//! ```compile_fail
//! use kagi::{hpke, kem};
//! let (pk, sk) = kem::keygen(kem::Kem::XWing);
//! let (enc, _tx) = hpke::setup_sender(&pk, b"", hpke::LEVEL3).unwrap();
//! let mut rx = hpke::setup_receiver(&sk, &enc, b"", hpke::LEVEL3).unwrap();
//! rx.seal(b"plaintext", b"");
//! ```
//!
//! and a suite cannot be built with an unsupported ID except through
//! [`Suite::new`], which rejects it:
//!
//! ```compile_fail
//! let s = kagi::hpke::Suite { kem: kagi::kem::Kem::XWing, kdf: 0x9999, aead: 1 };
//! ```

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

/// An HPKE ciphersuite `(kem, kdf, aead)`. Build one with [`Suite::new`]
/// or use [`LEVEL3`] / [`LEVEL5`]; the fields are private so an unsupported
/// ID can never reach the key schedule.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct Suite {
    kem: Kem,
    kdf: u16,
    aead: u16,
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
    /// Whether this suite counts as an approved service for the FIPS
    /// indicator: an approved KEM ([`Kem::is_approved`]), HKDF-SHA-256/384,
    /// and AES-GCM or export-only. ChaCha20-Poly1305 is not approved.
    pub fn is_approved(&self) -> bool {
        self.kem.is_approved() && self.aead != CHACHA20_POLY1305
    }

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

    /// The KEM.
    pub fn kem(&self) -> Kem {
        self.kem
    }

    /// The KDF ID.
    pub fn kdf(&self) -> u16 {
        self.kdf
    }

    /// The AEAD ID.
    pub fn aead(&self) -> u16 {
        self.aead
    }

    /// The largest `len` [`SenderContext::export`] accepts: `255 * Nh`.
    pub fn max_export_len(&self) -> usize {
        255 * self.nh()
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

    /// `None` if `n` exceeds the HKDF limit of `255 * Nh`.
    fn labeled_expand(
        &self,
        prk: &[u8],
        label: &[u8],
        info: &[u8],
        n: usize,
    ) -> Option<Zeroizing<Vec<u8>>> {
        if n > self.max_export_len() {
            return None;
        }
        let n16 = u16::try_from(n).ok()?;
        let mut li = n16.to_be_bytes().to_vec();
        li.extend_from_slice(b"HPKE-v1");
        li.extend_from_slice(&self.suite_id());
        li.extend_from_slice(label);
        li.extend_from_slice(info);
        let mut out = Zeroizing::new(vec![0u8; n]);
        let r = match self.kdf {
            HKDF_SHA384 => Hkdf::<Sha384>::from_prk(prk).ok()?.expand(&li, &mut out),
            _ => Hkdf::<Sha256>::from_prk(prk).ok()?.expand(&li, &mut out),
        };
        r.ok()?;
        Some(out)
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

/// The secrets from the RFC 9180 base-mode key schedule. Zeroized on drop.
struct Secrets {
    suite: Suite,
    key: Zeroizing<Vec<u8>>,
    base_nonce: Zeroizing<Vec<u8>>,
    exporter_secret: Zeroizing<Vec<u8>>,
    seq: u64,
}

fn schedule(suite: Suite, shared_secret: &[u8], info: &[u8]) -> Option<Secrets> {
    let psk_id_hash = suite.labeled_extract(b"", b"psk_id_hash", b"");
    let info_hash = suite.labeled_extract(b"", b"info_hash", info);
    let mut ksc = Zeroizing::new(vec![0u8]); // mode_base
    ksc.extend_from_slice(&psk_id_hash);
    ksc.extend_from_slice(&info_hash);
    let secret = suite.labeled_extract(shared_secret, b"secret", b"");
    let (key, base_nonce) = if suite.aead == EXPORT_ONLY {
        (Zeroizing::new(vec![]), Zeroizing::new(vec![]))
    } else {
        (
            suite.labeled_expand(&secret, b"key", &ksc, suite.nk())?,
            suite.labeled_expand(&secret, b"base_nonce", &ksc, NN)?,
        )
    };
    let exporter_secret = suite.labeled_expand(&secret, b"exp", &ksc, suite.nh())?;
    Some(Secrets {
        suite,
        key,
        base_nonce,
        exporter_secret,
        seq: 0,
    })
}

/// AEAD nonce length (all supported AEADs).
const NN: usize = 12;

impl Secrets {
    fn nonce(&self) -> [u8; NN] {
        let mut n = [0u8; NN];
        n[4..].copy_from_slice(&self.seq.to_be_bytes());
        for (a, b) in n.iter_mut().zip(self.base_nonce.iter()) {
            *a ^= b;
        }
        n
    }

    fn run(&mut self, data: &[u8], aad: &[u8], encrypt: bool) -> Result<Vec<u8>, ()> {
        // RFC 9180 5.2: never reuse a nonce. seq is u64, so the context is
        // exhausted at 2^64 - 1 messages, far below the 2^96 - 1 limit.
        if self.suite.aead == EXPORT_ONLY || self.seq == u64::MAX {
            return Err(());
        }
        crate::rng::ensure().map_err(|_| ())?;
        crate::rng::indicate(self.suite.is_approved());
        let mut n = Zeroizing::new(self.nonce());
        let p = Payload { msg: data, aad };
        macro_rules! go {
            ($t:ty) => {{
                let c = <$t>::new_from_slice(&self.key).map_err(|_| ())?;
                let nonce = (&*n).into();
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
            CHACHA20_POLY1305 => go!(ChaCha20Poly1305),
            _ => Err(()),
        };
        n.zeroize();
        let out = out?;
        self.seq += 1;
        Ok(out)
    }

    fn export(&self, exporter_context: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
        crate::rng::ensure()?;
        crate::rng::indicate(self.suite.is_approved());
        self.suite
            .labeled_expand(&self.exporter_secret, b"sec", exporter_context, len)
            .ok_or(Error::InvalidLength)
    }
}

impl Drop for Secrets {
    fn drop(&mut self) {
        self.seq.zeroize();
    }
}

/// The sending side of an HPKE context. It can only seal and export.
#[must_use = "a sender context does nothing until you seal or export"]
pub struct SenderContext(Secrets);

/// The receiving side of an HPKE context. It can only open and export.
#[must_use = "a receiver context does nothing until you open or export"]
pub struct ReceiverContext(Secrets);

impl fmt::Debug for SenderContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "hpke::SenderContext({:?}, <secret>)", self.0.suite)
    }
}

impl fmt::Debug for ReceiverContext {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "hpke::ReceiverContext({:?}, <secret>)", self.0.suite)
    }
}

impl SenderContext {
    /// Encrypt the next message. Fails on an export-only suite or once the
    /// sequence number is exhausted.
    pub fn seal(&mut self, plaintext: &[u8], aad: &[u8]) -> Result<Vec<u8>, Error> {
        self.0
            .run(plaintext, aad, true)
            .map_err(|_| Error::InvalidEncoding)
    }

    /// `LabeledExpand(exporter_secret, "sec", exporter_context, len)`.
    /// Fails if `len` exceeds [`Suite::max_export_len`].
    pub fn export(&self, exporter_context: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.0.export(exporter_context, len)
    }

    /// The suite this context uses.
    pub fn suite(&self) -> Suite {
        self.0.suite
    }
}

impl ReceiverContext {
    /// Decrypt the next message. Messages must arrive in order.
    pub fn open(&mut self, ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, OpenError> {
        self.0.run(ciphertext, aad, false).map_err(|_| OpenError)
    }

    /// `LabeledExpand(exporter_secret, "sec", exporter_context, len)`.
    /// Fails if `len` exceeds [`Suite::max_export_len`].
    pub fn export(&self, exporter_context: &[u8], len: usize) -> Result<Zeroizing<Vec<u8>>, Error> {
        self.0.export(exporter_context, len)
    }

    /// The suite this context uses.
    pub fn suite(&self) -> Suite {
        self.0.suite
    }
}

/// Raw key-schedule access for conformance testing. Never needed in
/// applications.
#[cfg(feature = "hazmat")]
pub mod hazmat {
    use super::{ReceiverContext, Suite, schedule};
    use crate::Error;

    /// The RFC 9180 base-mode key schedule from a raw shared secret.
    pub fn key_schedule(
        suite: Suite,
        shared_secret: &[u8],
        info: &[u8],
    ) -> Result<ReceiverContext, Error> {
        schedule(suite, shared_secret, info)
            .map(ReceiverContext)
            .ok_or(Error::InvalidLength)
    }

    /// The AEAD key.
    pub fn key(ctx: &ReceiverContext) -> &[u8] {
        &ctx.0.key
    }

    /// The base nonce.
    pub fn base_nonce(ctx: &ReceiverContext) -> &[u8] {
        &ctx.0.base_nonce
    }

    /// The exporter secret.
    pub fn exporter_secret(ctx: &ReceiverContext) -> &[u8] {
        &ctx.0.exporter_secret
    }
}

/// Set up a sender. Returns `(enc, context)`; send `enc` to the receiver.
pub fn setup_sender(
    pk: &kem::PublicKey,
    info: &[u8],
    suite: Suite,
) -> Result<(Vec<u8>, SenderContext), Error> {
    if suite.kem != pk.kem() {
        return Err(Error::InvalidPublicKey);
    }
    let (ss, enc) = kem::encapsulate_raw(pk.kem(), pk.raw())?;
    let secrets = schedule(suite, &ss[..], info).ok_or(Error::InvalidLength)?;
    crate::rng::indicate(suite.is_approved());
    Ok((enc, SenderContext(secrets)))
}

/// Set up a receiver from `enc`.
pub fn setup_receiver(
    sk: &kem::PrivateKey,
    enc: &[u8],
    info: &[u8],
    suite: Suite,
) -> Result<ReceiverContext, OpenError> {
    setup_receiver_with(sk, enc, info, suite)
}

/// Set up a receiver whose private key lives in a
/// [`crate::provider::Decapsulator`] (an HSM, a KMS, or a software key).
pub fn setup_receiver_with<D: crate::provider::Decapsulator + ?Sized>(
    dec: &D,
    enc: &[u8],
    info: &[u8],
    suite: Suite,
) -> Result<ReceiverContext, OpenError> {
    if suite.kem != dec.public_key().kem() {
        return Err(OpenError);
    }
    let ss = dec.decapsulate(enc).map_err(|_| OpenError)?;
    let ctx = schedule(suite, &ss[..], info)
        .map(ReceiverContext)
        .ok_or(OpenError)?;
    crate::rng::indicate(suite.is_approved());
    Ok(ctx)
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

/// Single-shot export: a context-bound shared key and the `enc` to send.
pub fn send_export(
    pk: &kem::PublicKey,
    info: &[u8],
    exporter_context: &[u8],
    len: usize,
    suite: Suite,
) -> Result<(Vec<u8>, Zeroizing<Vec<u8>>), Error> {
    let (enc, ctx) = setup_sender(pk, info, suite)?;
    Ok((enc, ctx.export(exporter_context, len)?))
}

/// Single-shot export on the receiving side.
pub fn receive_export(
    sk: &kem::PrivateKey,
    enc: &[u8],
    info: &[u8],
    exporter_context: &[u8],
    len: usize,
    suite: Suite,
) -> Result<Zeroizing<Vec<u8>>, OpenError> {
    let ctx = setup_receiver(sk, enc, info, suite)?;
    ctx.export(exporter_context, len).map_err(|_| OpenError)
}
