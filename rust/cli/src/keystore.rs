// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Passphrase-protected private-key files.
//!
//! Body: `"KGE1" || m_kib (u32) || t (u32) || p (u8) || salt (16) || nonce (12) || AES-256-GCM(ct)`.
//! Key: Argon2id(passphrase, salt, m, t, p) -> 32 bytes. AAD: the body
//! prefix up to the nonce plus every armor header, so neither the KDF
//! parameters nor the metadata can be swapped.

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes256Gcm, Nonce};
use argon2::{Algorithm, Argon2, Params, Version};
use zeroize::Zeroizing;

use crate::armor::Armored;

const MAGIC: &[u8; 4] = b"KGE1";
pub const LABEL_ENCRYPTED: &str = "ENCRYPTED PRIVATE KEY";
pub const LABEL_PLAINTEXT: &str = "PRIVATE KEY";

/// RFC 9106 second recommended option, adjusted to 64 MiB: Argon2id,
/// m = 64 MiB, t = 3, p = 4.
#[derive(Clone, Copy, Debug)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u8,
}

pub const DEFAULT_KDF: KdfParams = KdfParams {
    m_kib: 64 * 1024,
    t: 3,
    p: 4,
};

/// Floor below which a key file is refused, so an attacker who can edit
/// the file cannot weaken the KDF (the AAD binding catches the edit too).
const MIN_KDF: KdfParams = KdfParams {
    m_kib: 19 * 1024,
    t: 2,
    p: 1,
};

fn derive(pass: &[u8], salt: &[u8], k: KdfParams) -> Result<Zeroizing<[u8; 32]>, String> {
    let params = Params::new(k.m_kib, k.t, u32::from(k.p), Some(32))
        .map_err(|e| format!("bad KDF parameters: {e}"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_into(pass, salt, &mut out[..])
        .map_err(|e| format!("KDF failed: {e}"))?;
    Ok(out)
}

pub fn seal(
    secret: &[u8],
    pass: &[u8],
    headers: Vec<(String, String)>,
    k: KdfParams,
) -> Result<Armored, String> {
    if pass.len() < 12 {
        return Err("passphrase must be at least 12 characters".into());
    }
    let mut salt = [0u8; 16];
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut salt).map_err(|_| "OS RNG failure")?;
    getrandom::fill(&mut nonce).map_err(|_| "OS RNG failure")?;
    let mut body = MAGIC.to_vec();
    body.extend_from_slice(&k.m_kib.to_be_bytes());
    body.extend_from_slice(&k.t.to_be_bytes());
    body.push(k.p);
    body.extend_from_slice(&salt);
    let mut a = Armored {
        label: LABEL_ENCRYPTED.into(),
        headers,
        body: Vec::new(),
    };
    let mut aad = body.clone();
    aad.extend_from_slice(&a.header_bytes());
    let key = derive(pass, &salt, k)?;
    let ct = Aes256Gcm::new_from_slice(&key[..])
        .map_err(|_| "cipher init")?
        .encrypt(
            &Nonce::try_from(&nonce[..]).map_err(|_| "nonce length")?,
            Payload {
                msg: secret,
                aad: &aad,
            },
        )
        .map_err(|_| "encryption failed")?;
    body.extend_from_slice(&nonce);
    body.extend_from_slice(&ct);
    a.body = body;
    Ok(a)
}

pub fn open(a: &Armored, pass: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
    let b = &a.body;
    if a.label != LABEL_ENCRYPTED || b.len() < 4 + 4 + 4 + 1 + 16 + 12 + 16 || &b[..4] != MAGIC {
        return Err("not a Kagi encrypted private key".into());
    }
    let m_kib = u32::from_be_bytes([b[4], b[5], b[6], b[7]]);
    let t = u32::from_be_bytes([b[8], b[9], b[10], b[11]]);
    let p = b[12];
    if m_kib < MIN_KDF.m_kib || t < MIN_KDF.t || p < MIN_KDF.p || m_kib > 4 * 1024 * 1024 || t > 64
    {
        return Err("key file KDF parameters are out of the accepted range".into());
    }
    let salt = &b[13..29];
    let nonce = &b[29..41];
    let mut aad = b[..29].to_vec();
    aad.extend_from_slice(&a.header_bytes());
    let key = derive(pass, salt, KdfParams { m_kib, t, p })?;
    let pt = Aes256Gcm::new_from_slice(&key[..])
        .map_err(|_| "cipher init")?
        .decrypt(
            &Nonce::try_from(nonce).map_err(|_| "nonce length")?,
            Payload {
                msg: &b[41..],
                aad: &aad,
            },
        )
        .map_err(|_| "wrong passphrase, or the key file was modified")?;
    Ok(Zeroizing::new(pt))
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAST: KdfParams = KdfParams {
        m_kib: 19 * 1024,
        t: 2,
        p: 1,
    };

    #[test]
    fn roundtrip_and_tamper() {
        let h = vec![("Created".to_string(), "2026-12-06T00:00:00Z".to_string())];
        let a = seal(b"secret key bytes", b"correct horse battery", h, FAST).unwrap();
        assert_eq!(
            &open(&a, b"correct horse battery").unwrap()[..],
            b"secret key bytes"
        );
        assert!(open(&a, b"wrong passphrase!!").is_err());
        let mut b = a.clone();
        b.headers[0].1 = "2020-01-01T00:00:00Z".into();
        assert!(open(&b, b"correct horse battery").is_err());
        let mut c = a.clone();
        c.body[4..8].copy_from_slice(&(20 * 1024u32).to_be_bytes());
        assert!(open(&c, b"correct horse battery").is_err());
        let mut d = a;
        d.body[8..12].copy_from_slice(&1u32.to_be_bytes());
        assert!(open(&d, b"correct horse battery").is_err());
        assert!(seal(b"x", b"short", vec![], FAST).is_err());
    }
}
