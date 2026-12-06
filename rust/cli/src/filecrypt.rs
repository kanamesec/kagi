// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Streaming file encryption over HPKE.
//!
//! ```text
//! header = "KGF1" || kem_id (u16) || kdf_id (u16) || aead_id (u16) || chunk (u32)
//! file   = header || enc || C_0 || C_1 || ... || C_n
//! info   = "kagi-file/v1" || header || user_info
//! C_i    = HPKE Seal(P_i, aad = u64(i) || u8(final))     |P_i| = chunk, except the last
//! ```
//!
//! Chunks are bound to their position by the HPKE sequence number and the
//! AAD; the last one carries `final = 1`, so dropping, reordering or
//! truncating chunks fails to decrypt. Decryption writes to a temporary file
//! that is renamed into place only after the final chunk verifies.

use std::io::{Read, Write};

use kagi::hpke::{self, Suite};
use kagi::kem::{self, Kem};
use kagi::provider::Decapsulator;

pub const MAGIC: &[u8; 4] = b"KGF1";
pub const DEFAULT_CHUNK: u32 = 64 * 1024;
const TAG: usize = 16;
const HEADER_LEN: usize = 4 + 2 + 2 + 2 + 4;
const MAX_CHUNK: u32 = 16 * 1024 * 1024;

fn info_for(header: &[u8], user_info: &[u8]) -> Vec<u8> {
    let mut v = b"kagi-file/v1".to_vec();
    v.extend_from_slice(header);
    v.extend_from_slice(user_info);
    v
}

fn aad(i: u64, last: bool) -> [u8; 9] {
    let mut a = [0u8; 9];
    a[..8].copy_from_slice(&i.to_be_bytes());
    a[8] = u8::from(last);
    a
}

/// Read up to `buf.len()` bytes, stopping only at EOF.
fn read_full<R: Read>(r: &mut R, buf: &mut [u8]) -> std::io::Result<usize> {
    let mut n = 0;
    while n < buf.len() {
        match r.read(&mut buf[n..]) {
            Ok(0) => break,
            Ok(k) => n += k,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            Err(e) => return Err(e),
        }
    }
    Ok(n)
}

pub fn encrypt<R: Read, W: Write>(
    pk: &kem::PublicKey,
    suite: Suite,
    user_info: &[u8],
    chunk: u32,
    input: &mut R,
    out: &mut W,
) -> Result<u64, String> {
    if chunk == 0 || chunk > MAX_CHUNK {
        return Err("chunk size out of range".into());
    }
    let mut header = MAGIC.to_vec();
    header.extend_from_slice(&suite.kem().id().to_be_bytes());
    header.extend_from_slice(&suite.kdf().to_be_bytes());
    header.extend_from_slice(&suite.aead().to_be_bytes());
    header.extend_from_slice(&chunk.to_be_bytes());
    let (enc, mut tx) = hpke::setup_sender(pk, &info_for(&header, user_info), suite)
        .map_err(|e| format!("encryption setup failed: {e}"))?;
    out.write_all(&header).map_err(|e| e.to_string())?;
    out.write_all(&enc).map_err(|e| e.to_string())?;
    let n = chunk as usize;
    let mut cur = vec![0u8; n];
    let mut next = vec![0u8; n];
    let mut len = read_full(input, &mut cur).map_err(|e| e.to_string())?;
    let mut i = 0u64;
    let mut total = 0u64;
    loop {
        // Look ahead so the last chunk is known before it is sealed.
        let next_len = if len == n {
            read_full(input, &mut next).map_err(|e| e.to_string())?
        } else {
            0
        };
        let last = next_len == 0;
        let ct = tx
            .seal(&cur[..len], &aad(i, last))
            .map_err(|e| format!("seal failed: {e}"))?;
        out.write_all(&ct).map_err(|e| e.to_string())?;
        total += len as u64;
        if last {
            break;
        }
        std::mem::swap(&mut cur, &mut next);
        len = next_len;
        i += 1;
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok(total)
}

pub struct Header {
    pub suite: Suite,
    pub chunk: u32,
}

pub fn read_header<R: Read>(input: &mut R) -> Result<(Header, Vec<u8>), String> {
    let mut h = [0u8; HEADER_LEN];
    if read_full(input, &mut h).map_err(|e| e.to_string())? != HEADER_LEN || &h[..4] != MAGIC {
        return Err("not a Kagi encrypted file".into());
    }
    let kem = Kem::from_id(u16::from_be_bytes([h[4], h[5]])).ok_or("unknown KEM in file")?;
    let suite = Suite::new(
        kem,
        u16::from_be_bytes([h[6], h[7]]),
        u16::from_be_bytes([h[8], h[9]]),
    )
    .map_err(|_| "unsupported HPKE suite in file")?;
    let chunk = u32::from_be_bytes([h[10], h[11], h[12], h[13]]);
    if chunk == 0 || chunk > MAX_CHUNK {
        return Err("chunk size out of range".into());
    }
    Ok((Header { suite, chunk }, h.to_vec()))
}

pub fn decrypt<D: Decapsulator + ?Sized, R: Read, W: Write>(
    dec: &D,
    user_info: &[u8],
    input: &mut R,
    out: &mut W,
) -> Result<(Header, u64), String> {
    const FAIL: &str =
        "decryption failed: wrong key, wrong --info, or the file was modified or truncated";
    let (hdr, header) = read_header(input)?;
    let mut enc = vec![0u8; hdr.suite.kem().ciphertext_len()];
    if read_full(input, &mut enc).map_err(|e| e.to_string())? != enc.len() {
        return Err(FAIL.into());
    }
    let mut rx = hpke::setup_receiver_with(dec, &enc, &info_for(&header, user_info), hdr.suite)
        .map_err(|_| FAIL)?;
    let n = hdr.chunk as usize + TAG;
    let mut cur = vec![0u8; n];
    let mut next = vec![0u8; n];
    let mut len = read_full(input, &mut cur).map_err(|e| e.to_string())?;
    let mut i = 0u64;
    let mut total = 0u64;
    loop {
        let next_len = if len == n {
            read_full(input, &mut next).map_err(|e| e.to_string())?
        } else {
            0
        };
        let last = next_len == 0;
        if len < TAG {
            return Err(FAIL.into());
        }
        let pt = rx.open(&cur[..len], &aad(i, last)).map_err(|_| FAIL)?;
        out.write_all(&pt).map_err(|e| e.to_string())?;
        total += pt.len() as u64;
        if last {
            break;
        }
        std::mem::swap(&mut cur, &mut next);
        len = next_len;
        i += 1;
    }
    out.flush().map_err(|e| e.to_string())?;
    Ok((hdr, total))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn roundtrip(size: usize, chunk: u32, s: Suite) {
        let (pk, sk) = kem::keygen(s.kem());
        let data: Vec<u8> = (0..size).map(|i| (i * 31 % 251) as u8).collect();
        let mut ct = Vec::new();
        encrypt(&pk, s, b"ctx", chunk, &mut &data[..], &mut ct).unwrap();
        let mut pt = Vec::new();
        decrypt(&sk, b"ctx", &mut &ct[..], &mut pt).unwrap();
        assert_eq!(pt, data);
        // Wrong info.
        assert!(decrypt(&sk, b"other", &mut &ct[..], &mut Vec::new()).is_err());
        // Truncation at every chunk boundary and in the middle.
        let body = HEADER_LEN + s.kem().ciphertext_len();
        let step = chunk as usize + TAG;
        let mut cut = body;
        while cut < ct.len() {
            assert!(
                decrypt(&sk, b"ctx", &mut &ct[..cut], &mut Vec::new()).is_err(),
                "cut {cut}"
            );
            cut += step;
        }
        assert!(decrypt(&sk, b"ctx", &mut &ct[..ct.len() - 1], &mut Vec::new()).is_err());
        // A flipped bit anywhere fails.
        for pos in [0, 5, body - 1, body, ct.len() - 1] {
            let mut bad = ct.clone();
            bad[pos] ^= 1;
            assert!(
                decrypt(&sk, b"ctx", &mut &bad[..], &mut Vec::new()).is_err(),
                "pos {pos}"
            );
        }
        // Appending data fails.
        let mut longer = ct.clone();
        longer.extend_from_slice(&[0u8; 40]);
        assert!(decrypt(&sk, b"ctx", &mut &longer[..], &mut Vec::new()).is_err());
    }

    #[test]
    fn roundtrips_and_tampering() {
        for s in [hpke::LEVEL3, hpke::LEVEL5] {
            for size in [0, 1, 99, 100, 101, 1000] {
                roundtrip(size, 100, s);
            }
        }
    }

    #[test]
    fn reordered_chunks_fail() {
        let s = hpke::LEVEL3;
        let (pk, sk) = kem::keygen(s.kem());
        let data = vec![7u8; 300];
        let mut ct = Vec::new();
        encrypt(&pk, s, b"", 100, &mut &data[..], &mut ct).unwrap();
        let body = HEADER_LEN + s.kem().ciphertext_len();
        let step = 116;
        let mut swapped = ct.clone();
        let (a, b) = (body, body + step);
        let c0 = ct[a..a + step].to_vec();
        let c1 = ct[b..b + step].to_vec();
        swapped[a..a + step].copy_from_slice(&c1);
        swapped[b..b + step].copy_from_slice(&c0);
        assert!(decrypt(&sk, b"", &mut &swapped[..], &mut Vec::new()).is_err());
    }
}
