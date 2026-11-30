// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! DNA-style rendering for human-readable fingerprints.
//!
//! **Not a cryptographic primitive.** A 2-bit alphabet (00=A, 01=C, 10=G,
//! 11=T) and a codon display format, so two people can compare a short
//! fingerprint by eye. Matches `rasen.dna` in the Python reference.

const BASES: [char; 4] = ['A', 'C', 'G', 'T'];

/// Four bases per byte, most significant bits first.
pub fn encode(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 4);
    for b in data {
        for shift in [6, 4, 2, 0] {
            s.push(BASES[usize::from((b >> shift) & 3)]);
        }
    }
    s
}

/// Inverse of [`encode`]. Ignores `-` and spaces; case-insensitive.
pub fn decode(dna: &str) -> Option<Vec<u8>> {
    let s: Vec<u8> = dna
        .bytes()
        .filter(|c| *c != b'-' && *c != b' ')
        .map(|c| c.to_ascii_uppercase())
        .collect();
    if !s.len().is_multiple_of(4) {
        return None;
    }
    s.chunks(4)
        .map(|q| {
            q.iter().try_fold(0u8, |v, c| {
                let bits = match c {
                    b'A' => 0,
                    b'C' => 1,
                    b'G' => 2,
                    b'T' => 3,
                    _ => return None,
                };
                Some((v << 2) | bits)
            })
        })
        .collect()
}

/// Codons (three bases) joined by `-`, `per_line` codons per line.
pub fn codons(data: &[u8], per_line: usize) -> String {
    let dna = encode(data);
    let groups: Vec<&str> = dna
        .as_bytes()
        .chunks(3)
        .map(|c| core::str::from_utf8(c).expect("ASCII"))
        .collect();
    groups
        .chunks(per_line.max(1))
        .map(|line| line.join("-"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// A short DNA rendering of `SHA3-256(data)[..n_bytes]`, for display only.
pub fn fingerprint(data: &[u8], n_bytes: usize) -> String {
    let d = crate::common::sha3_256(data);
    codons(&d[..n_bytes.min(32)], 4)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let data: Vec<u8> = (0..=255).collect();
        assert_eq!(decode(&encode(&data)).unwrap(), data);
        assert_eq!(encode(&[0x1b]), "ACGT");
        assert_eq!(decode("acg-t").unwrap(), vec![0x1b]);
        assert!(decode("ACGX").is_none());
        assert!(decode("ACG").is_none());
    }
}
