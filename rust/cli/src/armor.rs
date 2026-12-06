// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! PEM-style armor with `Key: value` headers.
//!
//! ```text
//! -----BEGIN KAGI <LABEL>-----
//! Header: value
//!
//! base64...
//! -----END KAGI <LABEL>-----
//! ```

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Armored {
    pub label: String,
    pub headers: Vec<(String, String)>,
    pub body: Vec<u8>,
}

impl Armored {
    pub fn header(&self, key: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(key))
            .map(|(_, v)| v.as_str())
    }

    /// The canonical header block, used as AEAD associated data so headers
    /// on an encrypted key cannot be changed without detection.
    pub fn header_bytes(&self) -> Vec<u8> {
        let mut out = format!("KAGI {}\n", self.label).into_bytes();
        for (k, v) in &self.headers {
            out.extend_from_slice(format!("{k}: {v}\n").as_bytes());
        }
        out
    }
}

pub fn encode(a: &Armored) -> String {
    let mut s = format!("-----BEGIN KAGI {}-----\n", a.label);
    for (k, v) in &a.headers {
        s.push_str(&format!("{k}: {v}\n"));
    }
    if !a.headers.is_empty() {
        s.push('\n');
    }
    let b64 = STANDARD.encode(&a.body);
    for chunk in b64.as_bytes().chunks(64) {
        s.push_str(std::str::from_utf8(chunk).unwrap_or_default());
        s.push('\n');
    }
    s.push_str(&format!("-----END KAGI {}-----\n", a.label));
    s
}

pub fn decode(text: &str) -> Result<Armored, String> {
    let mut lines = text.lines().map(str::trim_end);
    let first = lines
        .by_ref()
        .find(|l| !l.is_empty())
        .ok_or("empty armor")?;
    let label = first
        .strip_prefix("-----BEGIN KAGI ")
        .and_then(|l| l.strip_suffix("-----"))
        .ok_or("not a KAGI armored file")?
        .to_string();
    let end = format!("-----END KAGI {label}-----");
    let mut headers = Vec::new();
    let mut b64 = String::new();
    let mut in_headers = true;
    let mut ended = false;
    for l in lines {
        if l == end {
            ended = true;
            break;
        }
        if in_headers {
            if l.is_empty() {
                in_headers = false;
                continue;
            }
            if let Some((k, v)) = l.split_once(": ") {
                headers.push((k.to_string(), v.to_string()));
                continue;
            }
            in_headers = false;
        }
        b64.push_str(l.trim());
    }
    if !ended {
        return Err("missing armor end line".into());
    }
    let body = STANDARD.decode(b64).map_err(|_| "bad base64 in armor")?;
    Ok(Armored {
        label,
        headers,
        body,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip() {
        let a = Armored {
            label: "PUBLIC KEY".into(),
            headers: vec![("Suite".into(), "X-Wing".into())],
            body: (0..200u8).collect(),
        };
        assert_eq!(decode(&encode(&a)).unwrap(), a);
        let b = Armored {
            headers: vec![],
            ..a
        };
        assert_eq!(decode(&encode(&b)).unwrap(), b);
        assert!(decode("garbage").is_err());
        assert!(decode("-----BEGIN KAGI X-----\nAAAA\n").is_err());
    }
}
