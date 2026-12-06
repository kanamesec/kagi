// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2026 Mohammad Saad
//! Crypto-agility policy: which suites are allowed, enforced on every
//! command. Change the policy file, not the code, to move between suites.
//!
//! ```json
//! {
//!   "version": 1,
//!   "name": "default",
//!   "min_level": 3,
//!   "allowed_kems": ["X-Wing", "MLKEM1024-P384"],
//!   "allowed_signatures": ["MLDSA65-Ed25519"],
//!   "require_encrypted_private_keys": true,
//!   "max_key_age_days": 730
//! }
//! ```

use kagi::kem::Kem;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub version: u32,
    pub name: String,
    pub min_level: u8,
    pub allowed_kems: Vec<String>,
    pub allowed_signatures: Vec<String>,
    pub require_encrypted_private_keys: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_key_age_days: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub notes: Vec<String>,
}

pub const SIG_MLDSA65_ED25519: &str = "MLDSA65-Ed25519";

pub fn kem_name(k: Kem) -> &'static str {
    match k {
        Kem::XWing => "X-Wing",
        Kem::MlKem1024P384 => "MLKEM1024-P384",
    }
}

pub fn kem_from_name(s: &str) -> Option<Kem> {
    match s.to_ascii_lowercase().replace(['_', ' '], "-").as_str() {
        "x-wing" | "xwing" | "mlkem768-x25519" | "l3" | "level3" => Some(Kem::XWing),
        "mlkem1024-p384" | "l5" | "level5" => Some(Kem::MlKem1024P384),
        _ => None,
    }
}

impl Policy {
    pub fn profile(name: &str) -> Option<Policy> {
        Some(match name {
            "default" => Policy {
                version: 1,
                name: "default".into(),
                min_level: 3,
                allowed_kems: vec!["X-Wing".into(), "MLKEM1024-P384".into()],
                allowed_signatures: vec![SIG_MLDSA65_ED25519.into()],
                require_encrypted_private_keys: true,
                max_key_age_days: Some(730),
                notes: vec![],
            },
            "level5" => Policy {
                version: 1,
                name: "level5".into(),
                min_level: 5,
                allowed_kems: vec!["MLKEM1024-P384".into()],
                allowed_signatures: vec![],
                require_encrypted_private_keys: true,
                max_key_age_days: Some(365),
                notes: vec![
                    "No Level 5 signature suite is available in the Rust CLI yet \
                     (ML-DSA-87 + Ed448 is Python-only); signing is refused under this policy."
                        .into(),
                ],
            },
            "cnsa2-transition" => Policy {
                version: 1,
                name: "cnsa2-transition".into(),
                min_level: 5,
                allowed_kems: vec!["MLKEM1024-P384".into()],
                allowed_signatures: vec![],
                require_encrypted_private_keys: true,
                max_key_age_days: Some(365),
                notes: vec![
                    "CNSA 2.0 names ML-KEM-1024 and ML-DSA-87. MLKEM1024-P384 pairs \
                     ML-KEM-1024 with P-384 (CNSA 1.0) as a transition hybrid; confirm with \
                     your accreditor that a hybrid is acceptable for your system."
                        .into(),
                    "Kagi's composite signature (ML-DSA-65 + Ed25519) is not CNSA 2.0; \
                     signing is refused under this policy."
                        .into(),
                    "This is not a CNSA 2.0 certification. CNSA 2.0 also requires \
                     NIST-validated (CMVP) implementations."
                        .into(),
                ],
            },
            _ => return None,
        })
    }

    pub fn validate(&self) -> Result<(), String> {
        if self.version != 1 {
            return Err(format!("unsupported policy version {}", self.version));
        }
        if !matches!(self.min_level, 1..=5) {
            return Err("min_level must be 1..5".into());
        }
        for k in &self.allowed_kems {
            kem_from_name(k).ok_or_else(|| format!("unknown KEM in policy: {k}"))?;
        }
        for s in &self.allowed_signatures {
            if s != SIG_MLDSA65_ED25519 {
                return Err(format!("unknown signature suite in policy: {s}"));
            }
        }
        Ok(())
    }

    pub fn check_kem(&self, k: Kem) -> Result<(), String> {
        if k.nist_level() < self.min_level {
            return Err(format!(
                "policy '{}' requires NIST level {} or higher; {} is level {}",
                self.name,
                self.min_level,
                kem_name(k),
                k.nist_level()
            ));
        }
        if !self
            .allowed_kems
            .iter()
            .any(|a| kem_from_name(a) == Some(k))
        {
            return Err(format!(
                "policy '{}' does not allow {}",
                self.name,
                kem_name(k)
            ));
        }
        Ok(())
    }

    pub fn check_signature(&self) -> Result<(), String> {
        if 3 < self.min_level {
            return Err(format!(
                "policy '{}' requires NIST level {}; the composite ML-DSA-65 + Ed25519 signature is level 3",
                self.name, self.min_level
            ));
        }
        if !self
            .allowed_signatures
            .iter()
            .any(|s| s == SIG_MLDSA65_ED25519)
        {
            return Err(format!(
                "policy '{}' does not allow {}",
                self.name, SIG_MLDSA65_ED25519
            ));
        }
        Ok(())
    }

    pub fn check_age(&self, created_unix: Option<u64>, now_unix: u64) -> Result<(), String> {
        let (Some(max), Some(c)) = (self.max_key_age_days, created_unix) else {
            return Ok(());
        };
        let age_days = now_unix.saturating_sub(c) / 86_400;
        if age_days > u64::from(max) {
            return Err(format!(
                "key is {age_days} days old; policy '{}' allows {max}. Rotate it.",
                self.name
            ));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profiles_validate_and_enforce() {
        for n in ["default", "level5", "cnsa2-transition"] {
            Policy::profile(n).unwrap().validate().unwrap();
        }
        let d = Policy::profile("default").unwrap();
        assert!(d.check_kem(Kem::XWing).is_ok() && d.check_signature().is_ok());
        let l5 = Policy::profile("level5").unwrap();
        assert!(l5.check_kem(Kem::XWing).is_err());
        assert!(l5.check_kem(Kem::MlKem1024P384).is_ok());
        assert!(l5.check_signature().is_err());
        assert!(d.check_age(Some(0), 731 * 86_400).is_err());
        assert!(d.check_age(Some(0), 700 * 86_400).is_ok());
        let mut bad = d.clone();
        bad.allowed_kems.push("RSA".into());
        assert!(bad.validate().is_err());
        let j = serde_json::to_string(&d).unwrap();
        assert_eq!(serde_json::from_str::<Policy>(&j).unwrap(), d);
        assert!(serde_json::from_str::<Policy>(r#"{"version":1,"oops":1}"#).is_err());
    }
}
