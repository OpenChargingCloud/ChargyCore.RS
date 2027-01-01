/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Digital calibration certificates (DCC) of the energy meters.

mod balance;
mod certificate;
mod checks;
mod consistency;
mod cose;
mod document;
mod keys;
mod mcbor;
mod mcbor_si;
mod profile;
mod quantity;
mod schema;
mod session;
mod signature;
mod slh_dsa;
mod validation;

use crate::error::{bail, Result};
use crate::json::{JsonExt, Value};
pub(crate) use session::verify_session;
pub use signature::SignaturePolicy;

/// A certificate, as XML or as metrological CBOR.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Certificate {
    pub name: Option<String>,
    pub data: Vec<u8>,
}

/// A public key of a calibration laboratory. One of the three notations of the
/// key is needed.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct TrustedKey {
    pub key_id: Option<String>,
    pub laboratory_code: Option<String>,
    /// `p256`, `ed25519`, `ml-dsa-65`, `mldsa65-ecdsa-p256-sha512`...
    pub algorithm: String,
    /// The `SubjectPublicKeyInfo`.
    pub spki_hex: Option<String>,
    pub public_key_pem: Option<String>,
    pub raw_public_key_hex: Option<String>,
}

/// Which certificates are known and whose signatures are accepted. Without
/// trusted keys the certificates are checked, but nothing they say is trusted.
#[derive(Debug, Clone)]
pub struct TrustPolicy {
    pub certificates: Vec<Certificate>,
    pub trusted_keys: Vec<TrustedKey>,
    pub signature_policy: SignaturePolicy,
    /// Accept the final version number of the schema next to the release
    /// candidate it equals.
    pub allow_final_release_version: bool,
    pub max_calibration_age_days: Option<f64>,
    /// The certificate has to name the firmware of the meter.
    pub require_firmware_match: bool,
}

impl Default for TrustPolicy {
    fn default() -> Self {
        Self {
            certificates: Vec::new(),
            trusted_keys: Vec::new(),
            signature_policy: SignaturePolicy::default(),
            allow_final_release_version: true,
            max_calibration_age_days: None,
            require_firmware_match: false,
        }
    }
}

impl TrustPolicy {
    /// Reads a policy in its JSON notation.
    pub fn from_json(policy: &Value) -> Result<Self> {
        let text = |value: &Value, key: &str| value.str_at(key).map(ToString::to_string);
        // A policy with a mistake must not turn into a weaker one.
        for list in ["certificates", "trustedKeys"] {
            if policy.get(list).is_some_and(|value| !value.is_array() && !value.is_null()) {
                bail!("'{list}' is not a list");
            }
        }
        Ok(Self {
            certificates: policy.items("certificates")
                .map(|entry| Certificate { name: text(entry, "name"), data: text(entry, "xml").unwrap_or_default().into_bytes() })
                .collect(),
            trusted_keys: policy.items("trustedKeys").map(|key| TrustedKey {
                key_id: text(key, "keyId"),
                laboratory_code: text(key, "laboratoryCode"),
                algorithm: text(key, "algorithm").unwrap_or_default(),
                spki_hex: text(key, "spkiHex"),
                public_key_pem: text(key, "publicKeyPem"),
                raw_public_key_hex: text(key, "rawPublicKeyHex"),
            }).collect(),
            signature_policy: match policy.get("signaturePolicy") {
                None | Some(Value::Null) => SignaturePolicy::default(),
                Some(name) => match name.as_str() {
                    Some("RequireAllPresentValid") => SignaturePolicy::RequireAllPresentValid,
                    Some("RequireHybrid") => SignaturePolicy::RequireHybrid,
                    Some("RequirePostQuantum") => SignaturePolicy::RequirePostQuantum,
                    _ => bail!("Unknown signature policy '{name}'"),
                },
            },
            allow_final_release_version: policy.bool_at("allowFinalReleaseVersion").unwrap_or(true),
            max_calibration_age_days: policy.num_at("maxCalibrationAgeDays"),
            require_firmware_match: policy.bool_at("requireFirmwareMatch").unwrap_or(false),
        })
    }
}

pub(crate) fn is_certificate_xml(text: &str) -> bool {
    certificate::is_xml(text)
}

pub(crate) fn is_certificate_mcbor(data: &[u8]) -> bool {
    certificate::binary(data).is_some_and(|data| certificate::translated(&data).is_ok())
}

#[cfg(test)]
mod certificate_tests;
#[cfg(test)]
mod tests;
