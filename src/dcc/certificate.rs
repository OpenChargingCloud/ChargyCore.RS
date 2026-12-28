/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Reading a certificate and checking who signed it.

use super::document::{self, Element, DCC};
use super::keys::{Algorithm, Key};
use super::signature::{verify_xml, Failure, Keys, Outcome, SignaturePolicy};
use super::{consistency, validation, Certificate, TrustPolicy, TrustedKey};
use crate::bytes::{from_hex, sha256, to_hex};
use crate::error::Error;
use crate::json::{json, Value};

pub fn finding(code: &str, severity: &str, details: String) -> Value {
    json!({ "code": code, "severity": severity, "details": details })
}

/// How the certificate is signed.
enum Signed {
    /// The document an XML signature is about.
    Xml(String),
}

/// A certificate which has been read, whatever it is worth.
pub struct Document {
    pub sha256: String,
    /// Otherwise the reason why it is none.
    pub root: Result<Element, String>,
    signed: Signed,
}

/// The text of an XML document, without its byte order mark.
fn text_of(data: &[u8]) -> String {
    let text = String::from_utf8_lossy(data);
    text.strip_prefix('\u{feff}').unwrap_or(&text).to_string()
}

pub fn is_root(root: &Element) -> bool {
    root.name.is(DCC, "digitalCalibrationCertificate")
}

pub fn is_xml(text: &str) -> bool {
    text.trim_start().starts_with('<') && text.contains("digitalCalibrationCertificate") && document::parse(text).is_ok_and(|root| is_root(&root))
}

impl Document {
    pub fn new(data: &[u8], allow_final: bool) -> Self {
        let text = text_of(data);
        let root = document::parse(&text).and_then(|root| validation::validate(&root, allow_final).map(|()| root))
            .map_err(|error| format!("DCC failed PTB v3.4.0 / D-SI v2.3.0 XSD validation: {}", error.message()))
            .and_then(|root| match consistency::check(&root) {
                Ok(()) => Ok(root),
                Err(_) => Err("DCC XML could not be parsed into a DigitalCalibrationCertificate domain model.".to_string()),
            });
        Self { sha256: to_hex(&sha256(data)), root, signed: Signed::Xml(text) }
    }

    fn check(&self, keys: Keys<'_>, policy: SignaturePolicy) -> Outcome {
        match &self.signed {
            Signed::Xml(text) => verify_xml(text, keys, policy),
        }
    }

    /// The identifications of all devices the certificate is about.
    pub fn identifications(&self) -> Vec<String> {
        let Some(items) = self.root.as_ref().ok().and_then(|root| root.dcc("administrativeData")?.dcc("items")) else { return Vec::new() };
        identifications(items).chain(all_items(items).into_iter().flat_map(identifications)).collect()
    }
}

pub fn identifications(element: &Element) -> impl Iterator<Item = String> + '_ {
    let list = element.dcc("identifications").into_iter().flat_map(|list| list.all(DCC, "identification"));
    list.filter_map(|entry| Some(entry.dcc("value")?.text().trim().to_string()))
}

/// Every item followed by its parts.
pub fn all_items<'a>(list: &'a Element) -> Vec<&'a Element> {
    let parts = |item: &'a Element| std::iter::once(item).chain(item.dcc("subItems").map(all_items).unwrap_or_default());
    list.all(DCC, "item").flat_map(parts).collect()
}

/// The keys of the policy, and what is wrong with the others.
pub struct Trust<'a> {
    pub policy: &'a TrustPolicy,
    keys: Vec<Key>,
    pub errors: Vec<Value>,
}

impl TrustedKey {
    fn import(&self) -> Result<Key, String> {
        let name = self.key_id.as_deref().unwrap_or(&self.algorithm);
        let hex = |text: &str| from_hex(text.trim());
        let algorithm = || Algorithm::from_id(&self.algorithm).ok_or_else(|| Error::new(format!("Unknown algorithm '{}'", self.algorithm)));
        let key = match (&self.spki_hex, &self.public_key_pem, &self.raw_public_key_hex) {
            (Some(spki), ..) => algorithm().and_then(|algorithm| Key::from_spki(algorithm, &hex(spki)?)),
            (_, Some(pem), _) => algorithm().and_then(|algorithm| Key::from_pem(algorithm, pem)),
            (.., Some(raw)) => algorithm().and_then(|algorithm| Key::from_raw(algorithm, &hex(raw)?)),
            _ => return Err(format!("Trusted key descriptor '{name}' specifies neither spkiHex, publicKeyPem, nor rawPublicKeyHex.")),
        };
        key.map_err(|error| format!("Failed to import trusted DCC key '{name}': {}", error.message()))
    }
}

impl<'a> Trust<'a> {
    pub fn new(policy: &'a TrustPolicy) -> Self {
        let (mut keys, mut errors) = (Vec::new(), Vec::new());
        for key in &policy.trusted_keys {
            match key.import() {
                Ok(key) => keys.push(key),
                Err(reason) => errors.push(finding("DCC_TRUST_KEY_INVALID", "error", reason)),
            }
        }
        Self { policy, keys, errors }
    }

    pub fn load(&self, certificate: &Certificate) -> Document {
        Document::new(&certificate.data, self.policy.allow_final_release_version)
    }

    /// The statement about the signer when nothing is known about him.
    pub fn unknown_signer(&self) -> &'static str {
        if self.keys.is_empty() { "noTrustAnchors" } else { "unknown" }
    }
}

/// What the signatures are worth.
pub struct Signature {
    pub integrity: &'static str,
    pub signer: &'static str,
    pub is_policy_satisfied: bool,
    pub outcome: Outcome,
}

impl Signature {
    pub fn is_trusted(&self) -> bool {
        self.integrity == "intact" && self.signer == "trusted" && self.is_policy_satisfied
    }

    pub fn check(document: &Document, trust: &Trust<'_>, findings: &mut Vec<Value>) -> Self {
        let label = match document.signed {
            Signed::Xml(_) => "DCC XMLDSig",
        };
        let mut report = |code, severity, details: String| findings.push(finding(code, severity, details));
        let signer = trust.unknown_signer();
        let of = |integrity| Self { integrity, signer, is_policy_satisfied: false, outcome: Outcome::default() };
        let embedded = || document.check(Keys::Embedded, SignaturePolicy::default());

        let outcome = if trust.keys.is_empty() { embedded() } else { document.check(Keys::Trusted(&trust.keys), trust.policy.signature_policy) };
        let Some(failure) = &outcome.failure else {
            if trust.keys.is_empty() {
                let details = "signature is mathematically intact, but no trusted laboratory public keys are configured (no TOFU).";
                report("DCC_NO_TRUST_ANCHORS", "informational", format!("{label} {details}"));
                return Self { outcome, ..of("intact") };
            }
            return Self { integrity: "intact", signer: "trusted", is_policy_satisfied: true, outcome };
        };
        let unchecked = |reason: &Failure| format!("{label} signature could not be checked: {reason}");
        match failure {
            Failure::Unsigned => {
                let details = "Digital Calibration Certificate carries no W3C XMLDSig signature.";
                report("DCC_UNSIGNED", "error", details.into());
                of("unsigned")
            }
            Failure::UnsupportedAlgorithm(_) if trust.keys.is_empty() => {
                report("DCC_NO_TRUST_ANCHORS", "informational", unchecked(failure));
                of("notCheckable")
            }
            Failure::UnsupportedAlgorithm(_) => {
                report("DCC_UNTRUSTED_SIGNER", "warning", unchecked(failure));
                of("notCheckable")
            }
            Failure::NoEmbeddedKey if trust.keys.is_empty() => {
                let details = "signature could not be checked because neither trusted laboratory keys nor an embedded public key are present.";
                report("DCC_NO_TRUST_ANCHORS", "informational", format!("{label} {details}"));
                of("notCheckable")
            }
            _ if trust.keys.is_empty() => {
                report("DCC_SIGNATURE_INVALID", "error", format!("{label} verification failed: {failure}"));
                report("DCC_NO_TRUST_ANCHORS", "informational", "No trusted laboratory public keys are configured (no TOFU).".into());
                of("invalid")
            }
            Failure::PolicyNotSatisfied => {
                report("DCC_SIGNATURE_POLICY_UNSATISFIED", "error", format!("{label} verification failed: {failure}"));
                let outcome = Outcome { algorithms: outcome.algorithms, ..Outcome::default() };
                Self { integrity: "intact", signer: "trusted", is_policy_satisfied: false, outcome }
            }
            Failure::NoMatchingKey => {
                // Signed by someone else, or forged?
                let probe = embedded();
                match &probe.failure {
                    None => {
                        let details = "signature is intact, but the signing key is not in the caller's trusted laboratory key set.";
                        report("DCC_UNTRUSTED_SIGNER", "warning", format!("{label} {details}"));
                        Self { outcome: probe, ..of("intact") }
                    }
                    Some(Failure::NoEmbeddedKey) => {
                        let details = "signature did not match any configured laboratory key and carries no embedded public key.";
                        report("DCC_UNTRUSTED_SIGNER", "warning", format!("{label} {details}"));
                        of("notCheckable")
                    }
                    Some(_) => {
                        report("DCC_SIGNATURE_INVALID", "error", format!("{label} verification failed: {failure}"));
                        of("invalid")
                    }
                }
            }
            _ => {
                report("DCC_SIGNATURE_INVALID", "error", format!("{label} verification failed: {failure}"));
                of("invalid")
            }
        }
    }
}
