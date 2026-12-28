/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Reading a certificate and checking who signed it.

use std::borrow::Cow;

use metrological_cbor::CborValue;

use super::document::{self, Element, DCC};
use super::keys::{Algorithm, Key};
use super::signature::{verify_xml, Failure, Keys, Outcome, SignaturePolicy};
use super::mcbor::{self, Translated};
use super::{consistency, cose, validation, Certificate, TrustPolicy, TrustedKey};
use crate::bytes::{from_hex, sha256, to_hex};
use crate::error::{bail, Error};
use crate::json::{json, Value};

pub fn finding(code: &str, severity: &str, details: String) -> Value {
    json!({ "code": code, "severity": severity, "details": details })
}

/// How the certificate is signed.
enum Signed {
    /// The document an XML signature is about.
    Xml(String),
    /// The same, for a binary certificate which was made from a signed document.
    Preserved(String),
    Cose(Vec<u8>),
    Nothing,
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

/// The bytes of a binary certificate, which may also be written in hexadecimal notation.
pub fn binary(data: &[u8]) -> Option<Cow<'_, [u8]>> {
    if let Some(hex) = data.strip_prefix(b"mcbor-hex:") {
        let hex = std::str::from_utf8(hex).ok()?.trim();
        return from_hex(hex).ok().filter(|bytes| bytes.len() > 1).map(Cow::Owned);
    }
    (data.starts_with(&[0xD8, 0x62]) || data.starts_with(&[0xD9, 0xD9, 0xF7])).then_some(Cow::Borrowed(data))
}

/// Translates a binary certificate into its XML form.
pub fn translated(data: &[u8]) -> Result<(Translated, bool), Error> {
    let root = mcbor::decode(data)?;
    if let CborValue::Tag(mcbor::SELF_DESCRIBED, inner) = &root {
        if matches!(**inner, CborValue::Map(_)) {
            return Ok((mcbor::translate_root(inner)?, false));
        }
    }
    match cose::payload(root)? {
        Some(payload) => Ok((mcbor::translate(&payload)?, true)),
        None => bail!("Neither a certificate nor a signed one"),
    }
}

/// Reads the XML form. The first reason is about the text, the second one about its meaning.
fn read(xml: &str, allow_final: bool) -> Result<Element, [Option<Error>; 2]> {
    let root = document::parse(xml).map_err(|error| [Some(error), None])?;
    validation::validate(&root, allow_final).map_err(|error| [Some(error), None])?;
    consistency::check(&root).map_err(|error| [None, Some(error)])?;
    Ok(root)
}

impl Document {
    pub fn new(data: &[u8], allow_final: bool) -> Self {
        let binary = binary(data);
        let sha256 = to_hex(&sha256(binary.as_deref().unwrap_or(data)));
        let invalid = |kind: &str, error: Error| format!("{kind} failed PTB v3.4.0 / D-SI v2.3.0 XSD validation: {}", error.message());
        let Some(binary) = binary else {
            let text = text_of(data);
            let root = read(&text, allow_final).map_err(|reasons| match reasons {
                [Some(error), _] => invalid("DCC", error),
                _ => "DCC XML could not be parsed into a DigitalCalibrationCertificate domain model.".into(),
            });
            return Self { sha256, root, signed: Signed::Xml(text) };
        };
        let failed = |error: Error| format!("mCBOR-DCC decoding failed: {}", error.message());
        match translated(&binary) {
            Err(error) => Self { sha256, root: Err(failed(error)), signed: Signed::Nothing },
            Ok((certificate, is_signed)) => {
                let root = read(&certificate.xml, allow_final).map_err(|reasons| match reasons {
                    [Some(error), _] => invalid("mCBOR-DCC", error),
                    [_, error] => failed(error.unwrap_or_else(|| Error::new("Inconsistent values"))),
                });
                let signed = match certificate.signatures {
                    _ if is_signed => Signed::Cose(binary.into_owned()),
                    0 => Signed::Nothing,
                    _ => Signed::Preserved(certificate.xml),
                };
                Self { sha256, root, signed }
            }
        }
    }

    fn check(&self, keys: Keys<'_>, policy: SignaturePolicy) -> Outcome {
        match &self.signed {
            Signed::Xml(text) | Signed::Preserved(text) => verify_xml(text, keys, policy),
            Signed::Cose(data) => cose::verify(data, keys, policy),
            Signed::Nothing => Failure::Unsigned.into(),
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
            Signed::Preserved(_) => "mCBOR-DCC preserved XMLDSig",
            Signed::Cose(_) | Signed::Nothing => "mCBOR-DCC COSE_Sign",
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
            Failure::Unsigned if matches!(document.signed, Signed::Nothing) => {
                report("DCC_UNSIGNED", "error", "Binary mCBOR-DCC carries neither an RFC 9052 COSE_Sign signature nor preserved W3C XMLDSig signatures.".into());
                of("unsigned")
            }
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
