/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The signatures of a calibration certificate: XML signatures over its
//! exclusive canonical form.
//!
//! Only one profile is accepted. The signed information is not interpreted:
//! it has to be exactly what a signer of this profile writes for this document.

use std::collections::{BTreeMap, HashMap};

use super::document::{self, Element, Node, DCC};
use super::keys::{strict_base64, Algorithm, Family, Key};
use crate::error::Error;

pub const DS: &str = "http://www.w3.org/2000/09/xmldsig#";
const DS11: &str = "http://www.w3.org/2009/xmldsig11#";
const EXCLUSIVE: &str = "http://www.w3.org/2001/10/xml-exc-c14n#";
const FILTER: &str = "http://www.w3.org/2002/06/xmldsig-filter2";

pub const MAX_SIGNATURES: usize = 32;
const MAX_ATTEMPTS: usize = 256;

/// Why a certificate is not signed properly.
#[derive(Debug, Clone, PartialEq)]
pub enum Failure {
    Unsigned,
    /// The signature contains no key it could be checked with.
    NoEmbeddedKey,
    /// Forged, or signed by someone else.
    NoMatchingKey,
    PolicyNotSatisfied,
    /// Nobody knows whether the signature is valid.
    UnsupportedAlgorithm(&'static str),
    Invalid(String),
}

impl std::fmt::Display for Failure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unsigned => "Unsigned DCC",
            Self::NoEmbeddedKey => "Missing public key within the signature.",
            Self::NoMatchingKey => "No matching verification key or invalid signature.",
            Self::PolicyNotSatisfied => "Signature policy not satisfied.",
            Self::UnsupportedAlgorithm(id) => return write!(f, "The signature algorithm '{id}' is not supported."),
            Self::Invalid(reason) => reason,
        })
    }
}

impl Algorithm {
    pub fn supported(&'static self) -> Result<(), Failure> {
        if self.is_supported() { Ok(()) } else { Err(Failure::UnsupportedAlgorithm(self.id)) }
    }
}

impl From<Error> for Failure {
    fn from(error: Error) -> Self {
        Self::Invalid(error.message().into())
    }
}

pub fn invalid<T>(reason: &str) -> Result<T, Failure> {
    Err(Failure::Invalid(reason.into()))
}

/// What the signatures of a certificate have to offer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SignaturePolicy {
    /// Every signature is valid.
    #[default]
    RequireAllPresentValid,
    /// In addition a classic and a post quantum algorithm are used together.
    RequireHybrid,
    /// In addition a post quantum algorithm is used.
    RequirePostQuantum,
}

/// The keys signatures are checked with.
#[derive(Clone, Copy)]
pub enum Keys<'a> {
    Trusted(&'a [Key]),
    /// The one within each signature, which proves integrity but no origin.
    Embedded,
}

/// All signatures of a certificate together.
#[derive(Debug, Default, PartialEq)]
pub struct Outcome {
    /// The algorithms of the valid signatures.
    pub algorithms: Vec<&'static str>,
    pub failure: Option<Failure>,
    pub is_hybrid: bool,
    pub is_quantum_resistant: bool,
}

impl From<Failure> for Outcome {
    fn from(failure: Failure) -> Self {
        Self { failure: Some(failure), ..Self::default() }
    }
}

/// Checks every signature with `check`, which returns the algorithm.
pub fn check_all<T>(
    signatures: &[T],
    policy: SignaturePolicy,
    mut check: impl FnMut(&T, &mut Attempts) -> Result<&'static Algorithm, Failure>,
) -> Outcome {
    let mut attempts = Attempts(MAX_ATTEMPTS);
    let (mut valid, mut failure) = (Vec::new(), None);
    for signature in signatures {
        match check(signature, &mut attempts) {
            Ok(algorithm) => valid.push(algorithm),
            Err(reason) => failure = failure.or(Some(reason)),
        }
    }
    let has = |family| valid.iter().any(|algorithm| algorithm.family() == family);
    let is_quantum_resistant = has(Family::PostQuantum) || has(Family::Composite);
    let is_hybrid = has(Family::Composite) || is_quantum_resistant && has(Family::Classic);
    let is_satisfied = match policy {
        SignaturePolicy::RequireAllPresentValid => true,
        SignaturePolicy::RequireHybrid => is_hybrid,
        SignaturePolicy::RequirePostQuantum => is_quantum_resistant,
    };
    let failure = failure.or((!is_satisfied).then_some(Failure::PolicyNotSatisfied));
    Outcome {
        algorithms: valid.iter().map(|algorithm| algorithm.id).collect(),
        is_hybrid: failure.is_none() && is_hybrid,
        is_quantum_resistant: failure.is_none() && is_quantum_resistant,
        failure,
    }
}

/// How many keys may still be tried.
pub struct Attempts(usize);

impl Attempts {
    /// The first key that verifies the signature.
    pub fn first_match<'a>(&mut self, mut keys: impl Iterator<Item = &'a Key>, message: &[u8], signature: &[u8])
        -> Result<&'a Key, Failure> {
        keys.find(|key| {
            let may_try = self.0 > 0;
            self.0 = self.0.saturating_sub(1);
            may_try && key.verify(message, signature)
        }).ok_or(Failure::NoMatchingKey)
    }
}

fn escape_text(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('\r', "&#xD;")
}

fn escape_attribute(text: &str) -> String {
    text.replace('&', "&amp;").replace('<', "&lt;").replace('"', "&quot;")
        .replace('\t', "&#x9;").replace('\n', "&#xA;").replace('\r', "&#xD;")
}

/// The exclusive canonical form, on request without all signatures.
pub fn canonical(element: &Element, without_signatures: bool) -> Result<String, Failure> {
    let mut out = String::new();
    write_canonical(element, without_signatures, &mut HashMap::from([("", "")]), &mut out)?;
    Ok(out)
}

fn write_canonical<'a>(element: &'a Element, without_signatures: bool, rendered: &mut HashMap<&'a str, &'a str>, out: &mut String)
    -> Result<(), Failure> {
    let name = element.name.qualified();
    out.push('<');
    out.push_str(&name);
    let prefixed = element.attributes.iter().map(|(name, _)| name).filter(|name| !matches!(name.prefix.as_str(), "" | "xml"));
    let used: BTreeMap<_, _> = std::iter::once(&element.name).chain(prefixed).map(|name| (name.prefix.as_str(), &*name.ns)).collect();
    let mut replaced = Vec::new();
    for (prefix, uri) in used {
        if rendered.get(prefix) == Some(&uri) {
            continue;
        }
        let scheme = uri.split_once(':').map_or("", |(scheme, _)| scheme);
        let is_absolute = scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme.bytes().all(|b| b.is_ascii_alphanumeric() || b"+.-".contains(&b));
        if !uri.is_empty() && !is_absolute {
            return invalid("Relative XML namespace");
        }
        let separator = if prefix.is_empty() { "" } else { ":" };
        out.push_str(&format!(" xmlns{separator}{prefix}=\"{}\"", escape_attribute(uri)));
        replaced.push((prefix, rendered.insert(prefix, uri)));
    }
    let mut attributes: Vec<_> = element.attributes.iter().collect();
    attributes.sort_by_key(|(name, _)| (&name.ns, &name.local));
    for (name, value) in attributes {
        out.push_str(&format!(" {}=\"{}\"", name.qualified(), escape_attribute(value)));
    }
    out.push('>');
    for child in &element.children {
        match child {
            Node::Text(text) => out.push_str(&escape_text(text)),
            Node::Element(child) if without_signatures && child.name.is(DS, "Signature") => {}
            Node::Element(child) => write_canonical(child, without_signatures, rendered, out)?,
        }
    }
    for (prefix, uri) in replaced {
        match uri {
            Some(uri) => rendered.insert(prefix, uri),
            None => rendered.remove(prefix),
        };
    }
    out.push_str(&format!("</{name}>"));
    Ok(())
}

/// The signed information in canonical form. A document with several
/// signatures excludes all of them, not only the one that is checked.
fn signed_info(algorithm: &Algorithm, is_shared: bool, payload: &str) -> String {
    let transform = if is_shared {
        format!(
            "<Transform Algorithm=\"{FILTER}\"><dsig-xpath:XPath xmlns:dsig-xpath=\"{FILTER}\" Filter=\"subtract\">\
             /*/ds:Signature</dsig-xpath:XPath></Transform>"
        )
    } else {
        format!("<Transform Algorithm=\"{DS}enveloped-signature\"></Transform>")
    };
    let (digest, value) = algorithm.digest(payload.as_bytes());
    format!(
        "<SignedInfo xmlns=\"{DS}\"><CanonicalizationMethod Algorithm=\"{EXCLUSIVE}\"></CanonicalizationMethod>\
         <SignatureMethod Algorithm=\"{}\"></SignatureMethod><Reference URI=\"\"><Transforms>{transform}\
         <Transform Algorithm=\"{EXCLUSIVE}\"></Transform></Transforms><DigestMethod Algorithm=\"{digest}\"></DigestMethod>\
         <DigestValue>{value}</DigestValue></Reference></SignedInfo>",
        algorithm.uri(),
    )
}

fn single<'a>(parent: &'a Element, ns: &'a str, local: &'a str) -> Result<&'a Element, Failure> {
    let mut found = parent.all(ns, local);
    match (found.next(), found.next()) {
        (Some(element), None) => Ok(element),
        _ if matches!(local, "KeyInfo" | "DEREncodedKeyValue") => Err(Failure::NoEmbeddedKey),
        _ => Err(Failure::Invalid(format!("Expected exactly one {local}"))),
    }
}

/// Whether the signature leaves room for others.
fn is_shared(root: &Element, block: &Element, info: &Element) -> Result<bool, Failure> {
    let reference = single(info, DS, "Reference")?;
    let transforms = single(reference, DS, "Transforms")?;
    let Some(first) = transforms.first(DS, "Transform").filter(|t| t.attribute("Algorithm") == Some(FILTER)) else { return Ok(false) };
    let path = single(first, FILTER, "XPath")?;
    // The canonical form does not show the namespace the expression relies on.
    let mut declared = [path, first, transforms, reference, info, block, root].into_iter().flat_map(|element| &element.declarations);
    match declared.find(|(prefix, _)| prefix == "ds") {
        Some((_, uri)) if &**uri == DS => Ok(true),
        _ => invalid("Invalid XPath namespace"),
    }
}

fn has_nested_signature(element: &Element) -> bool {
    element.elements().any(|child| child.elements().any(|e| e.name.is(DS, "Signature")) || has_nested_signature(child))
}

/// The document could contain more than its parsed form shows.
fn has_instructions(xml: &str) -> bool {
    let xml = xml.strip_prefix('\u{feff}').unwrap_or(xml);
    let declaration = xml.strip_prefix("<?xml").filter(|rest| rest.starts_with([' ', '\t', '\n', '\r'])).and_then(|rest| rest.split_once('?'));
    match declaration {
        Some((_, rest)) if rest.starts_with('>') => rest.contains("<?"),
        _ => xml.contains("<?"),
    }
}

/// Verifies all XML signatures of a certificate.
pub fn verify_xml(xml: &str, keys: Keys<'_>, policy: SignaturePolicy) -> Outcome {
    let checked = (|| {
        let root = document::parse(xml)?;
        if has_instructions(xml) {
            return invalid("Unsupported processing instruction");
        }
        if !root.name.is(DCC, "digitalCalibrationCertificate") || root.attribute("schemaVersion") != Some("3.4.0-rc.4") {
            return invalid("XML signatures require a calibration certificate with the schemaVersion '3.4.0-rc.4'");
        }
        let blocks: Vec<_> = root.all(DS, "Signature").collect();
        if blocks.len() > MAX_SIGNATURES || has_nested_signature(&root) {
            return invalid("Nested or too many signatures");
        }
        let payload = canonical(&root, true)?;
        if blocks.is_empty() {
            return Err(Failure::Unsigned);
        }
        Ok(check_all(&blocks, policy, |block, attempts| {
            let info = single(block, DS, "SignedInfo")?;
            let method = single(info, DS, "SignatureMethod")?.attribute("Algorithm");
            let Some(algorithm) = Algorithm::all().find(|algorithm| Some(algorithm.uri().as_str()) == method) else {
                return invalid("Unsupported signature algorithm");
            };
            let is_shared = is_shared(&root, block, info)?;
            if !is_shared && blocks.len() != 1 {
                return invalid("Unexpected additional signature");
            }
            let message = canonical(info, false)?;
            if message != signed_info(algorithm, is_shared, &payload) {
                return invalid("Invalid reference or digest");
            }
            algorithm.supported()?;
            let signature = strict_base64(&single(block, DS, "SignatureValue")?.text())?;
            let matched = match keys {
                Keys::Trusted(keys) => {
                    let candidates = keys.iter().filter(|key| key.algorithm == algorithm);
                    attempts.first_match(candidates, message.as_bytes(), &signature)?.algorithm
                }
                Keys::Embedded => {
                    let embedded = single(single(block, DS, "KeyInfo")?, DS11, "DEREncodedKeyValue")?;
                    let key = Key::from_spki(algorithm, &strict_base64(&embedded.text())?)?;
                    attempts.first_match(std::iter::once(&key), message.as_bytes(), &signature)?.algorithm
                }
            };
            Ok(matched)
        }))
    })();
    checked.unwrap_or_else(Outcome::from)
}

#[cfg(test)]
mod tests {
    use super::*;

    const XML: &str = include_str!("../../tests/fixtures/dcc/hpc-connector-degradation.xml");

    fn verify(xml: &str) -> Option<Failure> {
        verify_xml(xml, Keys::Embedded, SignaturePolicy::default()).failure
    }

    #[test]
    fn canonical_form() {
        let text = "<a xmlns='urn:a' xmlns:x='urn:x' xmlns:u='urn:unused' x:b='1' z='&quot;&#9;' a=\"'>\"><!-- c --><x:c x:d='2'/>&gt;<c xmlns=''><b/></c>\r\n</a>";
        let expected = "<a xmlns=\"urn:a\" xmlns:x=\"urn:x\" a=\"'>\" z=\"&quot;&#x9;\" x:b=\"1\"><x:c x:d=\"2\"></x:c>&gt;<c xmlns=\"\"><b></b></c>\n</a>";
        assert_eq!(canonical(&document::parse(text).unwrap(), false).as_deref(), Ok(expected));
        assert!(canonical(&document::parse("<a xmlns='b'/>").unwrap(), false).is_err());
    }

    #[test]
    fn everything_but_the_signature_is_protected() {
        assert_eq!(verify(XML), None);
        for (from, to, expected) in [
            ("<dcc:measurementResults>", "<!-- harmless --><dcc:measurementResults>", None),
            ("<si:value>", "<si:value>1", Some("Invalid reference or digest")),
            ("<dcc:measurementResults>", "<dcc:measurementResults> ", Some("Invalid reference or digest")),
            ("<SignatureValue>", "<SignatureValue>AAAA", Some("No matching verification key or invalid signature.")),
            ("<SignatureValue>", "<SignatureValue>A", Some("Invalid Base64")),
            ("Reference URI=\"\"", "Reference URI=\"#x\"", Some("Invalid reference or digest")),
            ("<dcc:measurementResults>", "<?x?><dcc:measurementResults>", Some("Unsupported processing instruction")),
            ("KeyInfo>", "KeyName>", Some("Missing public key within the signature.")),
        ] {
            assert!(XML.contains(from), "{from}");
            let xml = if from == "KeyInfo>" { XML.replace(from, to) } else { XML.replacen(from, to, 1) };
            assert_eq!(verify(&xml).map(|f| f.to_string()).as_deref(), expected, "{to}");
        }
        let (start, end) = (XML.find("<Signature ").unwrap(), XML.find("</Signature>").unwrap() + "</Signature>".len());
        assert_eq!(verify(&(XML[..start].to_string() + &XML[end..])), Some(Failure::Unsigned));
        let doubled = XML[..end].to_string() + &XML[start..];
        assert_eq!(verify(&doubled).unwrap().to_string(), "Unexpected additional signature");
    }
}
