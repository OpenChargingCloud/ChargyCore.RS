/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Endorsements: signed statements of others about an evidence package. An
//! application, a service or an officer confirms to have repeated the
//! verification, with which result, or to have taken note of the package.

use std::collections::HashMap;

use url::Url;

use crate::error::{bail, Result};
use crate::json::{self, json, JsonExt, Value};
use crate::model::text_enum;

use super::fields::{choice, exact, flag, instant, is_text, optional, text, MAX_TEXT};
use super::identity::{ApplicationIdentity, ApplicationRelease, Software};
use super::{archive, cose, from_cbor, to_cbor, Digest};

pub const ENDORSEMENT_CONTEXT: &str = "https://open.charging.cloud/contexts/evqi/evidenceEndorsement/v1";
pub const ENDORSEMENT_CONTENT_TYPE: &str = "application/vnd.openchargingcloud.evqi-evidence-endorsement+cbor";
/// Of a signed endorsement, in bytes.
pub const MAX_ENDORSEMENT_SIZE: usize = 65536;

const MAX_URI: usize = 2048;
const APPLICATION_IDENTITY_PATH: &str = "software/application.json";

text_enum! {
    /// Who signs an endorsement.
    EndorsementRole { Application = "application", Service = "service", Officer = "officer" }
}
text_enum! {
    /// What the signer did.
    EndorsementStatement { Replayed = "replayed", Acknowledged = "acknowledged" }
}
text_enum! {
    /// Whether the claimed application belongs to a release in the list the signer used.
    ApplicationCheckResult { KnownRelease = "knownRelease", UnknownRelease = "unknownRelease" }
}
text_enum! {
    /// Whether the signer trusts the key that signed the package.
    ManifestSignature { Verified = "verified", Unsigned = "unsigned" }
}

/// A checked endorsement. That it is well-formed does not make it true.
#[derive(Debug, Clone, PartialEq)]
pub struct Endorsement(Value);

impl Endorsement {
    /// All members have to be present, those without a value as `null`.
    pub fn new(value: &Value) -> Result<Self> {
        let value = exact(Some(value), &["@context", "packageDigest", "role", "statement", "replay", "applicationCheck", "authority",
                                         "reference", "claimedAt"], "endorsement")?;
        if value["@context"] != ENDORSEMENT_CONTEXT {
            bail!("Invalid evidence endorsement: unknown @context");
        }
        let statement: EndorsementStatement = choice(value.get("statement"), "statement")?;
        let role: EndorsementRole = choice(value.get("role"), "role")?;
        if (statement == EndorsementStatement::Replayed) == value["replay"].is_null() {
            bail!("Invalid evidence endorsement: replay must be present exactly for the statement replayed");
        }
        if role == EndorsementRole::Service && statement != EndorsementStatement::Replayed {
            bail!("Invalid evidence endorsement: a service signs only the statement replayed");
        }
        Ok(Self(json!({
            "@context": ENDORSEMENT_CONTEXT,
            "packageDigest": digest(value.get("packageDigest"), "packageDigest")?,
            "role": role.as_str(),
            "statement": statement.as_str(),
            "replay": optional(value.get("replay"), replay)?,
            "applicationCheck": optional(value.get("applicationCheck"), application_check)?,
            "authority": optional(value.get("authority"), |v| text(v, MAX_TEXT, "authority"))?,
            "reference": optional(value.get("reference"), |v| text(v, MAX_TEXT, "reference"))?,
            "claimedAt": optional(value.get("claimedAt"), |v| match instant(v) {
                Some(time) => Ok(time),
                None => bail!("claimedAt must be UTC Unix milliseconds or null"),
            })?,
        })))
    }

    pub fn as_json(&self) -> &Value {
        &self.0
    }

    /// `ALGORITHM:hex` of the endorsed package.
    pub fn package_digest(&self) -> &str {
        self.0.str_at("packageDigest").unwrap_or_default()
    }

    pub fn role(&self) -> Option<EndorsementRole> {
        self.0.str_at("role")?.parse().ok()
    }

    pub fn is_replay(&self) -> bool {
        !self.0["replay"].is_null()
    }

    /// The bytes a signature covers.
    pub fn to_bytes(&self) -> Result<Vec<u8>> {
        to_cbor(&self.0)
    }
}

fn digest<'a>(value: Option<&'a Value>, name: &str) -> Result<&'a str> {
    match value.and_then(Value::as_str).filter(|label| Digest::of_label(label).is_some()) {
        Some(label) => Ok(label),
        None => bail!("{name} must be SHA-256, SHA-384 or SHA-512, a colon and the lowercase hexadecimal digest"),
    }
}

fn replay(value: Option<&Value>) -> Result<Value> {
    const MEMBERS: [&str; 10] = ["reproduced", "reportMatches", "policyMatches", "findingsMatch", "originalReportDigest",
                                 "actualReportDigest", "archivedPolicyDigest", "manifestSignature", "implementation", "application"];
    let value = exact(value, &MEMBERS, "replay")?;
    let flag = |name| flag(value.get(name), name);
    let digest = |name| digest(value.get(name), name);
    exact(value.get("implementation"), &["name", "version"], "replay.implementation")?;
    let implementation = Software::read(value.get("implementation"), "replay.implementation")?;
    let [reproduced, report, policy, findings] = [flag("reproduced")?, flag("reportMatches")?, flag("policyMatches")?,
                                                  flag("findingsMatch")?];
    let (original, actual) = (digest("originalReportDigest")?, digest("actualReportDigest")?);
    if reproduced != (report && policy) {
        bail!("replay.reproduced must equal reportMatches and policyMatches");
    }
    if Digest::of_label(original) != Digest::of_label(actual) {
        bail!("replay.originalReportDigest and replay.actualReportDigest must use the same algorithm");
    }
    if report != (original == actual) || report && !findings {
        bail!("The results of the replay contradict each other");
    }
    Ok(json!({
        "reproduced": reproduced, "reportMatches": report, "policyMatches": policy, "findingsMatch": findings,
        "originalReportDigest": original, "actualReportDigest": actual, "archivedPolicyDigest": digest("archivedPolicyDigest")?,
        "manifestSignature": choice::<ManifestSignature>(value.get("manifestSignature"), "replay.manifestSignature")?.as_str(),
        "implementation": implementation.to_json(),
        "application": optional(value.get("application"), |v| ApplicationIdentity::new(v.unwrap_or(&Value::Null), &implementation))?
            .map(|identity| identity.as_json().clone()),
    }))
}

fn application_check(value: Option<&Value>) -> Result<Value> {
    let value = exact(value, &["result", "release", "reference"], "applicationCheck")?;
    let result: ApplicationCheckResult = choice(value.get("result"), "applicationCheck.result")?;
    if (result == ApplicationCheckResult::KnownRelease) == value["release"].is_null() {
        bail!("applicationCheck.release must name the release exactly for knownRelease");
    }
    let release = optional(value.get("release"), |release| {
        exact(release, &["name", "version", "commit", "artifacts"], "applicationCheck.release")?;
        ApplicationRelease::new(release.unwrap_or(&Value::Null))
    })?;
    let reference = exact(value.get("reference"), &["uri", "digest"], "applicationCheck.reference")?;
    let uri = reference["uri"].as_str().filter(|uri| is_normal_https_url(uri));
    let Some(uri) = uri else {
        bail!("applicationCheck.reference.uri must be a normalized https URL without credentials of at most {MAX_URI} characters");
    };
    Ok(json!({
        "result": result.as_str(), "release": release.as_ref().map(ApplicationRelease::as_json),
        "reference": { "uri": uri, "digest": digest(reference.get("digest"), "applicationCheck.reference.digest")? },
    }))
}

fn is_normal_https_url(text: &str) -> bool {
    is_text(text, MAX_URI) && !text.contains(char::is_whitespace) && Url::parse(text).is_ok_and(|url| {
        url.scheme() == "https" && url.as_str() == text && url.username().is_empty() && url.password().unwrap_or_default().is_empty()
    })
}

/// An unchanged evidence package that many endorsements refer to. Its digests
/// and the identity it claims are determined only once.
pub(crate) struct Package<'a> {
    pub bytes: &'a [u8],
    digests: HashMap<Digest, String>,
    claimed: Option<Option<Value>>,
}

impl<'a> Package<'a> {
    pub fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, digests: HashMap::new(), claimed: None }
    }

    pub fn digest(&mut self, algorithm: Digest) -> &str {
        self.digests.entry(algorithm).or_insert_with(|| algorithm.labelled(self.bytes))
    }

    /// The endorsement is about this package, and about its application only
    /// when the package names one.
    pub fn check(&mut self, endorsement: &Endorsement) -> Result<()> {
        let digest = endorsement.package_digest();
        if Digest::of_label(digest).is_none_or(|algorithm| self.digest(algorithm) != digest) {
            bail!("Endorsement does not bind this evidence package");
        }
        let check = &endorsement.0["applicationCheck"];
        if check.is_null() {
            return Ok(());
        }
        if self.claimed.is_none() {
            self.claimed = Some(claimed_identity(self.bytes)?);
        }
        let Some(Some(claimed)) = &self.claimed else { bail!("applicationCheck requires a package with an application identity") };
        if !check["release"].is_null() && !ApplicationRelease::new(&check["release"])?.is_claimed_by(claimed) {
            bail!("applicationCheck.release is not the release the package's application identity claims");
        }
        Ok(())
    }
}

/// Only as strict as the comparison needs. Opening a package checks the rest.
fn claimed_identity(package: &[u8]) -> Result<Option<Value>> {
    let entries = archive::decode(package)?;
    let Some(bytes) = entries.get(APPLICATION_IDENTITY_PATH) else { return Ok(None) };
    let text = std::str::from_utf8(bytes).ok().map(|text| text.trim_start_matches('\u{feff}'));
    match text.and_then(|text| json::parse(text).ok()) {
        Some(identity) if identity["application"].is_object()
            && identity["artifacts"].as_array().is_some_and(|files| files.iter().all(Value::is_object)) => Ok(Some(identity)),
        _ => bail!("The package's application identity cannot be read"),
    }
}

/// A signed endorsement whose signature is not checked yet.
#[derive(Debug, Clone)]
pub(crate) struct EndorsementEnvelope {
    pub endorsement: Endorsement,
    pub key_id: String,
    pub bytes: Vec<u8>,
}

impl EndorsementEnvelope {
    pub fn parse(bytes: &[u8]) -> Result<Self> {
        if !(1..=MAX_ENDORSEMENT_SIZE).contains(&bytes.len()) {
            bail!("Invalid evidence endorsement: envelope size");
        }
        let Some(envelope) = cose::open(bytes, ENDORSEMENT_CONTENT_TYPE) else {
            bail!("Invalid evidence endorsement: unexpected COSE envelope or content type");
        };
        let endorsement = Endorsement::new(&from_cbor(&envelope.payload)?)?;
        if endorsement.to_bytes()? != envelope.payload {
            bail!("Invalid evidence endorsement: payload is not in canonical form");
        }
        Ok(Self { endorsement, key_id: envelope.key_id, bytes: bytes.to_vec() })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;
    use crate::audit::testing::{key, public};

    pub(crate) fn acknowledged(package: &[u8]) -> Value {
        json!({ "@context": ENDORSEMENT_CONTEXT, "packageDigest": Digest::Sha512.labelled(package), "role": "officer",
                "statement": "acknowledged", "replay": null, "applicationCheck": null, "authority": "Eichamt", "reference": null,
                "claimedAt": 1_700_000_000_000_i64 })
    }

    pub(crate) fn replayed(package: &[u8]) -> Value {
        let mut endorsement = acknowledged(package);
        let report = Digest::Sha384.labelled(b"report");
        endorsement["statement"] = json!("replayed");
        endorsement["replay"] = json!({
            "reproduced": true, "reportMatches": true, "policyMatches": true, "findingsMatch": true, "originalReportDigest": report,
            "actualReportDigest": report, "archivedPolicyDigest": Digest::Sha256.labelled(b"policy"), "manifestSignature": "verified",
            "implementation": { "name": "ChargyCore.RS", "version": "1" }, "application": null });
        endorsement
    }

    #[test]
    fn contradictions_are_rejected() {
        assert!(Endorsement::new(&acknowledged(b"")).is_ok());
        let package = b"package";
        let valid = replayed(package);
        assert_eq!(Endorsement::new(&valid).unwrap().as_json(), &valid);
        for (pointer, value) in [
            ("/packageDigest", json!("SHA-1:00")), ("/packageDigest", json!(Digest::Sha256.labelled(b"").to_uppercase())),
            ("/statement", json!("acknowledged")), ("/replay", Value::Null), ("/role", json!("driver")), ("/authority", json!("")),
            ("/claimedAt", json!(-1)), ("/claimedAt", json!(8_640_000_000_000_001_i64)), ("/claimedAt", json!("now")),
            ("/replay/reproduced", json!(false)), ("/replay/findingsMatch", json!(false)), ("/replay/reportMatches", json!(false)),
            ("/replay/actualReportDigest", json!(Digest::Sha384.labelled(b"other"))),
            ("/replay/actualReportDigest", json!(Digest::Sha256.labelled(b"report"))), ("/replay/manifestSignature", json!("unknown")),
            ("/replay/implementation", json!({ "name": "x" })),
        ] {
            let mut endorsement = valid.clone();
            *endorsement.pointer_mut(pointer).unwrap() = value.clone();
            assert!(Endorsement::new(&endorsement).is_err(), "{pointer} {value}");
        }
        let mut service = acknowledged(package);
        service["role"] = json!("service");
        assert!(Endorsement::new(&service).is_err());
        let mut extended = valid;
        extended["comment"] = json!("");
        assert!(Endorsement::new(&extended).is_err());
    }

    #[test]
    fn application_checks_need_an_identity() {
        let identity = ApplicationIdentity::new(
            &json!({ "application": { "name": "App", "version": "1" }, "runtime": { "kind": "node" } }),
            &Software::new("Core", "1")).unwrap();
        let package = archive::encode(&[(APPLICATION_IDENTITY_PATH.to_string(), identity.to_bytes())].into()).unwrap();
        let other = archive::encode(&[("a.txt".to_string(), Vec::new())].into()).unwrap();
        let endorse = |package: &[u8], version: &str, uri: &str| {
            let mut value = acknowledged(package);
            value["applicationCheck"] = json!({ "result": "knownRelease",
                                                "release": { "name": "App", "version": version, "commit": null, "artifacts": [] },
                                                "reference": { "uri": uri, "digest": Digest::Sha256.labelled(b"list") } });
            Endorsement::new(&value).and_then(|endorsement| Package::new(package).check(&endorsement))
        };
        let uri = "https://example.org/releases.json";
        assert!(endorse(&package, "1", uri).is_ok());
        assert!(endorse(&package, "2", uri).is_err());
        assert!(endorse(&other, "1", uri).is_err());
        for uri in ["http://example.org/", "https://example.org", "https://EXAMPLE.org/", "https://me@example.org/",
                    "https://example.org/a b", "x"] {
            assert!(endorse(&package, "1", uri).is_err(), "{uri}");
        }
    }

    #[test]
    fn envelopes_are_strict() {
        let endorsement = Endorsement::new(&acknowledged(b"package")).unwrap();
        let bytes = cose::sign(&endorsement.to_bytes().unwrap(), &key(5), ENDORSEMENT_CONTENT_TYPE).unwrap();
        let envelope = EndorsementEnvelope::parse(&bytes).unwrap();
        assert_eq!((envelope.endorsement, envelope.key_id), (endorsement.clone(), cose::key_id(&key(5)).unwrap()));
        let verified = cose::verify(&bytes, &public(5), ENDORSEMENT_CONTENT_TYPE).unwrap();
        assert_eq!((verified.payload, verified.algorithm), (endorsement.to_bytes().unwrap(), "ES384"));
        assert_eq!(cose::verify(&bytes, &public(4), ENDORSEMENT_CONTENT_TYPE), None);
        assert_eq!(cose::verify(&bytes, &public(5), "text/plain"), None);
        let json = cose::sign(json::canonical(endorsement.as_json()).as_bytes(), &key(5), ENDORSEMENT_CONTENT_TYPE).unwrap();
        for bytes in [&bytes[1..], &bytes[..bytes.len() - 1], &json, &[], &cose::sign(b"", &key(5), "text/plain").unwrap()] {
            assert!(EndorsementEnvelope::parse(bytes).is_err());
        }
    }
}
