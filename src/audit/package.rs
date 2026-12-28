/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Evidence packages: the files of a verification together with its policy, its
//! report and every decision. Anybody can repeat the verification with them.
//!
//! All parts but the files, the policy and the claims about the software
//! follow from the report. They are written again and compared, so a package
//! has exactly one valid form.

use vanaheimr_cose::CoseKey;

use super::archive::{self, Entries};
use super::endorsement::ManifestSignature;
use super::endorsements::ReplayRecord;
use super::report::{create_report, digest, repeat_report, ReportOptions, VerificationPolicy, VerificationReport, REPORT_CONTENT_TYPE};
use super::{cose, decision_log, to_cbor, ApplicationIdentity, Digest, Software};
use crate::error::{bail, ensure, Error, Result};
use crate::import::{MAX_ARCHIVE_ENTRIES, MAX_DECOMPRESSED_BYTES};
use crate::json::{self, canonical, json, JsonExt, Value};
use crate::model::{InputFile, Record};

pub const MANIFEST_CONTENT_TYPE: &str = "application/vnd.openchargingcloud.evqi-evidence-manifest+cbor";

const CONTEXT: &str = "https://open.charging.cloud/contexts/evqi/verificationEvidencePackage/v";
const MANIFEST: &str = "manifest.mcbor";
const MANIFEST_JSON: &str = "manifest.json";
const MANIFEST_SIGNATURE: &str = "manifest.cose";
const POLICY: &str = "policies/verification.json";
const REPORT: &str = "reports/verification.mcbor";
const REPORT_JSON: &str = "reports/verification.json";
const REPORT_SIGNATURE: &str = "reports/verification.cose";
const DECISIONS: &str = "reports/decisions.json";
const BUILD: &str = "software/build.json";
const CYCLONEDX: &str = "software/sbom.cdx.json";
const SPDX: &str = "software/sbom.spdx.json";
const APPLICATION: &str = "software/application.json";

/// Role and path of all parts besides the files, in the order of a manifest.
const ARTIFACTS: [(&str, &str); 9] = [
    ("policy", POLICY), ("report", REPORT), ("reportJSON", REPORT_JSON), ("decisionLog", DECISIONS), ("reportSignature", REPORT_SIGNATURE),
    ("buildManifest", BUILD), ("cyclonedxSBOM", CYCLONEDX), ("spdxSBOM", SPDX), ("applicationIdentity", APPLICATION),
];

const MAX_DIFFERENCES: usize = 100;

/// Documents of the producer about its software. Nobody checks them here.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct SoftwareEvidence {
    pub build_manifest: Option<Vec<u8>>,
    pub cyclonedx_sbom: Option<Vec<u8>>,
    pub spdx_sbom: Option<Vec<u8>>,
}

/// How a package is made.
#[derive(Debug, Clone, Default)]
pub struct PackageOptions {
    pub report: ReportOptions,
    /// Signs the package. Without it nobody vouches for the package.
    pub manifest_key: Option<CoseKey>,
    /// Signs the report itself, so that it can be used without the package.
    pub report_key: Option<CoseKey>,
    pub software: SoftwareEvidence,
    /// Describes the application, see [`ApplicationIdentity::new`].
    pub application: Option<Value>,
}

/// Whose signatures the reader accepts. The package cannot influence this.
#[derive(Debug, Clone, Default)]
pub struct PackageTrust {
    pub manifest_key: Option<CoseKey>,
    pub report_key: Option<CoseKey>,
    /// Accepts a package without a signature, but only while no `manifest_key`
    /// is expected.
    pub allow_unsigned: bool,
}

/// The content of a package. Apart from the signatures it consists of claims.
#[derive(Debug, Clone)]
pub struct EvidencePackage {
    pub manifest: Value,
    pub manifest_signature: ManifestSignature,
    /// Whether the report has a valid signature of its own.
    pub is_report_signed: bool,
    pub report: VerificationReport,
    /// See [`decision_log`].
    pub decision_log: String,
    pub files: Vec<InputFile>,
    /// The policy of the producer as canonical JSON.
    pub policy: String,
    pub software: SoftwareEvidence,
    pub application: Option<ApplicationIdentity>,
}

fn input_path(index: usize) -> String {
    format!("inputs/{:04}.bin", index + 1)
}

fn required<'a>(entries: &'a Entries, path: &str) -> Result<&'a [u8]> {
    entries.get(path).map(Vec::as_slice).ok_or_else(|| missing(path))
}

fn missing(path: &str) -> Error {
    Error::new(format!("Missing part of the evidence package: {path}"))
}

/// The manifest follows from the report and the actual parts. Paths a package
/// states are never followed.
fn manifest(entries: &Entries, report: &VerificationReport) -> Result<Value> {
    let json = report.as_json();
    let inputs = json.items("inputs");
    ensure!((1..=MAX_ARCHIVE_ENTRIES).contains(&inputs.len()), "Invalid number of files in an evidence package");
    let mut artifacts = Vec::new();
    let mut add = |role: &str, path: &str, data: &[u8]| {
        artifacts.push(json!({ "role": role, "path": path, "length": data.len(), "sha384": Digest::Sha384.hex(data) }));
    };
    for (index, input) in inputs.enumerate() {
        let path = input_path(index);
        let data = required(entries, &path)?;
        ensure!(input["bytes"] == data.len() && input.str_at("sha256") == Some(&digest(data))
                && !input.str_at("name").unwrap_or_default().contains(['/', '\\']), "{path} is not the file of the report");
        add("input", &path, data);
    }
    for (role, path) in ARTIFACTS {
        match entries.get(path) {
            Some(data) => add(role, path, data),
            None if matches!(role, "policy" | "report" | "reportJSON" | "decisionLog") => return Err(missing(path)),
            None => {}
        }
    }
    let (name, version) = report.software();
    Ok(json!({
        "@context": format!("{CONTEXT}{}", if entries.contains_key(APPLICATION) { 2 } else { 1 }),
        "profile": "evidence",
        "software": { "name": name, "version": version },
        "createdAt": json["createdAt"],
        "policySha256": digest(required(entries, POLICY)?),
        "artifacts": artifacts,
    }))
}

/// Verifies the files and packs them together with the result.
pub fn create_package(files: &[InputFile], options: &PackageOptions) -> Result<Vec<u8>> {
    ensure!((1..=MAX_ARCHIVE_ENTRIES).contains(&files.len()), "Invalid number of files in an evidence package");
    let mut entries = Entries::from([(POLICY.to_string(), options.report.policy.archive()?.into_bytes())]);
    let software = &options.software;
    for (path, data) in [(BUILD, &software.build_manifest), (CYCLONEDX, &software.cyclonedx_sbom), (SPDX, &software.spdx_sbom)] {
        entries.extend(data.clone().map(|data| (path.to_string(), data)));
    }
    if let Some(application) = &options.application {
        entries.insert(APPLICATION.into(), ApplicationIdentity::new(application, &Software::this())?.to_bytes());
    }
    entries.extend(files.iter().enumerate().map(|(index, file)| (input_path(index), file.data.clone())));
    ensure!(entries.values().map(Vec::len).sum::<usize>() <= MAX_DECOMPRESSED_BYTES, "The files are too large for an evidence package");

    let local = create_report(files, &options.report)?;
    let report = local.report();
    entries.insert(REPORT.into(), report.to_mcbor()?);
    entries.insert(REPORT_JSON.into(), report.to_text().into_bytes());
    entries.insert(DECISIONS.into(), decision_log(report).into_bytes());
    if let Some(key) = &options.report_key {
        entries.insert(REPORT_SIGNATURE.into(), local.sign(key)?);
    }
    let manifest = manifest(&entries, report)?;
    let payload = to_cbor(&manifest)?;
    if let Some(key) = &options.manifest_key {
        entries.insert(MANIFEST_SIGNATURE.into(), cose::sign(&payload, key, MANIFEST_CONTENT_TYPE)?);
    }
    entries.insert(MANIFEST_JSON.into(), canonical(&manifest).into_bytes());
    entries.insert(MANIFEST.into(), payload);
    archive::encode(&entries)
}

/// Whether the part is signed. A signature nobody can check is an error.
fn check_signature(signature: Option<&Vec<u8>>, payload: &[u8], key: Option<&CoseKey>, content_type: &str, optional: bool) -> Result<bool> {
    match (signature, key) {
        (None, None) if optional => Ok(false),
        (None, _) => bail!("Missing signature for {content_type}"),
        (Some(_), None) => bail!("No trusted signer for {content_type}"),
        (Some(signature), Some(key)) => {
            let is_valid = cose::verify(signature, key, content_type).is_some_and(|verified| verified.payload == payload);
            ensure!(is_valid, "Invalid signature for {content_type}");
            Ok(true)
        }
    }
}

/// Reads a package and checks its signatures and its consistency. It verifies
/// none of the files, see [`reproduce_package`].
pub fn open_package(bytes: &[u8], trust: &PackageTrust) -> Result<EvidencePackage> {
    let mut entries = archive::decode(bytes)?;
    let payload = required(&entries, MANIFEST)?;
    let is_signed = check_signature(entries.get(MANIFEST_SIGNATURE), payload, trust.manifest_key.as_ref(), MANIFEST_CONTENT_TYPE,
                                    trust.allow_unsigned)?;
    let raw = required(&entries, REPORT)?;
    let is_report_signed = check_signature(entries.get(REPORT_SIGNATURE), raw, trust.report_key.as_ref(), REPORT_CONTENT_TYPE, true)?;
    let report = VerificationReport::from_mcbor(raw)?;
    let manifest = manifest(&entries, &report)?;
    let expected = manifest.items("artifacts").len() + if is_signed { 3 } else { 2 };
    ensure!(entries.len() == expected && payload == to_cbor(&manifest)?
            && required(&entries, MANIFEST_JSON)? == canonical(&manifest).as_bytes()
            && required(&entries, REPORT_JSON)? == report.to_text().as_bytes(), "The parts of the package are not those of its report");
    let decision_log = decision_log(&report);
    ensure!(required(&entries, DECISIONS)? == decision_log.as_bytes(), "The decision log is not the one of the report");
    let policy = String::from_utf8(required(&entries, POLICY)?.to_vec()).map_err(|_| Error::new("The policy is not a text"))?;
    ensure!(canonical(&json::parse_without_duplicate_keys(&policy)?) == policy, "Non-canonical policy");
    let trust = report.as_json()["policy"].get("trust");
    ensure!(trust.is_none_or(|trust| trust.str_at("configurationSha256") == Some(&digest(policy.as_bytes()))),
            "The policy is not the one of the report");
    let (name, version) = report.software();
    let application = entries.get(APPLICATION).map(|bytes| ApplicationIdentity::parse(bytes, &Software::new(name, version))).transpose()?;
    let software = SoftwareEvidence {
        build_manifest: entries.remove(BUILD), cyclonedx_sbom: entries.remove(CYCLONEDX), spdx_sbom: entries.remove(SPDX),
    };
    let files = report.as_json().items("inputs").enumerate().map(|(index, input)| InputFile {
        media_type: input.str_at("mediaType").map(Into::into),
        ..InputFile::new(input.str_at("name").unwrap_or_default(), entries.remove(&input_path(index)).unwrap_or_default())
    }).collect();
    let manifest_signature = if is_signed { ManifestSignature::Verified } else { ManifestSignature::Unsigned };
    Ok(EvidencePackage { manifest, manifest_signature, is_report_signed, report, decision_log, files, policy, software, application })
}

/// By which policy a verification is repeated.
#[derive(Debug, Clone)]
#[allow(clippy::large_enum_variant)] // There is only one at a time.
pub enum ReplayPolicy {
    /// The one of the reader.
    Own(VerificationPolicy),
    /// The one in the package, if it has this SHA-256. The reader must have the
    /// digest from another source, see [`VerificationPolicy::sha256`].
    Approved(String),
}

impl Default for ReplayPolicy {
    fn default() -> Self {
        Self::Own(VerificationPolicy::default())
    }
}

/// The verification of a package, repeated in this process.
#[derive(Debug, Clone)]
pub struct Reproduction {
    /// The report in the package.
    pub original_report: VerificationReport,
    pub actual_report: VerificationReport,
    /// Where the reports differ, see [`report_differences`].
    pub differences: Vec<String>,
    /// Whether there are more differences.
    pub is_truncated: bool,
    record: ReplayRecord,
}

impl Reproduction {
    /// What an endorsement can vouch for.
    pub fn record(&self) -> &ReplayRecord {
        &self.record
    }
}

/// The first 100 JSON pointers at which two reports differ, and whether there
/// are more.
pub fn report_differences(expected: &VerificationReport, actual: &VerificationReport) -> (Vec<String>, bool) {
    let mut differences = Vec::new();
    compare(expected.as_json(), actual.as_json(), "", &mut differences);
    let is_truncated = differences.len() > MAX_DIFFERENCES;
    differences.truncate(MAX_DIFFERENCES);
    (differences, is_truncated)
}

fn compare(expected: &Value, actual: &Value, path: &str, differences: &mut Vec<String>) {
    let mut each = |keys: &mut dyn Iterator<Item = (String, Option<&Value>, Option<&Value>)>| {
        for (key, expected, actual) in keys {
            if differences.len() > MAX_DIFFERENCES {
                return;
            }
            let path = format!("{path}/{key}");
            match (expected, actual) {
                (Some(expected), Some(actual)) => compare(expected, actual, &path, differences),
                _ => differences.push(path),
            }
        }
    };
    match (expected, actual) {
        (Value::Array(a), Value::Array(b)) => each(&mut (0..a.len().max(b.len())).map(|i| (i.to_string(), a.get(i), b.get(i)))),
        (Value::Object(a), Value::Object(b)) => {
            let keys = a.keys().chain(b.keys().filter(|key| !a.contains_key(*key)));
            each(&mut keys.map(|key| (key.replace('~', "~0").replace('/', "~1"), a.get(key), b.get(key))));
        }
        _ if expected != actual => differences.push(path.into()),
        _ => {}
    }
}

/// Opens a package, verifies its files again and compares the reports. Another
/// version of the software can reproduce the findings, but not the report.
pub fn reproduce_package(bytes: &[u8], trust: &PackageTrust, policy: &ReplayPolicy) -> Result<Reproduction> {
    replay(bytes, trust, policy).map(|(reproduction, _)| reproduction)
}

/// As [`reproduce_package`]. Also returns the verified record.
pub(crate) fn replay(bytes: &[u8], trust: &PackageTrust, policy: &ReplayPolicy) -> Result<(Reproduction, Option<Record>)> {
    let package = open_package(bytes, trust)?;
    let policy = match policy {
        ReplayPolicy::Own(policy) => policy.clone(),
        ReplayPolicy::Approved(sha256) => VerificationPolicy::restore(&package.policy, sha256)?,
    };
    let archived = policy.archive()?;
    let original_report = package.report;
    let (actual_report, content) = repeat_report(&original_report, &package.files, &policy)?.into_parts();
    let findings = |report: &VerificationReport| {
        let mut json = report.as_json().clone();
        json["software"].take();
        json
    };
    let policy_matches = archived == package.policy;
    let report_matches = original_report == actual_report;
    let (differences, is_truncated) = report_differences(&original_report, &actual_report);
    let record = ReplayRecord {
        package_sha512: Digest::Sha512.hex(bytes),
        reproduced: policy_matches && report_matches,
        report_matches,
        policy_matches,
        findings_match: findings(&original_report) == findings(&actual_report),
        original_report_sha256: original_report.sha256(),
        actual_report_sha256: actual_report.sha256(),
        policy_sha256: digest(archived.as_bytes()),
        manifest_signature: package.manifest_signature,
        implementation: Software::this(),
    };
    Ok((Reproduction { original_report, actual_report, differences, is_truncated, record }, content))
}
