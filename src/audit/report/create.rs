/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Verifies files and describes what was found.

use std::cmp::Ordering;
use std::collections::HashMap;

use vanaheimr_cose::CoseKey;

use super::policy::{normalize_certificate_policy, MeterKeyTrust, VerificationPolicy};
use super::{digest, hash, inventory, VerificationReport, CONTEXT_PREFIX, REPORT_CONTENT_TYPE};
use crate::audit::{cose, Software};
use crate::bytes::from_hex;
use crate::energy::{delta_energy, direction, reading_energy, EnergyResult};
use crate::error::{Error, Result};
use crate::ev::quantities::joules_text;
use crate::ev::session_summary;
use crate::formats::contexts;
use crate::json::{json, JsonExt, Value};
use crate::meter_keys::KeySource;
use crate::model::{InputFile, Record, Session};
use crate::obis::EnergyDirection;
use crate::session_checks::cost_evidence;
use crate::time::to_iso_string;
use crate::Outcome;

/// How a verification is reported.
#[derive(Debug, Clone, Default)]
pub struct ReportOptions {
    pub policy: VerificationPolicy,
    /// Unix milliseconds. Without it the same files always give the same report.
    pub created_at: Option<i64>,
    /// Adds the sources of the software, the trusted keys and the billing data
    /// (version 7). Otherwise the report gets the lowest version that has all
    /// parts it needs.
    pub audit: bool,
}

/// The report of a verification that ran in this process. It cannot be created
/// from a document, therefore nobody can be made to sign a foreign one.
#[derive(Debug, Clone)]
pub struct LocalReport {
    report: VerificationReport,
    record: Option<Record>,
}

impl LocalReport {
    pub fn report(&self) -> &VerificationReport {
        &self.report
    }

    /// The verified record, when the files contain one.
    pub fn record(&self) -> Option<&Record> {
        self.record.as_ref()
    }

    pub fn sign(&self, key: &CoseKey) -> Result<Vec<u8>> {
        cose::sign(&self.report.to_mcbor()?, key, REPORT_CONTENT_TYPE)
    }

    pub(crate) fn into_parts(self) -> (VerificationReport, Option<Record>) {
        (self.report, self.record)
    }
}

/// Verifies the files and reports about it.
pub fn create_report(files: &[InputFile], options: &ReportOptions) -> Result<LocalReport> {
    let target = if options.audit { Target::Audit } else { Target::Lowest };
    run(files, &options.policy, options.created_at.map(to_iso_string).as_deref(), target)
}

/// Repeats the verification behind a report, with the policy of the caller and
/// not the one of the report. The new report has the same version and time.
pub fn repeat_report(report: &VerificationReport, files: &[InputFile], policy: &VerificationPolicy) -> Result<LocalReport> {
    run(files, policy, report.as_json().str_at("createdAt"), Target::As(report.version()))
}

#[derive(Clone, Copy, PartialEq)]
enum Target {
    Lowest,
    Audit,
    /// The version of an existing report.
    As(u8),
}

fn run(files: &[InputFile], policy: &VerificationPolicy, created_at: Option<&str>, target: Target) -> Result<LocalReport> {
    let audit = matches!(target, Target::Audit | Target::As(7));
    // Reports before version 5 say nothing about calibration certificates.
    let without_certificates = matches!(target, Target::As(1..=4)) && policy.dcc_trust.is_none();
    // A path tells something about the computer, but nothing about the record.
    let files: Vec<InputFile> = files.iter().map(|file| {
        let mut file = file.clone();
        file.name = file.name.rsplit(['/', '\\']).next().unwrap_or_default().into();
        file
    }).collect();
    let verifier = policy.verifier(!without_certificates)?;
    let outcome = verifier.verify(&files);
    let status = match &outcome {
        Outcome::Record(_) => "record",
        Outcome::Failed(failure) if failure.status.as_str() != "ValidSignature" => failure.status.as_str(),
        _ => "unsupported",
    };
    let record = if let Outcome::Record(record) = outcome { Some(record) } else { None };
    let has_certificates = || record.iter().flat_map(Record::sessions).any(|session| has_certificates(session.json));
    let certificates = if target == Target::As(5) && policy.dcc_trust.is_some() {
        Some(5)
    } else {
        (audit || policy.dcc_trust.is_some() || !without_certificates && has_certificates()).then_some(6)
    };

    let session_rules = &verifier.validation_rules().as_json()["chargingSession"];
    let balance = session_rules.get("energyBalance").filter(|balance| !balance.is_null());
    let version = match (audit, certificates, balance, &policy.meter_key_trust) {
        (true, ..) => 7,
        (_, Some(version), ..) => version,
        (_, _, Some(_), _) => 4,
        (.., None) => 1,
        (.., Some(MeterKeyTrust::Bindings(_))) => 2,
        (.., Some(MeterKeyTrust::Proofs(proofs))) => if matches!(proofs.source, KeySource::Bindings(_)) { 2 } else { 3 },
    };
    let mut described = json!({
        "totalEnergy": session_rules.get("totalEnergy").map(|limit| json!({
            "operator": limit["rule"][0], "threshold": limit["rule"][1], "unit": limit["rule"][2], "level": limit["level"],
        })),
        "evPublicKeysSha256": policy.ev_public_keys.as_ref().map(hash),
    });
    if audit {
        described["trust"] = policy.trust_profile()?;
    }
    if let Some(balance) = balance {
        let list = |name: &str| balance.get(name).filter(|list| !list.is_null()).cloned().unwrap_or_else(|| json!([]));
        described["energyBalance"] = json!({
            "tolerance": balance["tolerance"], "coverageFactor": balance["coverageFactor"],
            "unlistedCorrelations": balance["unlistedCorrelations"], "correlations": list("correlations"),
            "quantization": list("quantization"), "alignmentUncertainty": balance["alignmentUncertainty"],
        });
    }
    if let Some(digest) = policy.meter_key_digest() {
        described["meterKeyTrustSha256"] = digest.into();
    }
    if certificates.is_some() {
        described["dccTrustSha256"] = hash(&normalize_certificate_policy(policy.dcc_trust.as_ref().unwrap_or(&Value::Null))).into();
    }

    let Software { name, version: release } = Software::this();
    let mut software = json!({ "name": name, "version": release });
    if audit {
        software["components"] = inventory::describe(record.as_ref())?;
    }
    let content = record.as_ref().map_or(&Value::Null, |record| &record.json);
    let parts = Parts { balance: balance.is_some(), certificates, audit };
    let sessions = record.iter().flat_map(Record::sessions).map(|session| describe_session(session, parts)).collect::<Result<Value>>()?;
    let report = VerificationReport::from_json(json!({
        "@context": format!("{CONTEXT_PREFIX}{version}"),
        "software": software,
        "createdAt": created_at,
        "inputs": files.iter().map(|file| json!({
            "name": file.name, "mediaType": file.media_type, "bytes": file.data.len(), "sha256": digest(&file.data),
        })).collect::<Value>(),
        "policySha256": hash(&described),
        "policy": described,
        "recordId": content.str_at("@id"),
        "importStatus": status,
        "invalidDataSetCount": content.items("invalidDataSets").len(),
        "recordWarningCount": content.items("warnings").len(),
        "recordErrorCount": content.items("errors").len(),
        "sessions": sessions,
    }))?;
    Ok(LocalReport { report, record })
}

/// What a session of the report contains besides the common members.
#[derive(Clone, Copy)]
struct Parts {
    balance: bool,
    /// The version of the report the description of the certificates is from.
    certificates: Option<u8>,
    audit: bool,
}

fn has_certificates(session: &Value) -> bool {
    let result = &session["evVerificationResult"]["dccVerification"];
    result.items("declaredMeters").len() > 0
        || ["stationMeters", "evMeters"].iter().any(|meters| result.obj_at(meters).is_some_and(|meters| !meters.is_empty()))
}

/// The members with these names, `null` when they are missing.
fn pick(value: &Value, names: &[&str]) -> Value {
    names.iter().map(|name| (name.to_string(), value.get(name).cloned().unwrap_or_default())).collect::<serde_json::Map<_, _>>().into()
}

fn text(value: &Value, name: &str) -> Value {
    value.str_at(name).into()
}

fn codes(issues: &Value) -> impl Iterator<Item = &str> {
    issues.as_array().into_iter().flatten().filter_map(|issue| issue.str_at("code"))
}

fn unique_codes(findings: &Value) -> Vec<&str> {
    codes(findings).fold(Vec::new(), |mut unique, code| {
        if !unique.contains(&code) {
            unique.push(code);
        }
        unique
    })
}

/// The codes about all certificates of a session.
fn certificate_codes(result: &Value) -> Vec<&str> {
    let meters = ["stationMeters", "evMeters"].into_iter().flat_map(|list| {
        let mut meters: Vec<_> = result.obj_at(list).into_iter().flatten().collect();
        meters.sort_by_key(|(id, _)| *id);
        meters
    });
    let balances = ["chargeBalance", "dischargeBalance"].into_iter().map(|balance| &result[balance]);
    std::iter::once(result).chain(meters.map(|(_, meter)| meter)).chain(balances).flat_map(|part| codes(&part["findings"])).collect()
}

fn describe_session(session: Session<'_>, parts: Parts) -> Result<Value> {
    let Session { json, origin } = session;
    let result = &json["verificationResult"];
    let vehicle = &json["evVerificationResult"];
    let certificates = vehicle.get("dccVerification");
    let codes: Vec<&str> = codes(&result["errors"]).chain(result.items("energyIssues").filter_map(Value::as_str)).collect();
    let vehicle_codes = if vehicle.is_null() {
        json!([])
    } else {
        session_summary(vehicle, certificates.map(|result| json!({ "findingCodes": certificate_codes(result) })))["findingCodes"].take()
    };
    let mut hashes = HashMap::new();
    let mut described = json!({
        "id": json["@id"],
        "context": text(json, "@context"),
        "evseId": text(json, "EVSEId"),
        "status": result["status"],
        "dimensions": result["dimensions"],
        "errorCodes": codes,
        "evFindingCodes": vehicle_codes,
        "measurements": json.items("measurements").map(|series| describe_measurement(json, series, &mut hashes)).collect::<Value>(),
    });
    if parts.audit {
        described["costEvidence"] = cost_evidence(json, origin).into_iter().map(|mut cost| {
            let source = origin.file.as_ref().ok_or_else(|| Error::new("The file with the billing data is unknown"))?;
            cost["sourceSha256"] = digest(&source.data).into();
            cost["valueSha256"] = hash(&json[cost.str_at("field").unwrap_or_default()]).into();
            Ok(cost)
        }).collect::<Result<Value>>()?;
    }
    if parts.balance {
        let result = &vehicle["reconciliationResult"];
        described["energyBalances"] = json!({ "charge": result["charge"]["metrology"], "discharge": result["discharge"]["metrology"] });
    }
    if let Some(version) = parts.certificates {
        described["dccVerification"] = describe_certificates(json, certificates.unwrap_or(&Value::Null), version >= 6);
    }
    Ok(described)
}

/// `hashes` are those of the signed texts, as many readings can share one.
fn describe_measurement<'a>(session: &'a Value, series: &'a Value, hashes: &mut HashMap<&'a str, String>) -> Value {
    let direction = direction(series);
    let energy = |calculate: &dyn Fn() -> EnergyResult| direction.map(|_| calculate());
    let joules = |energy: &Option<EnergyResult>| energy.as_ref().and_then(|energy| energy.as_ref().ok()).map(joules_text);
    let readings: Vec<_> = series.items("values").map(|reading| {
        let energy = energy(&|| reading_energy(session, series, reading));
        let issue = energy.as_ref().and_then(|energy| energy.as_ref().err()).map(|issue| issue.as_str());
        json!({
            "timestamp": text(reading, "timestamp"),
            "status": reading["result"]["status"],
            "errorCodes": codes(&reading["result"]["errors"]).chain(issue).collect::<Vec<_>>(),
            "energy": joules(&energy),
            "ocmf": if session.str_at("@context") == Some(contexts::OCMF) { describe_signed_text(reading, hashes) } else { Value::Null },
        })
    }).collect();
    json!({
        "meterId": text(series, "energyMeterId"),
        "obis": text(series, "obis"),
        "direction": direction.map(|direction| if direction == EnergyDirection::Charge { "charge" } else { "discharge" }),
        "energyDelta": joules(&energy(&|| delta_energy(session, series))),
        "readings": readings,
    })
}

/// The signed OCMF text of a valid reading.
fn describe_signed_text<'a>(reading: &'a Value, hashes: &mut HashMap<&'a str, String>) -> Value {
    let document = &reading["ocmfDocument"];
    let Some(raw) = document.str_at("raw").filter(|_| reading["result"].str_at("status") == Some("ValidSignature")) else {
        return Value::Null;
    };
    let mut hash = |text: &'a str| hashes.entry(text).or_insert_with(|| digest(text.as_bytes())).clone();
    let key = &document["publicKey"];
    let point = key.str_at("x").zip(key.str_at("y")).and_then(|(x, y)| from_hex(&format!("04{x}{y}")).ok());
    json!({
        "documentSha256": hash(raw),
        "payloadSha256": document.str_at("rawPayload").map(hash),
        "signatureAlgorithm": document["signature"].str_at("SA").unwrap_or("ECDSA-secp256r1-SHA256"),
        "ecPointSha256": point.map(|point| digest(&point)),
    })
}

fn describe_certificates(session: &Value, result: &Value, detailed: bool) -> Value {
    let meters = |list: &str, role: &str| -> Vec<Value> {
        let mut meters: Vec<_> = result.obj_at(list).into_iter().flatten().collect();
        meters.sort_by(|(a, _), (b, _)| collate(a, b));
        meters.into_iter().map(|(id, meter)| describe_certificate(id, role, meter, detailed)).collect()
    };
    let (stations, vehicles) = (meters("stationMeters", "station"), meters("evMeters", "vehicle"));
    let balance = |direction: &str| {
        let Some(balance) = result.get(format!("{direction}Balance")) else { return Value::Null };
        let reconciled = &session["evVerificationResult"]["reconciliationResult"][direction]["metrology"];
        let meter = |result: &str, declared: &str, meters: &[Value]| {
            reconciled.str_at(result).or(session["evReconciliation"].str_at(declared))
                .or(meters.first().and_then(|meter| meter.str_at("meterId"))).map(ToString::to_string)
        };
        let trusted = |certificate: &str| balance[certificate].bool_at("trusted") == Some(true);
        json!({
            "direction": balance["direction"],
            "stationMeterId": meter("stationMeterId", "stationEnergyMeterId", &stations),
            "vehicleMeterId": meter("vehicleMeterId", "evPrimaryEnergyMeterId", &vehicles),
            "stationDCCTrusted": trusted("stationDCC"),
            "vehicleDCCTrusted": trusted("vehicleDCC"),
            "budget": balance["budget"],
            "estimatedStationSystematicBiasKWh": balance["estimatedStationSystematicBiasKWh"],
            "biasCorrectedResidualKWh": balance["biasCorrectedResidualKWh"],
            "findingCodes": unique_codes(&balance["findings"]),
        })
    };
    let mut described = json!({
        "status": result.str_at("status").unwrap_or("not-evaluated"),
        "balances": { "charge": balance("charge"), "discharge": balance("discharge") },
        "meters": stations.iter().chain(&vehicles).collect::<Vec<_>>(),
        "connectorCheck": result.get("connectorCheck").map(|check| pick(check, &[
            "status", "calibratedResistance", "observedResistance", "excessResistanceOhm", "peakExcessHeatPowerWatts",
            "estimatedUncompensatedLossKWh",
        ])),
        "findingCodes": unique_codes(&result["findings"]),
    });
    if detailed {
        described["declaredMeters"] = result.items("declaredMeters").cloned().collect();
    }
    described
}

fn describe_certificate(meter_id: &str, role: &str, result: &Value, detailed: bool) -> Value {
    let mut meter = pick(result, &[
        "status", "trusted", "sha256", "certificateId", "schemaVersion", "laboratoryName", "laboratoryCode", "beginPerformanceDate",
        "endPerformanceDate", "validUntilDate", "signatureAlgorithms", "isHybridProtected", "isQuantumResistant",
        "matchedItemIdentifications", "matchedModel", "matchedFirmwareVersions", "uncertaintyConsistent", "v2gRoundTripBiasPercent",
        "cableResistance", "rangeViolations",
    ]);
    if detailed {
        for name in ["binding", "schema", "signature", "signer", "contentBasis"] {
            meter[name] = result[name].clone();
        }
    }
    for name in ["chargeCalibration", "dischargeCalibration"] {
        meter[name] = result.get(name).map(|calibration| {
            pick(calibration, &["relativePercent", "absoluteEnergyJoules", "coverageFactor", "systematicBiasPercent"])
        }).unwrap_or_default();
    }
    meter["meterId"] = meter_id.into();
    meter["role"] = role.into();
    meter["findingCodes"] = unique_codes(&result["findings"]).into();
    meter
}

/// The alphabetical order of identifiers: punctuation, digits, letters. The
/// case matters only when nothing else differs, and lower case comes first.
fn collate(a: &str, b: &str) -> Ordering {
    const PUNCTUATION: &str = "_-,;:!?.'\"()[]{}@*/\\&#%`^+<=>|~$";
    let weight = |c: char| match c {
        _ if c.is_whitespace() => (0, 0),
        _ if PUNCTUATION.contains(c) => (1, PUNCTUATION.find(c).unwrap_or_default() as u32),
        '0'..='9' => (2, c.into()),
        _ => (3, c.to_lowercase().next().unwrap_or(c).into()),
    };
    a.chars().map(weight).cmp(b.chars().map(weight)).then_with(|| b.cmp(a))
}
