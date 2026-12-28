/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The closed shape of every version of a report. A member that is unknown or
//! missing makes a report invalid, so nothing in it can be overlooked.

use std::str::FromStr;
use std::sync::LazyLock;

use regex::Regex;

use crate::audit::fields::{count, is_lower_hex};
use crate::json::{JsonExt, Value};
use crate::meter_keys::{Association, MeterKeyTrustStatus};
use crate::model::{Level, SessionVerificationResult, VerificationResult};

type Check<'a> = &'a dyn Fn(&Value) -> bool;

fn object(value: &Value, members: &[(&[&str], Check<'_>)]) -> bool {
    value.as_object().is_some_and(|object| {
        object.len() == members.iter().map(|(names, _)| names.len()).sum::<usize>()
            && members.iter().all(|(names, check)| names.iter().all(|name| object.get(*name).is_some_and(check)))
    })
}

/// Members that only some versions have.
fn only_if<'a>(condition: bool, name: &'a [&'a str]) -> &'a [&'a str] {
    if condition { name } else { &[] }
}

fn or_null(check: impl Fn(&Value) -> bool) -> impl Fn(&Value) -> bool {
    move |value| value.is_null() || check(value)
}

fn list(check: impl Fn(&Value) -> bool) -> impl Fn(&Value) -> bool {
    move |value| value.as_array().is_some_and(|items| items.iter().all(&check))
}

fn choice<'a>(texts: &'a [&'a str]) -> impl Fn(&Value) -> bool + 'a {
    move |value| value.as_str().is_some_and(|text| texts.contains(&text))
}

/// One of the values of an enumeration.
fn any<T: FromStr>(value: &Value) -> bool {
    value.as_str().is_some_and(|text| text.parse::<T>().is_ok())
}

fn text(value: &Value) -> bool {
    value.is_string()
}

fn flag(value: &Value) -> bool {
    value.is_boolean()
}

fn number(value: &Value) -> bool {
    count(Some(value)).is_some()
}

fn hash(value: &Value) -> bool {
    value.as_str().is_some_and(|text| is_lower_hex(text, 64))
}

fn pattern(pattern: &str) -> Regex {
    Regex::new(pattern).expect("the pattern is constant")
}

fn matches(pattern: &Regex, value: &Value) -> bool {
    value.as_str().is_some_and(|text| pattern.is_match(text))
}

/// An exact energy in joules.
fn energy(value: &Value) -> bool {
    static ENERGY: LazyLock<Regex> = LazyLock::new(|| pattern("^-?(?:0|[1-9][0-9]*)(?:[.][0-9]+)? J$"));
    matches(&ENERGY, value)
}

fn timestamp(value: &Value) -> bool {
    static TIMESTAMP: LazyLock<Regex> =
        LazyLock::new(|| pattern("^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[.][0-9]{3}Z$"));
    matches(&TIMESTAMP, value)
}

fn directions(value: &Value, check: Check<'_>) -> bool {
    object(value, &[(&["charge", "discharge"], check)])
}

/// An implementation that writes reports, with the notation of its sources and
/// packages. None can claim those of another one.
struct Implementation {
    name: &'static str,
    module: Regex,
    package: Regex,
    integrity: Regex,
}

/// Packages from npm and NuGet have a SHA-512. Cargo has a SHA-256, or the
/// commit for a package from a Git repository.
static IMPLEMENTATIONS: LazyLock<[Implementation; 3]> = LazyLock::new(|| {
    let sha512 = "^sha512-[A-Za-z0-9+/]{86}==$";
    [
        ("@open-charging-cloud/chargy-core", "^src/(?:[A-Za-z0-9_-]+/)*[A-Za-z0-9_-]+[.]ts$",
         "^pkg:npm/[A-Za-z0-9%._/-]+@[A-Za-z0-9.+-]+$", sha512),
        ("ChargyCore.NET", "^(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/)+[A-Za-z0-9_][A-Za-z0-9_.-]*[.]cs$",
         "^pkg:nuget/[A-Za-z0-9._-]+@[A-Za-z0-9.-]+$", sha512),
        ("ChargyCore.RS", "^src/(?:[a-z0-9_]+/)*[a-z0-9_]+[.]rs$", "^pkg:cargo/[A-Za-z0-9_-]+@[A-Za-z0-9.+-]+$",
         "^(?:sha256-[A-Za-z0-9+/]{43}=|git-[0-9a-f]{40})$"),
    ].map(|(name, module, package, integrity)| {
        Implementation { name, module: pattern(module), package: pattern(package), integrity: pattern(integrity) }
    })
});

fn software(value: &Value, audit: bool) -> bool {
    IMPLEMENTATIONS.iter().any(|implementation| {
        let module = |value: &Value| matches(&implementation.module, value);
        let dependency = |value: &Value| object(value, &[
            (&["purl"], &|value| matches(&implementation.package, value)),
            (&["integrity"], &|value| matches(&implementation.integrity, value)),
        ]);
        object(value, &[
            (&["name"], &choice(&[implementation.name])),
            (&["version"], &text),
            (only_if(audit, &["components"]), &|value| object(value, &[
                (&["sha256", "sourceTreeSha256", "packageLockSha256"], &hash),
                (&["modules"], &list(|value| object(value, &[(&["path"], &module), (&["sha256"], &hash)]))),
                (&["bySession"], &list(list(module))),
                (&["dependencies"], &list(dependency)),
            ])),
        ])
    })
}

/// What a report says about the key of a meter.
#[derive(Clone, Copy, PartialEq)]
enum KeyTrust {
    None,
    Bindings,
    Proofs,
}

/// The parts of a report that depend on its version and its policy.
#[derive(Clone, Copy)]
struct Profile {
    version: u8,
    keys: KeyTrust,
    balance: bool,
}

/// The version in the context of a report.
pub(super) fn version(report: &Value) -> Option<u8> {
    let version = report.str_at("@context")?.strip_prefix(super::CONTEXT_PREFIX)?;
    (1..=7).find(|v| v.to_string() == version)
}

/// Whether a report has the shape of its version.
pub(super) fn conforms(value: &Value) -> bool {
    use KeyTrust::{Bindings, None, Proofs};
    let Some(version) = version(value) else { return false };
    let (keys, balances): (&[KeyTrust], &[bool]) = match version {
        1 => (&[None], &[false]),
        2 => (&[Bindings], &[false]),
        3 => (&[Proofs], &[false]),
        4 => (&[None, Bindings, Proofs], &[true]),
        _ => (&[None, Bindings, Proofs], &[false, true]),
    };
    keys.iter().any(|&keys| balances.iter().any(|&balance| report(value, Profile { version, keys, balance })))
}

fn report(value: &Value, profile: Profile) -> bool {
    object(value, &[
        (&["@context"], &text),
        (&["software"], &|value| software(value, profile.version == 7)),
        (&["createdAt"], &or_null(timestamp)),
        (&["inputs"], &list(|value| object(value, &[
            (&["name"], &text), (&["mediaType"], &or_null(text)), (&["bytes"], &number), (&["sha256"], &hash),
        ]))),
        (&["policy"], &|value| policy(value, profile)),
        (&["policySha256"], &hash),
        (&["recordId"], &or_null(text)),
        (&["importStatus"], &|value| match value.as_str() {
            Some("record" | "unsupported") => true,
            status => status != Some("ValidSignature") && any::<SessionVerificationResult>(value),
        }),
        (&["invalidDataSetCount", "recordWarningCount", "recordErrorCount"], &number),
        (&["sessions"], &list(|value| session(value, profile))),
    ])
}

fn policy(value: &Value, profile: Profile) -> bool {
    object(value, &[
        (only_if(profile.version == 7, &["trust"]), &|value| object(value, &[
            (&["profile"], &choice(&["evqi-trust/v1"])),
            (&["configurationSha256"], &hash),
            (&["association"], &or_null(any::<Association>)),
            (&["evaluatedAt"], &or_null(number)),
            (&["anchors"], &list(|value| object(value, &[
                (&["kind"], &choice(&["ev-key", "meter-key", "wwcp-root", "wwcp-identity", "wwcp-certificate", "dcc-key"])),
                (&["sha256"], &hash),
            ]))),
        ])),
        (only_if(profile.balance, &["energyBalance"]), &|value| object(value, &[
            (&["tolerance", "coverageFactor"], &text),
            (&["unlistedCorrelations"], &choice(&["unknown", "independent"])),
            (&["alignmentUncertainty"], &or_null(text)),
            (&["correlations"], &list(|value| object(value, &[(&["a", "b", "rho"], &text)]))),
            (&["quantization"], &list(|value| object(value, &[(&["id", "step"], &text), (&["included"], &flag)]))),
        ])),
        (&["totalEnergy"], &or_null(|value| object(value, &[
            (&["operator"], &choice(&[">", ">=", "<", "<=", "=", "=="])),
            (&["threshold", "unit"], &text),
            (&["level"], &any::<Level>),
        ]))),
        (&["evPublicKeysSha256"], &or_null(hash)),
        (only_if(profile.keys != KeyTrust::None, &["meterKeyTrustSha256"]), &hash),
        (only_if(profile.version >= 5, &["dccTrustSha256"]), &hash),
    ])
}

fn session(value: &Value, profile: Profile) -> bool {
    object(value, &[
        (only_if(profile.version == 7, &["costEvidence"]), &list(cost)),
        (only_if(profile.balance, &["energyBalances"]), &|value| directions(value, &or_null(balance))),
        (only_if(profile.version >= 5, &["dccVerification"]), &|value| certificates(value, profile.version >= 6)),
        (&["id"], &text),
        (&["context", "evseId"], &or_null(text)),
        (&["status"], &any::<SessionVerificationResult>),
        (&["dimensions"], &|value| dimensions(value, profile.keys)),
        (&["errorCodes", "evFindingCodes"], &list(text)),
        (&["measurements"], &list(measurement)),
    ])
}

fn cost(value: &Value) -> bool {
    let coverage: &[&str] = if value.str_at("source") == Some("alfen-container") { &["not-covered"] } else { &["not-evaluated"] };
    object(value, &[
        (&["field"], &choice(&super::COSTS)),
        (&["source"], &choice(&["alfen-container", "session"])),
        (&["meterSignature"], &choice(coverage)),
        (&["verification"], &choice(&["not-evaluated"])),
        (&["sourceSha256", "valueSha256"], &hash),
    ])
}

/// How far a proven statement is known to others than its publisher.
fn publication(value: &Value) -> bool {
    object(value, &[
        (&["commitId"], &text),
        (&["publication"], &choice(&["missing", "rno-checkpoint", "witnessed-checkpoint"])),
        (&["checkpointId"], &or_null(text)),
        (&["witnessedBy"], &list(text)),
    ])
}

fn dimensions(value: &Value, keys: KeyTrust) -> bool {
    let trust = |value: &Value| any::<MeterKeyTrustStatus>(value) && value.as_str() != Some("invalid-evidence");
    let source = |value: &Value| object(value, &[
        (&["roamingNetworkId", "roamingNetworkOperatorId", "commitId", "treeRoot", "keyStatementDigest", "meterId", "chargingStationId",
           "keyId"], &text),
        (&["historicalStatementDigest"], &or_null(text)),
        (&["spkiSha256"], &or_null(hash)),
        (&["revision", "verifiedAt", "validUntil"], &number),
        (&["attestationValidUntil", "revokedFrom"], &or_null(number)),
        (&["measurementTimes"], &list(number)),
    ]);
    object(value, &[
        (&["verifierStatus"], &any::<SessionVerificationResult>),
        (&["format"], &choice(&["recognized", "unknown", "invalid"])),
        (&["signatureScope"], &choice(&["session", "readings", "unknown"])),
        (&["signature"], &choice(&["valid", "invalid", "partial", "not-evaluated"])),
        (&["readings"], &|value| object(value, &[(&["valid", "invalid", "notEvaluated"], &number)])),
        (&["publicKey"], &choice(&["used", "missing", "invalid", "unsupported", "conflict", "not-evaluated"])),
        (&["keyTrust"], &|value| match keys {
            KeyTrust::None => value.as_str() == Some("not-evaluated"),
            KeyTrust::Bindings => trust(value),
            KeyTrust::Proofs => any::<MeterKeyTrustStatus>(value),
        }),
        (&["completeness"], &choice(&["complete", "incomplete", "not-evaluated"])),
        (&["timestampOrder"], &choice(&["increasing", "non-increasing", "not-evaluated"])),
        (&["totalEnergyPlausibility"], &choice(&["plausible", "implausible", "not-evaluated"])),
        (&["ev"], &choice(&["valid", "invalid", "warning", "unsigned", "not-evaluated"])),
        (&["evReconciliation"], &|value| directions(value, &choice(&["withinTolerance", "deviation", "unknown", "not-evaluated"]))),
        (only_if(keys != KeyTrust::None, &["keyEvidence"]), &|value| object(value, &[
            (&["association"], &any::<Association>),
            (&["evaluatedAt"], &number),
            (&["minimumOperators"], &|value| count(Some(value)).is_some_and(|operators| operators > 0)),
            (&["evseId", "meterSerialNumber"], &or_null(text)),
            (&["documents"], &list(|value| object(value, &[
                (&["documentSha256"], &hash), (&["measurementTimes"], &list(number)), (&["status"], &trust),
                (&["signaturesValid"], &or_null(flag)), (&["sources"], &list(source)),
            ]))),
        ])),
        (only_if(keys == KeyTrust::Proofs, &["proofChecks"]), &list(|value| object(value, &[
            (&["location"], &choice(&["record", "session"])),
            (&["context", "reason"], &or_null(text)),
            (&["evidenceSha256", "verifierPolicySha256"], &or_null(hash)),
            (&["status"], &choice(&["verified", "invalid", "unsupported"])),
            (&["commitIds"], &list(text)),
            (&["publications"], &list(publication)),
        ]))),
    ])
}

fn measurement(value: &Value) -> bool {
    object(value, &[
        (&["meterId", "obis"], &or_null(text)),
        (&["direction"], &or_null(choice(&["charge", "discharge"]))),
        (&["energyDelta"], &or_null(energy)),
        (&["readings"], &list(|value| object(value, &[
            (&["timestamp"], &or_null(text)),
            (&["status"], &or_null(any::<VerificationResult>)),
            (&["errorCodes"], &list(text)),
            (&["energy"], &or_null(energy)),
            (&["ocmf"], &or_null(|value| object(value, &[
                (&["documentSha256"], &hash), (&["payloadSha256", "ecPointSha256"], &or_null(hash)), (&["signatureAlgorithm"], &text),
            ]))),
        ]))),
    ])
}

fn budget(value: &Value) -> bool {
    object(value, &[
        (&["terms"], &list(|value| object(value, &[
            (&["id", "energy", "coverageFactor"], &text),
            (&["sign"], &choice(&["+", "-"])),
            (&["source", "uncertainty"], &or_null(text)),
            (&["standardUncertainty"], &or_null(energy)),
        ]))),
        (&["residual", "combinedStandardUncertainty", "expandedUncertainty"], &or_null(energy)),
        (&["varianceJoulesSquared"], &or_null(text)),
        (&["decision"], &choice(&["conforming", "nonConforming", "indeterminate", "notEvaluated"])),
        (&["reason"], &text),
    ])
}

fn balance(value: &Value) -> bool {
    object(value, &[
        (&["interval"], &or_null(|value| object(value, &[(&["begin", "end"], &text)]))),
        (&["stationMeterId", "vehicleMeterId", "auxiliaryMeterId"], &or_null(text)),
        (&["calibration"], &|value| object(value, &[
            (&["declared"], &or_null(flag)), (&["dccHash", "dccUrl"], &or_null(text)), (&["verification"], &choice(&["notEvaluated"])),
        ])),
        (&["budget"], &budget),
    ])
}

fn role(value: &Value) -> bool {
    matches!(value.as_str(), Some("station" | "vehicle"))
}

fn calibration(value: &Value) -> bool {
    object(value, &[
        (&["relativePercent", "absoluteEnergyJoules", "systematicBiasPercent"], &or_null(text)), (&["coverageFactor"], &text),
    ])
}

/// Since version 6 a report tells apart what is wrong with a certificate.
fn certificates(value: &Value, detailed: bool) -> bool {
    let meter = |value: &Value| object(value, &[
        (&["meterId"], &text),
        (&["role"], &role),
        (&["status"], &choice(&["verified", "missing-certificate", "hash-mismatch", "schema-invalid", "unsigned", "signature-invalid",
                                "untrusted-signer", "device-mismatch", "firmware-mismatch", "not-yet-valid", "expired", "out-of-range",
                                "uncertainty-understated"])),
        (only_if(detailed, &["binding"]), &choice(&["match", "mismatch", "undeclared"])),
        (only_if(detailed, &["schema"]), &choice(&["valid", "invalid"])),
        (only_if(detailed, &["signature"]), &choice(&["intact", "invalid", "unsigned", "notCheckable"])),
        (only_if(detailed, &["signer"]), &choice(&["trusted", "unknown", "noTrustAnchors"])),
        (only_if(detailed, &["contentBasis"]), &choice(&["authenticated", "unauthenticated"])),
        (&["trusted", "isHybridProtected", "isQuantumResistant", "uncertaintyConsistent"], &flag),
        (&["sha256"], &or_null(hash)),
        (&["certificateId", "schemaVersion", "laboratoryName", "laboratoryCode", "beginPerformanceDate", "endPerformanceDate",
           "validUntilDate", "matchedModel", "v2gRoundTripBiasPercent"], &or_null(text)),
        (&["signatureAlgorithms", "matchedItemIdentifications", "matchedFirmwareVersions", "findingCodes"], &list(text)),
        (&["chargeCalibration", "dischargeCalibration"], &or_null(calibration)),
        (&["cableResistance"], &or_null(|value| object(value, &[
            (&["resistanceOhm", "standardUncertaintyOhm", "coverageFactor", "displayText"], &text),
        ]))),
        (&["rangeViolations"], &list(|value| object(value, &[
            (&["quantity"], &choice(&["current", "voltage", "power", "temperature"])),
            (&["observed", "calibratedMin", "calibratedMax"], &text),
        ]))),
    ]);
    let balance = |value: &Value| object(value, &[
        (&["direction"], &choice(&["charge", "discharge"])),
        (&["stationMeterId", "vehicleMeterId", "estimatedStationSystematicBiasKWh", "biasCorrectedResidualKWh"], &or_null(text)),
        (&["stationDCCTrusted", "vehicleDCCTrusted"], &flag),
        (&["budget"], &budget),
        (&["findingCodes"], &list(text)),
    ]);
    object(value, &[
        (&["status"], &choice(&["verified", "warning", "invalid", "not-evaluated"])),
        (only_if(detailed, &["declaredMeters"]), &list(|value| object(value, &[
            (&["role"], &role), (&["meterId"], &text), (&["dccHash", "dccUrl"], &or_null(text)), (&["hasInlineXml"], &flag),
        ]))),
        (&["meters"], &list(meter)),
        (&["balances"], &|value| directions(value, &or_null(balance))),
        (&["connectorCheck"], &or_null(|value| object(value, &[
            (&["status"], &choice(&["withinCalibratedBounds", "degraded"])),
            (&["calibratedResistance", "observedResistance", "excessResistanceOhm"], &text),
            (&["peakExcessHeatPowerWatts", "estimatedUncompensatedLossKWh"], &or_null(text)),
        ]))),
        (&["findingCodes"], &list(text)),
    ])
}
