/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Reports, packages and archives as a whole, including documents that other
//! implementations wrote.

use super::testing::{key, public, year};
use super::*;
use crate::json::{json, JsonExt};
use crate::InputFile;

const SESSION: &[u8] = include_bytes!("../../tests/fixtures/meter-keys/historical-session.chargy");
const BINDINGS: &str = include_str!("../../tests/fixtures/meter-keys/historical.key-policy.json");

macro_rules! flow {
    ($name:literal) => { &include_bytes!(concat!("../../tests/fixtures/report-flow/", $name))[..] };
}

fn bindings() -> VerificationPolicy {
    let bindings = MeterKeyTrust::Bindings(json::parse(BINDINGS).unwrap());
    VerificationPolicy { meter_key_trust: Some(bindings), ..VerificationPolicy::default() }
}

fn session() -> InputFile {
    InputFile::new("/home/me/historical-session.chargy", SESSION)
}

fn report(options: &ReportOptions) -> VerificationReport {
    create_report(&[session()], options).unwrap().report().clone()
}

fn with_policy(policy: VerificationPolicy) -> ReportOptions {
    ReportOptions { policy, created_at: Some(year(2026)), audit: false }
}

/// Everything but the software that wrote the report.
fn findings(report: &VerificationReport) -> Value {
    let mut json = report.as_json().clone();
    json["software"].take();
    json
}

fn unsigned() -> PackageTrust {
    PackageTrust { allow_unsigned: true, ..PackageTrust::default() }
}

#[test]
fn the_version_of_a_report_follows_from_its_content() {
    let balance = json!({ "chargingSession": { "energyBalance": {
        "tolerance": "1 kWh", "coverageFactor": "2", "unlistedCorrelations": "independent" } } });
    let version = |policy| report(&with_policy(policy)).version();
    assert_eq!(version(VerificationPolicy::default()), 1);
    assert_eq!(version(bindings()), 2);
    assert_eq!(version(VerificationPolicy { validation_rules: Some(balance), ..bindings() }), 4);
    assert_eq!(version(VerificationPolicy { dcc_trust: Some(json!({ "trustedKeys": [] })), ..bindings() }), 6);

    let first = report(&with_policy(bindings()));
    assert_eq!(first, report(&with_policy(bindings())));
    assert_eq!(first.as_json()["inputs"][0]["name"], "historical-session.chargy", "no path");
    assert_eq!(first.as_json()["sessions"][0]["dimensions"]["keyTrust"], "verified");
    assert_eq!(first.software(), ("ChargyCore.RS", crate::VERSION));
    let local = create_report(&[session()], &with_policy(bindings())).unwrap();
    assert_eq!(VerificationReport::from_signed(&local.sign(&key(3)).unwrap(), &public(3)).unwrap(), first);
}

#[test]
fn reports_about_files_without_a_session() {
    let local = create_report(&[InputFile::new("a.txt", "no record")], &ReportOptions::default()).unwrap();
    assert!(local.record().is_none());
    assert_eq!(local.report().as_json()["importStatus"], "unsupported");
    assert_eq!(local.report().as_json()["createdAt"], Value::Null);
}

#[test]
fn reports_of_others_can_be_repeated() {
    let original = VerificationReport::parse(include_str!("../../tests/fixtures/meter-keys/historical.report.json")).unwrap();
    let mut file = session();
    file.media_type = original.as_json()["inputs"][0].str_at("mediaType").map(Into::into);
    let repeated = repeat_report(&original, &[file.clone()], &bindings()).unwrap();
    assert_eq!(findings(repeated.report()), findings(&original));
    let other = repeat_report(&original, &[file], &VerificationPolicy::default()).unwrap();
    assert_ne!(findings(other.report()), findings(&original));
}

#[test]
fn an_audit_names_the_verifiers_and_the_trusted_keys() {
    let options = ReportOptions { audit: true, ..with_policy(bindings()) };
    let report = report(&options);
    assert_eq!(report.version(), 7);
    let components = &report.as_json()["software"]["components"];
    let modules: Vec<_> = components.items("modules").filter_map(|module| module.str_at("path")).collect();
    assert!(modules.contains(&"src/formats/ocmf/verify.rs") && modules.contains(&"src/verification.rs"), "{modules:?}");
    assert!(!modules.iter().any(|module| module.contains("alfen")));
    assert_eq!(report.as_json()["policy"]["trust"]["anchors"][0]["kind"], "meter-key");

    let inventory = component_inventory().unwrap();
    assert!(report.matches_inventory(inventory));
    let mut other = inventory.clone();
    other["sources"][0]["sha256"] = "0".repeat(64).into();
    assert!(!report.matches_inventory(&other), "the sources are not those of the tree");
    other["sourceTreeSha256"] = report::digest(json::canonical(&other["sources"]).as_bytes()).into();
    assert!(!report.matches_inventory(&other), "another tree");
    assert_eq!(repeat_report(&report, &[session()], &bindings()).unwrap().report(), &report);
}

#[test]
fn packages_can_be_reproduced() {
    let options = PackageOptions {
        report: with_policy(bindings()), manifest_key: Some(key(3)), report_key: Some(key(5)),
        software: SoftwareEvidence { spdx_sbom: Some(b"sbom".to_vec()), ..SoftwareEvidence::default() },
        application: Some(json!({ "application": { "name": "App", "version": "1" }, "runtime": { "kind": "browser" } })),
    };
    let package = create_package(&[session()], &options).unwrap();
    assert_eq!(package, create_package(&[session()], &options).unwrap());
    let trust = PackageTrust { manifest_key: Some(public(3)), report_key: Some(public(5)), allow_unsigned: false };
    let opened = open_package(&package, &trust).unwrap();
    assert!(opened.is_report_signed && opened.manifest_signature == ManifestSignature::Verified);
    assert_eq!((opened.files[0].data.as_slice(), opened.software.spdx_sbom.as_deref()), (SESSION, Some(&b"sbom"[..])));
    assert!(opened.application.is_some());

    let replay = |policy| reproduce_package(&package, &trust, &policy);
    assert!(replay(ReplayPolicy::Own(bindings())).unwrap().record().is_reproduced());
    assert!(replay(ReplayPolicy::Approved(bindings().sha256().unwrap())).unwrap().record().is_reproduced());
    assert!(replay(ReplayPolicy::Approved("0".repeat(64))).is_err());
    let other = replay(ReplayPolicy::default()).unwrap();
    assert!(!other.record().policy_matches() && !other.record().findings_match());
    assert!(other.differences.contains(&"/sessions/0/dimensions/keyTrust".to_string()), "{:?}", other.differences);

    let refused = |trust: PackageTrust| open_package(&package, &trust).is_err();
    assert!(refused(PackageTrust { manifest_key: Some(public(5)), ..trust.clone() }));
    assert!(refused(PackageTrust { report_key: None, ..trust.clone() }), "a signature nobody checks");
    assert!(refused(PackageTrust { manifest_key: None, allow_unsigned: true, ..trust.clone() }));
}

#[test]
fn changed_packages_are_refused() {
    let package = create_package(&[session()], &PackageOptions { report: with_policy(bindings()), ..PackageOptions::default() }).unwrap();
    assert!(open_package(&package, &unsigned()).is_ok());
    assert!(open_package(&package, &PackageTrust::default()).is_err());
    let entries = archive::decode(&package).unwrap();
    for path in entries.keys() {
        let mut changed = entries.clone();
        let data = changed.get_mut(path).unwrap();
        let middle = data.len() / 2;
        data[middle] ^= 1;
        assert!(open_package(&archive::encode(&changed).unwrap(), &unsigned()).is_err(), "{path} changed");
        changed.remove(path);
        assert!(open_package(&archive::encode(&changed).unwrap(), &unsigned()).is_err(), "{path} missing");
    }
    let mut extended = entries;
    extended.insert("inputs/0002.bin".into(), b"more".to_vec());
    assert!(open_package(&archive::encode(&extended).unwrap(), &unsigned()).is_err());
}

#[test]
fn policies_need_to_be_ones_this_library_can_apply() {
    let archived = |trust: Value| {
        json::canonical(&json!({ "validationRules": {}, "evPublicKeys": null, "meterKeyTrust": trust }))
    };
    let restore = |text: &str| VerificationPolicy::restore(text, &report::digest(text.as_bytes()));
    assert!(restore(&archived(Value::Null)).is_ok());
    let no_rules = archived(Value::Null).replace("\"validationRules\":{}", "\"validationRules\":null");
    assert!(restore(&no_rules).is_err(), "the defaults would be archived");
    let mut trust = json::parse(BINDINGS).unwrap();
    trust["revocations"] = json!("none");
    assert!(repeat_report(&report(&with_policy(bindings())), &[session()], &VerificationPolicy {
        meter_key_trust: Some(MeterKeyTrust::Bindings(trust)), ..VerificationPolicy::default()
    }).is_err());
    let poi = archived(json!({ "association": "current-attestation", "evaluatedAt": 0, "verifiers": [{ "verifier": "wwcp-poi/v1" }] }));
    assert!(restore(&poi).unwrap_err().to_string().contains("wwcp-poi/v1"));
    assert!(restore(&archived(Value::Null).replace("null,\"meter", "null, \"meter")).is_err(), "not canonical");
}

/// The files of the reference implementation: an application exports a package,
/// and a service answers with its endorsement and a time stamp.
#[test]
fn exchange_with_a_service() {
    let expected = json::parse(include_str!("../../tests/fixtures/report-flow/expected.json")).unwrap();
    let keys = json::parse(include_str!("../../tests/fixtures/report-flow/keys.json")).unwrap();
    for (name, data) in [("step1-export.vep", flow!("step1-export.vep")), ("step1-deviating.vep", flow!("step1-deviating.vep"))] {
        let expected = &expected[name];
        let opened = open_package(data, &unsigned()).unwrap();
        assert_eq!(opened.report.as_json()["software"], expected["software"]);
        let replay = reproduce_package(data, &unsigned(), &ReplayPolicy::Own(bindings())).unwrap();
        assert_eq!(replay.record().findings_match(), expected["replay"]["findingsMatch"] == true);
        assert_eq!(replay.record().policy_matches(), expected["replay"]["policyMatches"] == true);
        let differences: Vec<_> = replay.differences.iter().filter(|path| !path.starts_with("/software/")).collect();
        assert_eq!(json!(differences), expected["replay"]["differences"]);
    }
    assert!(open_package(flow!("step1-tampered.vep"), &unsigned()).is_err());

    let options = LongTermOptions {
        evaluated_at: year(2027), policy: keys["longTermPolicy"].clone(), time_keys: vec![public(4)], allow_unsigned: true,
        verification: ReplayPolicy::Own(bindings()), history: Some(json!({ "bindings": [] })),
        quorum: Some(TimeQuorum {
            required: 1, max_uncertainty_ms: 1000,
            authorities: vec![TimeAuthority { key_id: key_id(&key(4)).unwrap(), holder: "Time stamp service".into(), rfc3161: None }],
        }),
        ..LongTermOptions::default()
    };
    for (name, data) in [
        ("step2-endorsed.vepl", flow!("step2-endorsed.vepl")), ("step2-refused.vepl", flow!("step2-refused.vepl")),
        ("step2-unknown-service.vepl", flow!("step2-unknown-service.vepl")),
    ] {
        let (time, stated) = (&expected[name]["time"], &expected[name]["endorsements"][0]);
        let endorsement = &verify_endorsements(data, &[(EndorsementRole::Service, public(10))]).unwrap()[0];
        assert_eq!(endorsement.signature.as_str(), stated["signature"]);
        assert_eq!(endorsement.claim.as_json()["replay"]["findingsMatch"], stated["findingsMatch"]);
        assert_eq!(json!(endorsement.covering_time_rounds), stated["coveringTimeRounds"]);
        let packaged = open_package(&original_package(data).unwrap(), &unsigned()).unwrap().report;
        let differences = endorsement.report.as_ref().map(|report| report_differences(&packaged, report).0);
        assert_eq!(json!(differences), stated["differences"], "{name}");
        let report = verify_long_term(data, &options).unwrap();
        assert_eq!((&report.as_json()["@context"], &report.as_json()["preservation"]), (&time["context"], &time["preservation"]));
        // Another implementation repeats the findings, but its report names itself.
        assert_eq!((&report.as_json()["reproduced"], &report.as_json()["policyMatches"]), (&json!(false), &json!(true)));
    }
    assert!(verify_endorsements(flow!("step2-wrong-package.vepl"), &[]).is_err());
}

/// Such messages are reported under another path than the one they have.
#[test]
fn the_history_contains_the_messages_of_the_control_pilot() {
    let mut document = json::parse(include_str!("../../tests/fixtures/ev/dual-ctr-vehicle.json")).unwrap();
    let session = &mut document["chargingSessions"][0];
    let signatures = session["evConfirmations"][0]["signatures"].take();
    session["legallyRelevantLogMessages"] = json!([
        { "code": "OTHER" }, { "code": "CP_STATE_CHANGED", "data": { "issuerRole": "electricVehicle" }, "signatures": signatures },
    ]);
    let file = InputFile::new("vehicle.json", document.to_string());
    let package = create_package(&[file], &PackageOptions { manifest_key: Some(key(3)), ..PackageOptions::default() }).unwrap();
    let options = LongTermOptions {
        evaluated_at: year(2028), policy: testing::timeline(json!([])).as_json().clone(), manifest_key: Some(public(3)),
        history: Some(json!({ "bindings": [] })), ..LongTermOptions::default()
    };
    let report = verify_long_term(&package, &options).unwrap();
    let of_pilot = report.as_json().items("signatures").find(|row| row["path"] == "/controlPilotResult/events/0/signatures/0").unwrap();
    assert_eq!(of_pilot["role"], "electricVehicle");
}
