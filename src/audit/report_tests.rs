/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Reports and decision logs: what they say about real files, in which forms
//! they travel, and who can forge them.

use metrological_cbor::CborValue;
use vanaheimr_cose::{header_label, int_label, CoseAlgorithm, CoseHeaders, CoseKey, CoseSign1, Sign1Options};

use super::report::digest;
use super::testing::{key, public, year};
use super::*;
use crate::json::{canonical, json, JsonExt};
use crate::testing::{fixture, fixture_text, Random};
use crate::InputFile;

const PTB: &str = "meter-keys/completed-session-with-evse-proof.chargy";
const CHARGE_IT: &str = "chargeIT/chargeIT-Testdata-02.chargy";

fn file(path: &str) -> InputFile {
    InputFile::new(path, fixture(path))
}

fn with_rules(rules: Value) -> ReportOptions {
    ReportOptions { policy: VerificationPolicy { validation_rules: Some(rules), ..VerificationPolicy::default() }, ..ReportOptions::default() }
}

fn limit(operator: &str, threshold: &str, unit: &str) -> ReportOptions {
    with_rules(json!({ "chargingSession": { "totalEnergy": { "rule": [operator, threshold, unit], "level": "low" } } }))
}

fn audit() -> ReportOptions {
    ReportOptions { audit: true, ..ReportOptions::default() }
}

fn report(files: &[InputFile], options: &ReportOptions) -> VerificationReport {
    create_report(files, options).unwrap().report().clone()
}

fn is_repeated(original: &VerificationReport, files: &[InputFile], policy: &VerificationPolicy) -> bool {
    repeat_report(original, files, policy).unwrap().report() == original
}

fn decisions(report: &VerificationReport, rule: &str) -> Vec<Value> {
    json::parse(&decision_log(report)).unwrap().items("decisions").filter(|decision| decision["ruleId"] == rule).cloned().collect()
}

#[test]
fn only_the_date_of_a_report_differs() {
    let options = limit(">=", "648.4", "Wh");
    let undated = report(&[file(CHARGE_IT)], &options);
    let dated = report(&[file(CHARGE_IT)], &ReportOptions { created_at: Some(1_793_492_181_000), ..options });
    let mut without = dated.as_json().clone();
    assert_eq!(without["createdAt"].take(), "2026-11-01T00:16:21.000Z");
    assert_eq!(&without, undated.as_json());
    assert_ne!(decision_log(&dated), decision_log(&undated));
}

#[test]
fn a_report_contains_hashes_but_no_private_data() {
    let options = limit(">", "10", "kWh");
    let mut input = file(PTB);
    input.name = format!("D:\\private\\{}", input.name.rsplit('/').next().unwrap());
    let report = report(&[input.clone()], &options);
    let json = report.as_json();
    assert_eq!(json["inputs"], json!([{ "name": "completed-session-with-evse-proof.chargy", "mediaType": null,
        "bytes": input.data.len(), "sha256": digest(&input.data) }]));
    assert_eq!(json["policy"]["totalEnergy"], json!({ "operator": ">", "threshold": "10", "unit": "kWh", "level": "low" }));
    let session = &json["sessions"][0];
    assert_eq!((&json["recordWarningCount"], &session["status"]), (&json!(1), &json!("InplausibleMeasurement")));
    for (name, value) in [("signature", "valid"), ("keyTrust", "not-evaluated"), ("totalEnergyPlausibility", "implausible")] {
        assert_eq!(session["dimensions"][name], value, "{name}");
    }

    let source = json::parse(&fixture_text(PTB)).unwrap();
    let measurement = &session["measurements"][0];
    assert_eq!(measurement["energyDelta"], "39600000 J");
    for (reading, name) in measurement.items("readings").zip(["ocmfBegin", "ocmfEnd"]) {
        assert_eq!(reading["ocmf"]["documentSha256"], digest(source.str_at(name).unwrap().as_bytes()), "{name}");
    }
    let info = crate::bytes::from_base64(source.str_at("publicKey").unwrap());
    assert_eq!(measurement["readings"][0]["ocmf"], json!({
        "documentSha256": digest(source.str_at("ocmfBegin").unwrap().as_bytes()),
        "payloadSha256": "d19a88d74b7c9a87635dec91595270d67678fdba1ed1d05dd0caaa93ca544212",
        "signatureAlgorithm": "ECDSA-secp256r1-SHA256", "ecPointSha256": digest(&info[info.len() - 65..]),
    }));
    for private in ["private", "D:", "OCMF|", "contractId", "certificate", "publicKeys"] {
        assert!(!report.to_text().contains(private), "{private}");
    }
    assert!(!is_repeated(&report, &[input.clone()], &VerificationPolicy::default()));
    assert!(is_repeated(&report, &[input], &options.policy));
}

/// The findings of two files can be equal, but a report is about one of them.
#[test]
fn a_report_belongs_to_its_bytes() {
    let input = file(PTB);
    let original = report(std::slice::from_ref(&input), &ReportOptions::default());
    let longer = InputFile { data: [&input.data[..], b"\n"].concat(), ..input.clone() };
    assert_eq!(report(std::slice::from_ref(&longer), &ReportOptions::default()).as_json()["sessions"], original.as_json()["sessions"]);
    assert!(is_repeated(&original, std::slice::from_ref(&input), &VerificationPolicy::default()));
    assert!(!is_repeated(&original, &[longer], &VerificationPolicy::default()));
    let no_keys = VerificationPolicy { ev_public_keys: Some(json!([])), ..VerificationPolicy::default() };
    assert!(!is_repeated(&original, &[input], &no_keys));
}

#[test]
fn a_report_about_a_vehicle() {
    let report = report(&[file("ev/full-session-ctr-ev.json")], &ReportOptions::default());
    let session = &report.as_json()["sessions"][0];
    assert_eq!(session["dimensions"]["ev"], "warning");
    assert!(session.items("evFindingCodes").len() > 0);
    assert_eq!(VerificationReport::from_mcbor(&report.to_mcbor().unwrap()).unwrap(), report);

    let reasons: Vec<_> = decisions(&report, "EV.Finding").into_iter().map(|decision| decision["reason"].clone()).collect();
    assert_eq!(json!(reasons), session["evFindingCodes"]);
    for (rule, direction) in [("EV.Reconciliation.Charge", "charge"), ("EV.Reconciliation.Discharge", "discharge")] {
        assert_eq!(decisions(&report, rule)[0]["result"], session["dimensions"]["evReconciliation"][direction], "{rule}");
    }
}

#[test]
fn repeated_starts_are_no_complete_transaction() {
    let input = file("PTBContainer/ptb-ocmf-testdata-01.json");
    let report = report(std::slice::from_ref(&input), &ReportOptions::default());
    let session = &report.as_json()["sessions"][0];
    for (name, value) in [("signature", "valid"), ("completeness", "incomplete"), ("timestampOrder", "non-increasing")] {
        assert_eq!(session["dimensions"][name], value, "{name}");
    }
    let readings = &session["measurements"][0]["readings"];
    assert_eq!(readings[0]["ocmf"]["signatureAlgorithm"], "ECDSA-secp256r1-SHA256");
    assert_eq!(readings[0]["ocmf"], readings[1]["ocmf"]);
    // A claim that only another verification can refute.
    let changed = VerificationReport::parse(&report.to_text().replace("\"incomplete\"", "\"complete\"")).unwrap();
    assert!(!is_repeated(&changed, &[input], &VerificationPolicy::default()));
}

#[test]
fn files_without_a_record_or_besides_one() {
    let status = |files: &[InputFile]| report(files, &ReportOptions::default()).as_json()["importStatus"].clone();
    assert_eq!(status(&[]), "NoChargeTransparencyRecordsFound");
    let invalid = InputFile::new("bad.json", "{invalid}");
    assert_eq!(status(std::slice::from_ref(&invalid)), "InvalidSessionFormat");
    assert_eq!(status(&[InputFile::new("url", "https://example.org/")]), "unsupported");
    let mixed = report(&[file(PTB), invalid], &ReportOptions::default());
    assert_eq!((&mixed.as_json()["importStatus"], &mixed.as_json()["invalidDataSetCount"]), (&json!("record"), &json!(1)));
    assert_eq!(decisions(&mixed, "Record.RejectedInputs")[0]["reason"], "REJECTED_INPUTS");
    assert_eq!(report(&[], &audit()).as_json()["software"]["components"]["modules"], json!([]));
}

#[test]
fn claims_of_a_record_are_no_findings_of_a_report() {
    let readings = ["99999999999999999999.1234", "99999999999999999999.1235"]
        .map(|value| json!({ "value": value, "result": { "status": "ValidSignature" } }));
    let series = [("1.8.0", "Wh"), ("2.8.0", "Wh"), ("32.7.0", "V")].map(|(obis, unit)| {
        json!({ "energyMeterId": "1 J", "name": obis, "obis": obis, "scale": -3, "unit": unit, "values": readings })
    });
    let record = json!({
        "@context": "https://open.charging.cloud/contexts/CTR+json", "@id": "1 Wh",
        "chargingSessions": [{ "@id": "7 kWh", "verificationResult": { "status": "ValidSignature" }, "measurements": series }],
    });
    let report = report(&[InputFile::new("7 kWh", record.to_string())], &with_rules(json!({})));
    let json = report.as_json();
    assert_eq!((&json["recordId"], &json["policy"]["totalEnergy"]), (&json!("1 Wh"), &Value::Null));
    let session = &json["sessions"][0];
    assert_eq!((&session["id"], &session["dimensions"]["signature"]), (&json!("7 kWh"), &json!("not-evaluated")));
    let energies: Vec<_> = session.items("measurements").map(|series| (series["direction"].clone(), series["energyDelta"].clone())).collect();
    assert_eq!(energies, [(json!("charge"), json!("0.00036 J")), (json!("discharge"), json!("0.00036 J")), (Value::Null, Value::Null)]);
    // Names that look like quantities stay texts.
    assert_eq!(VerificationReport::from_mcbor(&report.to_mcbor().unwrap()).unwrap(), report);
}

#[test]
fn who_signed_a_report() {
    let text = fixture_text(PTB);
    assert!(text.contains("\\\"RV\\\":1000"));
    let changed = InputFile::new("changed.chargy", text.replace("\\\"RV\\\":1000", "\\\"RV\\\":1001"));
    let local = create_report(&[changed], &ReportOptions::default()).unwrap();
    assert_eq!(local.report().as_json()["sessions"][0]["dimensions"]["signature"], "invalid");
    // A valid signature of the report does not make the record valid.
    let signed = local.sign(&key(3)).unwrap();
    let checked = VerificationReport::from_signed(&signed, &public(3)).unwrap();
    assert_eq!(checked.as_json()["sessions"][0]["dimensions"]["signature"], "invalid");

    let unspecified = CoseKey { algorithm: None, ..key(3) };
    assert!(local.sign(&unspecified).is_err() && local.sign(&public(3)).is_err());
    for other in [public(4), unspecified.public_key().unwrap(), public(3).with_algorithm(CoseAlgorithm::Es256)] {
        assert!(VerificationReport::from_signed(&signed, &other).is_err());
    }

    let envelope = CoseSign1::parse_bytes(&signed).unwrap();
    let payload = envelope.payload.clone().unwrap();
    let foreign = report(&[file(PTB)], &ReportOptions::default()).to_mcbor().unwrap();
    let hint = CoseHeaders::create(None, Some(&[42]));
    let typed = |content_type: &str| {
        let text = CborValue::Text(content_type.into());
        envelope.protected_header.clone().set(int_label(header_label::CONTENT_TYPE), text).unwrap()
    };
    let with_headers = |payload: &[u8], headers: &CoseHeaders| {
        let options = Sign1Options { canonicalize_payload: false, ..Sign1Options::default() };
        CoseSign1::sign_with_headers(payload, &key(3), headers, None, &options, None).unwrap()
    };
    assert!(VerificationReport::from_signed(&with_headers(&payload, &envelope.protected_header).to_bytes().unwrap(), &public(3)).is_ok());
    let cases = [
        ("detached", CoseSign1 { payload: None, ..envelope.clone() }),
        ("other payload", CoseSign1 { payload: Some(foreign), ..envelope.clone() }),
        ("unprotected header", CoseSign1 { unprotected_header: hint, ..envelope.clone() }),
        ("without tag", CoseSign1 { is_tagged: false, ..envelope.clone() }),
        ("plain signature", CoseSign1::sign(&payload, &key(3), &Sign1Options::default()).unwrap()),
        ("other type", with_headers(&payload, &typed(MANIFEST_CONTENT_TYPE))),
        ("no report", with_headers(&to_cbor(&json!({ "bogus": true })).unwrap(), &envelope.protected_header)),
    ];
    for (name, message) in cases {
        assert!(VerificationReport::from_signed(&message.to_bytes().unwrap(), &public(3)).is_err(), "{name}");
    }
    for bytes in [&b""[..], &payload, &signed[..signed.len() - 1]] {
        assert!(VerificationReport::from_signed(bytes, &public(3)).is_err());
    }
}

/// INV-011: no changed bit of a signature and no shortened message is valid.
#[test]
fn every_bit_of_the_signature_counts() {
    let signed = create_report(&[file(PTB)], &ReportOptions::default()).unwrap().sign(&key(3)).unwrap();
    assert!(VerificationReport::from_signed(&signed, &public(3)).is_ok());
    let mut random = Random::new(11);
    for _ in 0..60 {
        let mut changed = signed.clone();
        let bit = random.below(96 * 8);
        let index = changed.len() - 1 - bit / 8;
        changed[index] ^= 1 << (bit % 8);
        assert!(VerificationReport::from_signed(&changed, &public(3)).is_err(), "{bit}");
        let cut = random.below(signed.len());
        assert!(VerificationReport::from_signed(&signed[..cut], &public(3)).is_err(), "{cut}");
    }
}

/// INV-009: all forms of a report are equal, and only its own file repeats it.
#[test]
fn reports_survive_every_notation() {
    let text = fixture_text(PTB);
    let mut random = Random::new(9);
    let mut statuses = std::collections::BTreeSet::new();
    for _ in 0..12 {
        let changed = if random.flag() { text.clone() } else {
            text.replace("\\\"RV\\\":1000", &format!("\\\"RV\\\":{}", random.between(1001, 9999)))
        };
        let input = InputFile::new(format!("{}.chargy", random.below(1000)), changed);
        let options = ReportOptions {
            created_at: random.flag().then(|| random.between(0, year(2100))), audit: random.flag(),
            ..limit(random.pick::<&str>(&[">", ">=", "<"]), &random.between(1, 20_000).to_string(), "Wh")
        };
        let local = create_report(std::slice::from_ref(&input), &options).unwrap();
        let report = local.report();
        statuses.insert(report.as_json()["sessions"][0]["status"].to_string());
        assert_eq!(&VerificationReport::parse(&report.to_text()).unwrap(), report);
        assert_eq!(&VerificationReport::from_mcbor(&report.to_mcbor().unwrap()).unwrap(), report);
        assert_eq!(&VerificationReport::from_signed(&local.sign(&key(4)).unwrap(), &public(4)).unwrap(), report);
        assert!(is_repeated(report, std::slice::from_ref(&input), &options.policy));
        let longer = InputFile { data: [&input.data[..], b"\n"].concat(), ..input };
        assert!(!is_repeated(report, &[longer], &options.policy));
    }
    assert!(statuses.len() > 2, "{statuses:?}");
}

/// Costs next to signed readings are bound by their hash, not by the meter.
#[test]
fn costs_of_a_container() {
    let readings: Vec<_> = fixture_text("alfen/signed-negative-scale.alfen").lines()
        .map(|line| json!({ "@context": "ALFEN", "payload": line })).collect();
    let priced = |total: i64| InputFile::new("session.chargy", json!({
        "placeInfo": { "evseId": "DE*BDO*74778874*1", "geoLocation": { "lat": 48, "lon": 10 },
            "address": { "street": "Test", "zipCode": "12345", "town": "Test" } },
        "signedMeterValues": readings, "chargingTariffs": [{ "@id": "T1" }], "chargingPeriods": [{ "tariffId": "T1" }],
        "totalCosts": { "currency": "EUR", "total": total }, "costEvidence": { "verification": "valid" },
    }).to_string());
    let files = [priced(1), priced(900)];
    let result = report(&files, &audit());
    let (first, second) = (&result.as_json()["sessions"][0], &result.as_json()["sessions"][1]);
    assert_eq!(first["dimensions"]["signature"], "valid");
    assert_eq!(first["dimensions"], second["dimensions"]);
    let fields: Vec<_> = first.items("costEvidence").map(|cost| cost["field"].clone()).collect();
    assert_eq!(json!(fields), json!(["chargingTariffs", "chargingPeriods", "totalCosts"]));
    let costs = &first["costEvidence"][2];
    assert_eq!(costs, &json!({
        "field": "totalCosts", "source": "alfen-container", "meterSignature": "not-covered", "verification": "not-evaluated",
        "sourceSha256": digest(&files[0].data), "valueSha256": digest(br#"{"currency":"EUR","total":1}"#),
    }));
    assert_ne!(costs["valueSha256"], second["costEvidence"][2]["valueSha256"]);
    let billing = decisions(&result, "Billing.Evidence");
    assert_eq!(billing.len(), 6);
    assert!(billing.iter().all(|decision| decision["reason"] == "OUTSIDE_METER_SIGNATURE"));
    for (from, to) in [("\"not-covered\"", "\"not-evaluated\""), ("\"field\":\"totalCosts\"", "\"field\":\"chargingTariffs\""),
                       ("\"source\":\"alfen-container\"", "\"source\":\"session\"")] {
        assert!(result.to_text().contains(from));
        assert!(VerificationReport::parse(&result.to_text().replacen(from, to, 1)).is_err(), "{to}");
    }
    assert!(!report(&files, &ReportOptions::default()).as_json()["sessions"][0].has("costEvidence"));
}

#[test]
fn inventories_of_several_sessions() {
    let own = report(&[file(PTB)], &audit());
    let both = report(&[file("alfen/signed-negative-scale.alfen"), file(PTB)], &audit());
    let paths = |index: usize| both.as_json()["software"]["components"]["bySession"][index].to_string();
    assert!(paths(0).contains("src/formats/alfen") && !paths(0).contains("src/formats/ocmf"));
    assert!(paths(1).contains("src/formats/ocmf") && !paths(1).contains("src/formats/alfen"));
    assert_eq!(both.as_json()["software"]["components"]["bySession"][1], own.as_json()["software"]["components"]["bySession"][0]);

    let inventory = component_inventory().unwrap();
    assert!(own.matches_inventory(inventory) && both.matches_inventory(inventory));
    assert!(!report(&[file(PTB)], &ReportOptions::default()).matches_inventory(inventory));
    let mut shorter = inventory.clone();
    shorter["sources"].as_array_mut().unwrap().remove(0);
    assert!(!own.matches_inventory(&shorter));
    let lock = own.as_json()["software"]["components"].str_at("packageLockSha256").unwrap();
    assert!(VerificationReport::parse(&own.to_text().replace(lock, &"0".repeat(64))).is_err());

    type Change = fn(&mut Value);
    let changes: [(&str, Change); 6] = [
        ("no session", |parts| parts["bySession"] = json!([])),
        ("session without sources", |parts| parts["bySession"][0] = json!([])),
        ("unused source", |parts| { parts["bySession"][0].as_array_mut().unwrap().pop(); }),
        ("order", |parts| parts["modules"].as_array_mut().unwrap().swap(0, 1)),
        ("no packages", |parts| parts["dependencies"] = json!([])),
        ("package twice", |parts| { let first = parts["dependencies"][0].clone(); parts["dependencies"][1] = first; }),
    ];
    for (name, change) in changes {
        assert!(with_components(&own, |parts| { change(parts); sealed(parts) }).is_err(), "{name}");
    }
    assert!(with_components(&own, sealed).is_ok());
}

/// Calculates the digest of an inventory again.
fn sealed(parts: &mut Value) {
    parts.as_object_mut().unwrap().shift_remove("sha256");
    parts["sha256"] = digest(canonical(parts).as_bytes()).into();
}

fn with_components(report: &VerificationReport, change: impl Fn(&mut Value)) -> Result<VerificationReport> {
    let mut json = report.as_json().clone();
    change(&mut json["software"]["components"]);
    VerificationReport::parse(&json.to_string())
}

/// An implementation can only name its own kind of sources and packages.
#[test]
fn sources_and_packages_of_each_implementation() {
    let own = report(&[file(PTB)], &audit());
    let sha512 = format!("sha512-{}==", "A".repeat(86));
    let sha256 = format!("sha256-{}=", "A".repeat(43));
    let commit = format!("git-{}", "0".repeat(40));
    let write = |name: &str, path: &str, purl: &str, integrity: &str| {
        let mut json = own.as_json().clone();
        let mut parts = json!({
            "sourceTreeSha256": "1".repeat(64), "packageLockSha256": "2".repeat(64), "modules": [{ "path": path, "sha256": "3".repeat(64) }],
            "bySession": [[path]], "dependencies": [{ "purl": purl, "integrity": integrity }],
        });
        sealed(&mut parts);
        json["software"] = json!({ "name": name, "version": "0.1.0", "components": parts });
        VerificationReport::parse(&json.to_string())
    };
    let implementations = [
        ("@open-charging-cloud/chargy-core", "src/OCMF.ts", "pkg:npm/%40vanaheimr/cose@0.17.0", &sha512),
        ("ChargyCore.NET", "ChargyCore.NET/ChargyCore/Formats/OCMF/OCMF.Types.cs", "pkg:nuget/Newtonsoft.Json@13.0.4", &sha512),
        ("ChargyCore.RS", "src/formats/ocmf/mod.rs", "pkg:cargo/p256@0.13.2", &sha256),
    ];
    for (i, (name, ..)) in implementations.iter().enumerate() {
        for (j, (_, path, ..)) in implementations.iter().enumerate() {
            for (k, (_, _, purl, integrity)) in implementations.iter().enumerate() {
                let result = write(name, path, purl, integrity);
                assert_eq!(result.is_ok(), i == j && j == k, "{name} {path} {purl}");
                if let Ok(report) = result {
                    assert_eq!(VerificationReport::from_mcbor(&report.to_mcbor().unwrap()).unwrap(), report);
                    assert!(!report.matches_inventory(component_inventory().unwrap()));
                    assert!(!is_repeated(&report, &[file(PTB)], &VerificationPolicy::default()));
                }
            }
        }
    }
    assert!(write("ChargyCore.RS", "src/a.rs", "pkg:cargo/p256@0.13.2", &commit).is_ok());
    assert!(write("ChargyCore.GO", "src/a.rs", "pkg:cargo/p256@0.13.2", &commit).is_err());
    for path in ["mod.rs", "/src/mod.rs", "src/../mod.rs", "src//mod.rs", "src/.rs", "src/mod.rs\n", "src\\mod.rs"] {
        assert!(write("ChargyCore.RS", path, "pkg:cargo/p256@0.13.2", &sha256).is_err(), "{path:?}");
    }
    for path in ["Report.cs", "/a/Report.cs", "../a/Report.cs", "a/../Report.cs", "a//Report.cs", "a\\Report.cs", "C:/a/Report.cs", "a/.cs",
                 "a/Report.csproj", "a/Report.cs\n"] {
        assert!(write("ChargyCore.NET", path, "pkg:nuget/Newtonsoft.Json@13.0.4", &sha512).is_err(), "{path:?}");
    }
    for purl in ["pkg:nuget/Newtonsoft.Json", "pkg:nuget/a/b@1.0.0", "pkg:nuget/Newtonsoft.Json@1.0.0?x=y"] {
        assert!(write("ChargyCore.NET", "a/Report.cs", purl, &sha512).is_err(), "{purl}");
    }
    for integrity in [&sha512[..], &commit[..43], "sha256-", ""] {
        assert!(write("ChargyCore.RS", "src/a.rs", "pkg:cargo/p256@0.13.2", integrity).is_err(), "{integrity}");
    }
}

/// An older version of this library wrote it from the same file.
#[test]
fn an_archived_report_with_components() {
    let text = fixture_text("report/chargycore-rs-v7.json");
    let archived = VerificationReport::parse(&text).unwrap();
    assert_eq!((archived.version(), archived.software(), archived.to_text()), (7, ("ChargyCore.RS", "0.1.0"), text));
    let input = InputFile::new("record.chargy", fixture(PTB));
    let repeated = repeat_report(&archived, &[input], &VerificationPolicy::default()).unwrap();
    let findings = |report: &VerificationReport| {
        let mut json = report.as_json().clone();
        json["software"].take();
        json
    };
    assert_eq!(findings(repeated.report()), findings(&archived));
    let signed = repeated.sign(&key(3)).unwrap();
    assert_eq!(&VerificationReport::from_signed(&signed, &public(3)).unwrap(), repeated.report());
    assert!(json::parse(&decision_log(&archived)).unwrap().str_at("@context").unwrap().ends_with("/v3"));
}

#[test]
fn the_operands_of_an_energy_rule() {
    // 648.4 Wh is exactly the energy of this session.
    for (operator, result, reason) in [(">=", "implausible", "ENERGY_RULE_MATCHED"), (">", "plausible", "ENERGY_RULE_NOT_MATCHED")] {
        let report = report(&[file(CHARGE_IT)], &limit(operator, "648.4", "Wh"));
        assert_eq!(decisions(&report, "Session.Signature")[0]["result"], "valid");
        let decision = &decisions(&report, "Energy.ImportLimit")[0];
        assert_eq!((&decision["result"], &decision["reason"]), (&json!(result), &json!(reason)));
        assert_eq!(decision["operands"], json!({ "delta": "2334240 J", "operator": operator, "threshold": "2334240 J" }));
        let log = json::parse(&decision_log(&report)).unwrap();
        assert_eq!(log["reportSha256"], report.sha256());
    }
    let without = report(&[file(CHARGE_IT)], &with_rules(json!({})));
    let decision = &decisions(&without, "Energy.ImportLimit")[0];
    assert_eq!((&decision["result"], &decision["reason"]), (&json!("not-evaluated"), &json!("ENERGY_RULE_UNAVAILABLE")));

    let text = fixture_text(CHARGE_IT);
    assert!(text.contains("116765"));
    let changed = InputFile::new("changed.chargy", text.replace("116765", "116766"));
    let decision = &decisions(&report(&[changed], &ReportOptions::default()), "Energy.ImportLimit")[0];
    assert_eq!((&decision["result"], &decision["reason"]), (&json!("not-evaluated"), &json!("VERIFIER_NOT_VALID")));
}

#[test]
fn the_evidence_of_a_decision_exists() {
    let embedded = VerificationReport::parse(&fixture_text("report/historical.embedded.report.json")).unwrap();
    assert_eq!(decisions(&embedded, "OCMF.MeterKey.HistoricalBinding").len(), 2);
    assert_eq!(decisions(&embedded, "MeterKey.InclusionProof")[0]["result"], "verified");
    for report in [embedded, report(&[file("ev/full-session-ctr-ev.json"), file(CHARGE_IT)], &audit())] {
        let log = json::parse(&decision_log(&report)).unwrap();
        for decision in log.items("decisions") {
            for pointer in decision.items("evidence").filter_map(Value::as_str) {
                assert!(report.as_json().pointer(pointer).is_some(), "{pointer} of {}", decision["ruleId"]);
            }
        }
    }
}
