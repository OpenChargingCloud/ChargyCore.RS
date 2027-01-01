/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The reports `*.expected.txt`, which ChargyCore.TS and ChargyCore.NET test
//! as well: the same files give the same sessions, readings and statuses in
//! all implementations.

use std::path::{Path, PathBuf};

use crate::json::{parse, JsonExt, Value};
use crate::{Chargy, InputFile, Outcome, ValidationRules};

/// A report, and the files that lead to it: each text is a case of its own,
/// with its files separated by a blank. `rules:` replaces the default rules.
const REPORTS: &[(&str, &[&str])] = &[
    ("alfen/ALFEN-Testdata-03_SAFEXMLContainer", &["alfen/ALFEN-Testdata-03_SAFEXMLContainer.xml"]),
    ("alfen/ALFEN-Testdata-03_SAFEXMLContainer_asQRCode", &[
        "alfen/ALFEN-Testdata-03_SAFEXMLContainer_asQRCode.png",
        "alfen/ALFEN-Testdata-03_SAFEXMLContainer_asQRCode.jpg",
        "alfen/ALFEN-Testdata-03_SAFEXMLContainer_asQRCode.svg",
    ]),
    ("alfen/ALFEN-Testdata-03_SAFEXMLContainer_withExtensions", &["alfen/ALFEN-Testdata-03_SAFEXMLContainer_withExtensions.xml"]),
    ("alfen/ALFEN-Testdata-04_2_1MWh_SAFEXMLContainer", &["alfen/ALFEN-Testdata-04_2_1MWh_SAFEXMLContainer.xml"]),
    ("alfen/ALFEN-Testdata-04_2_1MWh_SAFEXMLContainer_relaxedValidationRules", &[
        "rules:alfen/validationRules_5MWh.json alfen/ALFEN-Testdata-04_2_1MWh_SAFEXMLContainer.xml",
    ]),
    ("alfen/ALFEN-Testdata-05_1_9MWh_8Intermediates_SAFEXMLContainer", &["alfen/ALFEN-Testdata-05_1_9MWh_8Intermediates_SAFEXMLContainer.xml"]),
    ("chargeIT/chargeIT-Testdata-02", &[
        "chargeIT/chargeIT-Testdata-02.chargy", "chargeIT/chargeIT-Testdata-02.zip", "chargeIT/chargeIT-Testdata-02.tar",
        "chargeIT/chargeIT-Testdata-02.tar.gz", "chargeIT/chargeIT-Testdata-02.tar.bz2",
    ]),
    ("chargeIT/bsm/bsm-ws36a-good", &["chargeIT/bsm/bsm-ws36a-good.json"]),
    ("chargeIT/bsm/ocmf", &["chargeIT/bsm/ocmf.xml"]),
    ("chargeIT/bsm/ocmf_withIF", &["chargeIT/bsm/ocmf_withIF.xml"]),
    ("chargeIT/new_container_format/bsm-ws36a-good-new-style-header", &["chargeIT/new_container_format/bsm-ws36a-good-new-style-header.json"]),
    ("chargeIT/new_container_format/bsm-ws36a-good-with-non-zero-scale-factors", &[
        "chargeIT/new_container_format/bsm-ws36a-good-with-non-zero-scale-factors.json",
    ]),
    ("chargeIT/new_container_format/ev-charging-chargy-with-display-format-hints", &[
        "chargeIT/new_container_format/ev-charging-chargy-with-display-format-hints.json",
    ]),
    ("ChargePoint/0024b1000002e300_2_123017065_payload", &["ChargePoint/0024b1000002e300_2_123017065_payload.tar.bz2"]),
    ("ChargePoint/0024b1000002e300_2_123017065_payload-withPublicKey", &[
        "ChargePoint/0024b1000002e300_2_123017065_payload.tar.bz2 ChargePoint/0024b1000002e300_2.pem",
        "ChargePoint/0024b1000002e300_2_123017065_payload.tar.bz2 ChargePoint/0024b1000002e300_2-publicKey.chargy",
        "ChargePoint/0024b1000002e300_2_123017065_payload.tar.bz2 ChargePoint/0024b1000002e300_2-publicKey_minimal.chargy",
        "ChargePoint/0024b1000002e300_2_123017065_withPublicKey.zip",
        "ChargePoint/0024b1000002e300_2.chargy",
    ]),
    ("KEBA/KEBA_container", &["KEBA/KEBA_container.xml"]),
    ("OCMF/OCMF-DZG-01", &["OCMF/OCMF-DZG-01.ocmf"]),
    ("OCMF/OCMF-Testdata-01", &[
        "OCMF/OCMF-Testdata-01.ocmf OCMF/OCMF-Testdata-01_publicKey.txt", "OCMF/OCMF-Testdata-01.zip",
    ]),
    ("SAFE/SAFE-Testdata-01_OCMFv0.1", &["SAFE/SAFE-Testdata-01_OCMFv0.1.xml"]),
    ("SAFE/SAFE-Testdata-02", &[
        "SAFE/SAFE-Testdata-02_withXMLNamespace.xml", "SAFE/SAFE-Testdata-02_emptyXMLNamespace.xml",
        "SAFE/SAFE-Testdata-02_withoutXMLNamespace.xml", "SAFE/SAFE-Testdata-02_withXMLNamespace.pdf",
    ]),
    ("SAFE/SAFE-Testdata-03", &["SAFE/SAFE-Testdata-03_singleMeasurement_ShouldFail.xml"]),
    ("SAFE/SAFE-Testdata-04", &["SAFE/SAFE-Testdata-04.xml"]),
    ("SAFE/withChargyExtensions/SAFE-Testdata-01_OCMFv0.1_withExtensions", &[
        "SAFE/withChargyExtensions/SAFE-Testdata-01_OCMFv0.1_withExtensions.xml",
    ]),
];

/// Whether the library was built without what the file needs.
fn is_unsupported(files: &str) -> bool {
    !cfg!(feature = "pdf") && files.ends_with(".pdf")
        || !cfg!(feature = "qr-codes") && [".png", ".jpg", ".svg"].iter().any(|extension| files.ends_with(extension))
}

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn text_of(path: &str) -> String {
    std::fs::read_to_string(fixtures().join(path)).unwrap()
}

/// The report of the other implementations, which write an absent text of a
/// series as `undefined`.
fn report(outcome: &Outcome) -> String {
    let record = match outcome {
        Outcome::Record(record) => &record.json,
        Outcome::Failed(result) => {
            let message = result.message.as_ref().and_then(|message| message["en"].as_str()).unwrap_or_default();
            return format!("format: session-result\nstatus: {}\nmessage: {message}", result.status);
        }
        other => panic!("{other:?}"),
    };
    let text = |object: &Value, name: &str, absent: &str| object.str_at(name).unwrap_or(absent).to_string();
    let status = |result: &Value| text(result, "status", "unknown");
    let mut lines = vec!["format: ctr".to_string(), format!("sessions: {}", record.items("chargingSessions").len())];
    if record.items("warnings").len() > 0 {
        lines.push(format!("warnings: {}", record.items("warnings").len()));
        for (i, warning) in (1..).zip(record.items("warnings")) {
            lines.push(format!("warning {i}: {}: {}", text(warning, "level", "undefined"), text(&warning["message"], "en", "")));
        }
    }
    for (s, session) in (1..).zip(record.items("chargingSessions")) {
        let series = session.items("measurements");
        let meter = session.str_at("meterId").or_else(|| session["measurements"][0].str_at("energyMeterId")).unwrap_or_default();
        lines.push(format!("session {s}: {}", text(session, "@id", "undefined")));
        lines.push(format!("session {s} evseId: {}", text(session, "EVSEId", "unknown")));
        lines.push(format!("session {s} meterId: {meter}"));
        lines.push(format!("session {s} status: {}", status(&session["verificationResult"])));
        lines.push(format!("session {s} measurements: {}", series.len()));
        for (m, measurement) in (1..).zip(series) {
            lines.push(format!("measurement {s}.{m} name: {}", text(measurement, "name", "undefined")));
            lines.push(format!("measurement {s}.{m} obis: {}", text(measurement, "obis", "undefined")));
            lines.push(format!("measurement {s}.{m} status: {}", status(&measurement["verificationResult"])));
            lines.push(format!("measurement {s}.{m} values: {}", measurement.items("values").len()));
            for (v, reading) in (1..).zip(measurement.items("values")) {
                let at = format!("value {s}.{m}.{v}");
                lines.push(format!("{at} timestamp: {}", text(reading, "timestamp", "undefined")));
                lines.push(format!("{at} value: {}", crate::json::text_of(reading.get("value")).unwrap_or_default()));
                lines.push(format!("{at} signatures: {}", reading.items("signatures").len()));
                lines.push(format!("{at} status: {}", status(&reading["result"])));
            }
        }
    }
    lines.join("\n")
}

fn verify(files: &str) -> Outcome {
    let (mut chargy, mut inputs) = (Chargy::new(["en"]), Vec::new());
    for path in files.split(' ') {
        if let Some(rules) = path.strip_prefix("rules:") {
            chargy = chargy.with_validation_rules(ValidationRules::new(parse(&text_of(rules)).unwrap()));
        } else {
            let name = path.rsplit('/').next().unwrap();
            inputs.push(InputFile::new(name, std::fs::read(fixtures().join(path)).unwrap()));
        }
    }
    chargy.verify(&inputs)
}

fn lines(text: &str) -> Vec<&str> {
    text.trim().lines().map(str::trim_end).collect()
}

#[test]
fn files_give_the_expected_reports() {
    for (name, cases) in REPORTS {
        let expected = text_of(&format!("{name}.expected.txt"));
        for files in cases.iter().filter(|files| !is_unsupported(files)) {
            assert_eq!(lines(&report(&verify(files))), lines(&expected), "{files}");
        }
    }
}

#[test]
fn every_report_is_compared() {
    let (mut folders, mut found) = (vec![fixtures()], Vec::new());
    while let Some(folder) = folders.pop() {
        for entry in std::fs::read_dir(folder).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                folders.push(path);
            } else if let Some(name) = path.strip_prefix(fixtures()).unwrap().to_str().unwrap().strip_suffix(".expected.txt") {
                found.push(name.replace('\\', "/"));
            }
        }
    }
    found.sort();
    let mut known: Vec<_> = REPORTS.iter().map(|(name, _)| name.to_string()).collect();
    known.sort();
    assert_eq!(found, known);
}
