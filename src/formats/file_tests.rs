/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Files as users open them: with keys, several at once and of every format.

use crate::json::{json, parse, JsonExt, Value};
use crate::model::VerificationResult;
use crate::{Chargy, InputFile, Outcome, Record};

macro_rules! file {
    ($path:literal) => {
        InputFile::new($path.rsplit('/').next().unwrap(), include_bytes!(concat!("../../tests/fixtures/", $path)))
    };
}

fn record(files: &[InputFile]) -> Record {
    match Chargy::new(["en"]).verify(files) {
        Outcome::Record(record) => record,
        other => panic!("{other:?}"),
    }
}

#[test]
fn files_with_keys_only() {
    let keys = |files: &[InputFile]| match Chargy::new(["en"]).verify(files) {
        Outcome::PublicKey(keys) | Outcome::PublicKeys(keys) => keys["publicKeys"].as_array().unwrap().clone(),
        other => panic!("{other:?}"),
    };
    for (file, oid, name, kind, bytes) in [
        (file!("OCMF/BET_TariffTextExtension/001/001-01_Ed25519.publicKey.pem"), "1.3.101.112", "Ed25519", "EdDSA", 32),
        (file!("OCMF/BET_TariffTextExtension/001/001-01_Ed448.publicKey.pem"), "1.3.101.113", "Ed448", "EdDSA", 57),
        (file!("OCMF/BET_TariffTextExtension/001/001-01_ML-DSA-44.publicKey.pem"), "2.16.840.1.101.3.4.3.17", "ML-DSA-44", "ML-DSA", 1312),
        (file!("OCMF/BET_TariffTextExtension/001/001-01_ML-DSA-65.publicKey.pem"), "2.16.840.1.101.3.4.3.18", "ML-DSA-65", "ML-DSA", 1952),
        (file!("OCMF/BET_TariffTextExtension/001/001-01_ML-DSA-87.publicKey.pem"), "2.16.840.1.101.3.4.3.19", "ML-DSA-87", "ML-DSA", 2592),
    ] {
        let keys = keys(&[file]);
        assert_eq!(keys.len(), 1, "{name}");
        let (algorithm, value) = (&keys[0]["algorithm"], keys[0]["value"].as_str().unwrap());
        assert_eq!((&algorithm["oid"], &algorithm["name"], &keys[0]["type"]), (&json!(oid), &json!(name), &json!(kind)));
        assert_eq!(value.len(), 2 * bytes, "{name}");
    }

    let (pem, other) = (file!("ChargePoint/0024b1000002e300_2.pem"), file!("ChargePoint/0024b10000027b29_1-publicKey.pem"));
    let (chargy, minimal) = (file!("ChargePoint/0024b1000002e300_2-publicKey.chargy"), file!("ChargePoint/0024b1000002e300_2-publicKey_minimal.chargy"));
    for (files, count) in [
        (vec![pem.clone()], 1), (vec![chargy.clone()], 1), (vec![pem.clone(), other], 2), (vec![chargy.clone(), minimal], 2), (vec![pem, chargy], 2),
    ] {
        assert_eq!(keys(&files).len(), count, "{:?}", files.iter().map(|file| &file.name).collect::<Vec<_>>());
    }
}

/// Every record is verified with its own key, also when another file states a
/// different key for the same meter.
#[test]
fn two_files_with_different_keys_of_one_meter() {
    let text = include_str!("../../tests/fixtures/chargeIT/chargeIT-Testdata-02.chargy");
    let mut forged = parse(text).unwrap();
    for value in forged["signedMeterValues"].as_array_mut().unwrap() {
        value["meterInfo"]["publicKey"] = format!("04{}", "ff".repeat(48)).into();
    }
    let statuses = |files: &[InputFile]| {
        let record = record(files);
        let sessions: Vec<Value> = record.json.items("chargingSessions").map(|session| session["verificationResult"]["status"].clone()).collect();
        let codes: Vec<Value> = record.json.items("errors").map(|error| error["code"].clone()).collect();
        (sessions, codes)
    };
    let (good, bad) = (InputFile::new("first.chargy", text), InputFile::new("second.chargy", forged.to_string()));
    let same = InputFile::new("third.chargy", text);
    assert_eq!(statuses(&[good.clone(), same]), (vec![json!("ValidSignature"); 2], Vec::new()));
    let conflict = vec![json!("AMBIGUOUS_METER_KEY")];
    let (valid, invalid) = (json!("ValidSignature"), json!("InvalidSignature"));
    assert_eq!(statuses(&[good.clone(), bad.clone()]), (vec![valid.clone(), invalid.clone()], conflict.clone()));
    assert_eq!(statuses(&[bad, good]), (vec![invalid, valid], conflict));
}

#[test]
fn details_never_show_a_failed_check_as_valid() {
    use VerificationResult::*;
    let chargy = Chargy::new(["en"]);
    for file in [
        file!("alfen/ALFEN-Testdata-03_SAFEXMLContainer.xml"), file!("chargeIT/bsm/bsm-ws36a-good.json"), file!("chargeIT/chargeIT-Testdata-02.chargy"),
        file!("edl40/edl40plus-sml-within-safe-xml-container-01.xml"), file!("edl40/isa-edl-40p-ok.xml"), file!("Mennekes/test1.xml"),
        file!("SAFE/SAFE-Testdata-02_withoutXMLNamespace.xml"), file!("pcdf/pcdf-valid-session-01.pcdf"),
        file!("PTBContainer/ptb-ocmf-testdata-01.json"), file!("ChargePoint/0024b1000002e300_2_123017065_withPublicKey.zip"),
    ] {
        let (name, mut record) = (file.name.clone(), record(&[file]));
        // ChargePoint signs the whole session, not its readings.
        let of_session = name.ends_with(".zip");
        let series = record.json["chargingSessions"][0]["measurements"].as_array().unwrap().clone();
        assert!(!series.is_empty(), "{name}");
        for (s, v) in series.iter().enumerate().flat_map(|(s, series)| (0..series.items("values").len()).map(move |v| (s, v))) {
            let details = chargy.reading_details(&record, 0, s, v).unwrap();
            assert!(details["intro"]["methodName"].as_str().is_some_and(|name| !name.is_empty()), "{name}: {details}");
            assert_eq!(details["signatureCheck"]["valid"], true, "{name}");
            let path = if of_session { "verificationResult".into() } else { format!("measurements/{s}/values/{v}/result") };
            for status in [InvalidSignature, InvalidPublicKey, PublicKeyNotFound, EnergyMeterNotFound, UnknownCtrFormat] {
                let mut json = record.json.clone();
                json.pointer_mut(&format!("/chargingSessions/0/{path}")).unwrap()["status"] = status.into();
                let original = std::mem::replace(&mut record.json, json);
                let details = chargy.reading_details(&record, 0, s, v).unwrap();
                assert_ne!(details["signatureCheck"]["valid"], true, "{name}: {status}");
                record.json = original;
            }
        }
        assert!(chargy.reading_details(&record, 0, 0, 1000).is_err());
    }
}
