/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use std::sync::LazyLock;

use regex::Regex;

use super::ocmf::{self, ExternalKey};
use crate::i18n::I18n;
use crate::json::{json, JsonExt, ObjectBuilder, Value};
use crate::model::{Issue, Level, Parsed, SessionVerificationResult};

/// The container of the Physikalisch-Technische Bundesanstalt: an OCMF
/// document for the begin and one for the end of a session.
pub(crate) fn parse(i18n: &I18n, document: &Value) -> Parsed {
    let issues = issues(document);
    if !issues.is_empty() {
        let mut failure = i18n.failure(SessionVerificationResult::InvalidSessionFormat, "Invalid PTB OCMF container!").with_certainty(1.0);
        failure.errors = issues.iter().map(|issue| Issue::new(i18n.multilanguage(issue), Level::High)).collect();
        return Parsed::Failed(failure);
    }
    let text = |name: &str| document.str_at(name).unwrap_or_default();
    let part = |object: &str, name: &str| document.get(object).and_then(|object| object.get(name)).cloned();
    let address = ObjectBuilder::new()
        .opt("city", part("address", "city").or_else(|| part("address", "town")))
        .opt("street", part("address", "street"))
        .opt("houseNumber", part("address", "houseNumber"))
        .opt("postalCode", part("address", "postalCode").or_else(|| part("address", "zipCode")))
        .opt("country", part("address", "country"));
    let container = json!({
        "chargingStations": [{
            "@id": text("chargeboxIdentifier"),
            "address": address.build(),
            "geoLocation": { "lat": part("geoLocation", "lat"), "lng": part("geoLocation", "lng") },
            "EVSEs": [{ "@id": text("chargeboxIdentifier") }],
        }],
    });
    let key = ExternalKey { value: document.str_at("publicKey"), encoding: Some("base64") };
    ocmf::parse_all(i18n, &[text("ocmfBegin"), text("ocmfEnd")], &[key], &container)
}

/// Everything that is wrong with the container, as `path problem`.
fn issues(document: &Value) -> Vec<String> {
    static BASE64: LazyLock<Regex> = LazyLock::new(||
        Regex::new(r"^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$").expect("valid pattern"));
    static VERSION: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^1(?:\.[0-9]+)?$").expect("valid pattern"));

    if !document.is_object() {
        return vec!["$ must be an object".into()];
    }
    let mut issues = Vec::new();
    let mut check = |valid: bool, path: &str, problem: &str| if !valid { issues.push(format!("$.{path} {problem}")) };
    let has_text = |object: &Value, name: &str| object.str_at(name).is_some_and(|text| !text.is_empty());

    check(document.str_at("format") == Some("ptb"), "format", "must equal ptb");
    for name in ["publicKey", "chargeboxIdentifier", "ocmfBegin", "ocmfEnd"] {
        check(has_text(document, name), name, "must be a non-empty string");
    }
    let version = document.get("formatVersion").is_none_or(|version| version.as_str().is_some_and(|version| VERSION.is_match(version)));
    check(version, "formatVersion", r"must match ^1(?:\.[0-9]+)?$");
    check(document.str_at("publicKey").is_none_or(|key| BASE64.is_match(key)), "publicKey", "must be a base64 encoded string");
    for name in ["ocmfBegin", "ocmfEnd"] {
        let is_document = |text: &str| text.starts_with("OCMF|") && text.encode_utf16().count() >= 10;
        check(document.str_at(name).is_none_or(is_document), name, "must be an unmodified OCMF record beginning with OCMF|");
    }

    if let Some(address) = document.get("address").filter(|address| address.is_object()) {
        check(has_text(address, "street"), "address.street", "must be a non-empty string");
        for name in ["houseNumber", "zipCode", "postalCode", "town", "city", "country"] {
            let path = format!("address.{name}");
            check(address.get(name).is_none_or(Value::is_string), &path, "must be a string");
            check(!matches!(name, "town" | "city") || address.str_at(name) != Some(""), &path, "must be a non-empty string");
        }
        check(has_text(address, "town") || has_text(address, "city"), "address", "must contain a non-empty town or city");
    } else {
        check(false, "address", "must be an object");
    }

    if let Some(location) = document.obj_at("geoLocation") {
        for (name, limit) in [("lat", 90.0), ("lng", 180.0)] {
            let valid = location.get(name).and_then(Value::as_f64).is_some_and(|degrees| degrees.abs() <= limit);
            check(valid, &format!("geoLocation.{name}"), &format!("must be a number between -{limit} and {limit}"));
        }
        for name in location.keys().filter(|name| !matches!(name.as_str(), "lat" | "lng")) {
            check(false, &format!("geoLocation.{name}"), "is not allowed");
        }
    } else {
        check(false, "geoLocation", "must be an object");
    }
    issues
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Chargy, Record};

    fn container() -> Value {
        crate::json::parse(include_str!("../../tests/fixtures/PTBContainer/ptb-ocmf-testdata-01.json")).unwrap()
    }

    fn record(document: &Value) -> Record {
        match parse(&I18n::new(["en"]), document) {
            Parsed::Record(record) => record,
            _ => panic!("expected a record"),
        }
    }

    #[test]
    fn a_complete_session() {
        let session = |document: &Value| Chargy::new(["en"]).verify_record(&record(document)).unwrap().json["chargingSessions"][0].clone();
        let mut document = container();
        let valid = session(&document);
        assert_eq!(valid["verificationResult"]["status"], "ValidSignature");
        assert_eq!((&valid["chargingStationId"], &valid["EVSEId"]), (&document["chargeboxIdentifier"], &document["chargeboxIdentifier"]));
        assert_eq!(valid["chargingStation"]["address"], document["address"]);
        assert_eq!(valid["chargingStation"]["geoLocation"], document["geoLocation"]);
        document["ocmfEnd"] = document["ocmfEnd"].as_str().unwrap().replace("268.978", "269.978").into();
        assert_eq!(session(&document)["verificationResult"]["status"], "InvalidSignature");
    }

    #[test]
    fn older_names_of_the_address() {
        let mut document = container();
        document["address"] = json!({ "street": "Street 1", "zipCode": "10115", "town": "Berlin" });
        let address = &record(&document).json["chargingStations"][0]["address"];
        assert_eq!(address, &json!({ "city": "Berlin", "street": "Street 1", "postalCode": "10115" }));
    }

    #[test]
    fn all_problems_are_reported() {
        let document = json!({
            "format": "ptb", "formatVersion": "2", "publicKey": "?", "ocmfBegin": "OCMF|{}", "ocmfEnd": 1,
            "address": { "street": "", "zipCode": 5, "town": "" }, "geoLocation": { "lat": 91, "lng": "1", "alt": 3 },
        });
        let Parsed::Failed(failure) = parse(&I18n::new(["en"]), &document) else { panic!("expected a failure") };
        assert_eq!((failure.status, failure.certainty), (SessionVerificationResult::InvalidSessionFormat, 1.0));
        assert_eq!(failure.errors.iter().map(|error| error.message["en"].as_str().unwrap()).collect::<Vec<_>>(), [
            "$.chargeboxIdentifier must be a non-empty string",
            "$.ocmfEnd must be a non-empty string",
            r"$.formatVersion must match ^1(?:\.[0-9]+)?$",
            "$.publicKey must be a base64 encoded string",
            "$.ocmfBegin must be an unmodified OCMF record beginning with OCMF|",
            "$.address.street must be a non-empty string",
            "$.address.zipCode must be a string",
            "$.address.town must be a non-empty string",
            "$.address must contain a non-empty town or city",
            "$.geoLocation.lat must be a number between -90 and 90",
            "$.geoLocation.lng must be a number between -180 and 180",
            "$.geoLocation.alt is not allowed",
        ]);
    }

    fn verified(document: &Value) -> Value {
        Chargy::new(["en"]).verify_record(&record(document)).unwrap().json["chargingSessions"][0].clone()
    }

    fn readings(session: &Value) -> Vec<&str> {
        session["measurements"][0]["values"].as_array().unwrap().iter().map(|value| value["result"]["status"].as_str().unwrap()).collect()
    }

    #[test]
    fn a_document_that_is_repeated_proves_no_energy() {
        let mut document = container();
        document["ocmfEnd"] = document["ocmfBegin"].clone();
        let session = verified(&document);
        let found = &session["verificationResult"]["dimensions"];
        assert_eq!((&found["signature"], &found["completeness"], &found["timestampOrder"]),
                   (&json!("valid"), &json!("incomplete"), &json!("non-increasing")));
        assert_eq!(found["readings"], json!({ "valid": 2, "invalid": 0, "notEvaluated": 0 }));
    }

    #[test]
    fn the_other_document_stays_valid() {
        let original = crate::json::parse(include_str!("../../tests/fixtures/meter-keys/completed-session-with-evse-proof.chargy")).unwrap();
        for (name, from, to, expected) in [
            ("ocmfBegin", "\"RV\":1000", "\"RV\":1001", ["InvalidSignature", "ValidSignature"]),
            ("ocmfEnd", "\"RV\":1011", "\"RV\":1012", ["ValidSignature", "InvalidSignature"]),
        ] {
            let mut document = original.clone();
            let text = document[name].as_str().unwrap();
            assert!(text.contains(from));
            document[name] = text.replace(from, to).into();
            let session = verified(&document);
            assert_eq!(readings(&session), expected, "{name}");
            assert_eq!(session["verificationResult"]["status"], "InvalidSignature", "{name}");
        }
        let session = verified(&original);
        let found = &session["verificationResult"]["dimensions"];
        for (dimension, expected) in [
            ("format", "recognized"), ("signatureScope", "readings"), ("signature", "valid"), ("publicKey", "used"), ("keyTrust", "not-evaluated"),
            ("completeness", "complete"), ("timestampOrder", "increasing"), ("totalEnergyPlausibility", "plausible"),
        ] {
            assert_eq!(found[dimension], expected, "{dimension}");
        }
        assert_eq!(found["readings"], json!({ "valid": 2, "invalid": 0, "notEvaluated": 0 }));
    }

    #[test]
    fn a_rule_that_cannot_be_used() {
        let rules = json!({ "chargingSession": { "totalEnergy": { "rule": ["<", 0, "other"], "level": "low" } } });
        let chargy = Chargy::new(["en"]).with_validation_rules(crate::ValidationRules::new(rules));
        let result = chargy.verify_record(&record(&container())).unwrap().json["chargingSessions"][0]["verificationResult"].clone();
        assert_eq!((&result["status"], &result["dimensions"]["totalEnergyPlausibility"]), (&json!("ValidSignature"), &json!("not-evaluated")));
    }

    #[test]
    fn containers_with_other_contents() {
        for text in [include_str!("../../tests/fixtures/PTBContainer/ptb-simple.json"),
                     include_str!("../../tests/fixtures/PTBContainer/ptb-simple-signature_invalid.json")] {
            let result = Chargy::new(["en"]).verify(&[crate::InputFile::new("ptb.json", text)]);
            let crate::Outcome::Failed(failure) = result else { panic!("expected a failure") };
            assert_eq!(failure.status, SessionVerificationResult::InvalidSessionFormat);
        }
    }

    /// The digests were calculated without this library, and OpenSSL verifies
    /// the signatures of both documents.
    #[test]
    fn signed_bytes_of_both_documents() {
        let text = include_str!("../../tests/fixtures/meter-keys/completed-session-with-evse-proof.chargy");
        let document = crate::json::parse(text).unwrap();
        let chargy = Chargy::new(["en"]);
        let record = chargy.verify_record(&record(&document)).unwrap();
        let series = &record.json["chargingSessions"][0]["measurements"][0];
        assert_eq!((&series["energyMeterId"], &series["obis"], &series["unit"]), (&json!("CHARGY-POI-METER-001"), &json!("1-b:1.8.0"), &json!("kWh")));
        for (index, (name, transaction, timestamp, value, digest)) in [
            ("ocmfBegin", "B", "2026-10-31T23:41:21.000+00:00", "1000", "d19a88d74b7c9a87635dec91595270d67678fdba1ed1d05dd0caaa93ca544212"),
            ("ocmfEnd", "E", "2026-11-01T00:11:21.000+00:00", "1011", "5c46b318d4b3231c227df585f1065da465e3b28acab3e39e56365297f02874dc"),
        ].into_iter().enumerate() {
            let reading = &series["values"][index];
            assert_eq!(reading["ocmfDocument"]["raw"], document[name]);
            assert_eq!([&reading["transaction"], &reading["timestamp"], &reading["value"]], [transaction, timestamp, value]);
            let details = chargy.reading_details(&record, 0, 0, index).unwrap();
            assert_eq!(details["hashedPlainText"]["value"].as_str().unwrap().replace(' ', "").to_lowercase(), digest);
        }
    }
}
