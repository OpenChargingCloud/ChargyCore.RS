/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Live links: documents about a session that is still running.

mod continuity;
mod public_keys;
mod transports;

pub use continuity::{Authority, LiveSessionDocument};
pub use public_keys::{read_public_key, LiveLinkPublicKey, UnusableKey};
pub(crate) use public_keys::decode_public_key;
pub use transports::{is_custom_header_value, is_live_transport, DEFAULT_REFRESH_SECONDS};

use crate::document_signatures::{verify_document, verify_embedded, DocumentSignatureStatus, DocumentSignaturesResult};
use crate::formats::ocmf::{self, ExternalKey};
use crate::i18n::I18n;
use crate::json::{JsonExt, Value};
use crate::model::{for_each_reading, push, Issue, Level, Parsed, Record, VerificationResult};

pub const CONTEXT: &str = "https://open.charging.cloud/contexts/chargeTransparency/live/link/1.0";

pub fn is_live_link(data: &Value) -> bool {
    data.str_at("created").is_some()
        && data.arr_at("liveTransports").is_some()
        && data.get("@context").is_some_and(|context| context.as_str() == Some(CONTEXT)
            || context.as_array().is_some_and(|c| c.iter().all(Value::is_string) && c.iter().any(|v| v == CONTEXT)))
}

/// Verifies the signatures of the document and adds the results to it.
///
/// Problems are only warnings, because the readings have signatures of their
/// own. A log message is signed by its sender, for example the grid operator
/// who limits the power. This tells that nobody invented the message, which
/// the signature of the document cannot.
pub(crate) fn verify_signatures(i18n: &I18n, live_link: &mut Value) {
    let result = verify_document(live_link);
    let mut problems = problems("DocumentSignature", &result);
    for message in live_link.items("legallyRelevantLogMessages").filter(|message| message.is_object()) {
        problems.extend(self::problems("LogMessageSignature", &verify_embedded(message, live_link, "signatures", None)));
    }
    live_link["signatureVerification"] = result.to_json();
    let mut reported = Vec::new();
    for (message, level) in problems {
        // The same problem twice is not worth two messages.
        if !reported.contains(&message) {
            push(live_link, "warnings", Issue::new(i18n.multilanguage(&message), level).to_json());
            reported.push(message);
        }
    }
}

fn problems(what: &str, result: &DocumentSignaturesResult) -> Vec<(String, Level)> {
    if result.signatures.is_empty() {
        return vec![(format!("{what}_Missing"), Level::Low)];
    }
    result.signatures.iter().filter_map(|signature| {
        let (problem, level) = match signature.status {
            DocumentSignatureStatus::ValidSignature => return None,
            DocumentSignatureStatus::InvalidSignature => ("Mismatch", Level::High),
            // These say that the signature cannot be judged, not that it is wrong.
            DocumentSignatureStatus::UnknownPublicKey | DocumentSignatureStatus::AmbiguousPublicKey => ("UnknownPublicKey", Level::Medium),
            DocumentSignatureStatus::UnsupportedAlgorithm => ("UnsupportedAlgorithm", Level::Medium),
            DocumentSignatureStatus::Malformed => ("Malformed", Level::Medium),
        };
        Some((format!("{what}_{problem}"), level))
    }).collect()
}

/// Every unusable key is reported with every reading it could have verified.
/// No genuine document has more of them.
const MAX_REPORTED_KEYS: usize = 16;

/// The meter values a live link carries, as a record that is not verified yet.
/// `None` when it has none, or none in plain OCMF.
pub(crate) fn meter_values(i18n: &I18n, live_link: &Value) -> Option<Record> {
    let section = &live_link["signedMeterValues"];
    let values = section.arr_at("values").filter(|values| !values.is_empty() && section["encodings"][0] == "OCMF")?;
    let documents = values.iter().map(|value| value.as_str().filter(|text| !text.is_empty())).collect::<Option<Vec<_>>>()?;

    let (mut usable, mut unusable) = (Vec::new(), Vec::new());
    for key in meter_value_keys(live_link) {
        match key.hex {
            Ok(hex) => usable.push(hex),
            Err(reason) => unusable.push(reason),
        }
    }
    unusable.truncate(MAX_REPORTED_KEYS);
    let mut keys: Vec<ExternalKey<'_>> = usable.iter().map(|hex| ExternalKey { value: Some(hex), encoding: Some("hex") }).collect();
    if keys.is_empty() {
        // The documents still state how keys are written here.
        keys.push(ExternalKey { value: None, encoding: Some("hex") });
    }
    match ocmf::parse_all(i18n, &documents, &keys, &Value::Null) {
        Parsed::Record(mut record) => {
            report_unusable_keys(i18n, &mut record, &unusable);
            Some(record)
        }
        Parsed::Failed(_) => None,
    }
}

/// All keys that may sign meter values, also those that cannot be read. The
/// meter often signs only the first and the last reading, and the operator
/// those in between.
fn meter_value_keys(live_link: &Value) -> impl Iterator<Item = LiveLinkPublicKey> + '_ {
    [&live_link["chargingStationOperator"], &live_link["chargingStation"]["EVSE"]["energyMeter"]].into_iter()
        .flat_map(|owner| owner.items("publicKeys"))
        .filter(|key| key.arr_at("keyUsage").is_none_or(|usages| usages.iter().any(|usage| {
            matches!(usage.as_str(), Some("signMeterValues" | "signEnergyMeterValues"))
        })))
        .filter_map(LiveLinkPublicKey::from_json)
}

/// A reading that no other key verified is not invalid when the document has a
/// key which could not be read: it may be the right one. Readings that no key
/// at all could verify keep their result.
fn report_unusable_keys(i18n: &I18n, record: &mut Record, keys: &[UnusableKey]) {
    let Some(first) = keys.first() else { return };
    let issues = |level| keys.iter().map(move |key| {
        Issue::new(i18n.multilanguage(key.reason), level).with_code(key.reason).with_details(Some(key.details.clone())).to_json()
    });
    issues(Level::Medium).for_each(|issue| record.push_issue("errors", issue));
    for session in record.json.get_mut("chargingSessions").and_then(Value::as_array_mut).into_iter().flatten() {
        for_each_reading(session, |reading| {
            use VerificationResult::{InvalidPublicKey, InvalidSignature, PublicKeyNotFound, UnknownPublicKeyFormat};
            let Some(result) = reading.get_mut("result") else { return };
            let status = result.str_at("status").and_then(|status| status.parse().ok());
            if matches!(status, Some(PublicKeyNotFound | UnknownPublicKeyFormat | InvalidPublicKey | InvalidSignature))
                && result.items("errors").all(|error| error.str_at("code") != Some("Verification_SignatureMalformed")) {
                result["status"] = first.status.into();
                issues(Level::High).for_each(|issue| push(result, "errors", issue));
            }
        });
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::{json, parse};
    use crate::bytes::{from_hex, to_hex};
    use crate::testing::TestKey;
    use crate::{Chargy, InputFile, Outcome};
    use vanaheimr_cose::{CoseCurve, CoseKey};

    const LIVE_LINK: &str = include_str!("../../tests/fixtures/live-link.json");

    fn changed(change: impl FnOnce(&mut Value)) -> Value {
        let mut live_link = parse(LIVE_LINK).unwrap();
        change(&mut live_link);
        live_link
    }

    fn warnings(live_link: &Value) -> Vec<(String, String)> {
        let Outcome::LiveLink(found) = Chargy::default().verify(&[InputFile::new("a.json", live_link.to_string())]) else { panic!() };
        found.items("warnings").map(|warning| {
            (warning.str_at("level").unwrap().to_string(), warning["message"].str_at("en").unwrap().to_string())
        }).collect()
    }

    /// How many readings have each status, and the codes of the errors.
    fn statuses(live_link: &Value) -> (usize, usize, usize, Vec<String>) {
        let record = Chargy::default().verify_live_link_meter_values(live_link).unwrap();
        let count = |status| record.sessions().flat_map(|s| s.measurements()).flat_map(|m| m.readings())
            .filter(|r| r.status() == Some(status)).count();
        (count(VerificationResult::ValidSignature), count(VerificationResult::InvalidSignature),
         count(VerificationResult::UnknownPublicKeyFormat),
         record.errors().iter().map(|error| error.str_at("code").unwrap_or_default().to_string()).collect())
    }

    fn meter_key(live_link: &mut Value) -> &mut Value {
        &mut live_link["chargingStation"]["EVSE"]["energyMeter"]["publicKeys"][0]
    }

    #[test]
    fn signatures_of_the_document() {
        let levels = |live_link: &Value| warnings(live_link).into_iter().map(|(level, _)| level).collect::<Vec<_>>();
        assert!(warnings(&parse(LIVE_LINK).unwrap()).is_empty());
        assert_eq!(levels(&changed(|link| link["lastUpdated"] = "2030-01-01T00:00:00Z".into())), ["high"]);
        assert_eq!(levels(&changed(|link| link["chargingStationOperator"]["publicKeys"] = json!([])))[0], "medium");
        // A warning that was in the document stays, the same problem is reported once.
        let twice = changed(|link| {
            let signature = link["signatures"][0].clone();
            link["signatures"] = json!([signature, signature]);
            link["warnings"] = json!([{ "level": "low", "message": { "en": "other" } }]);
        });
        assert_eq!(levels(&twice), ["low", "high"]);
        let unsigned = changed(|link| {
            link.as_object_mut().unwrap().remove("signatures");
            link["legallyRelevantLogMessages"] = json!([{ "text": "a" }, { "text": "b" }]);
        });
        assert_eq!(levels(&unsigned), ["low", "low"]);
    }

    #[test]
    fn several_keys_sign_the_readings() {
        let live_link = parse(LIVE_LINK).unwrap();
        let (valid, ..) = statuses(&live_link);
        let (by_operator, invalid, ..) = statuses(&changed(|link| meter_key(link)["keyUsage"] = json!(["signCTRs"])));
        assert!(valid > by_operator && by_operator > 0);
        assert_eq!(valid, by_operator + invalid);
        assert!(Chargy::default().verify_live_link_meter_values(&changed(
            |link| link["signedMeterValues"]["encodings"] = json!(["base64"]))).is_none());
    }

    #[test]
    fn unreadable_keys_are_no_invalid_signatures() {
        let (valid, ..) = statuses(&parse(LIVE_LINK).unwrap());
        let (by_operator, invalid, unknown, errors) = statuses(&changed(|link| meter_key(link)["encodings"] = json!(["JWK"])));
        assert_eq!((invalid, unknown, errors), (0, valid - by_operator, vec!["UnknownOrInvalidPublicKeyFormat".to_string()]));
    }

    #[test]
    fn what_is_a_live_link() {
        let with = |context: Value| is_live_link(&changed(|link| link["@context"] = context));
        assert!(with(json!(CONTEXT)) && with(json!([CONTEXT])) && with(json!(["https://example.org/other", CONTEXT])));
        for context in [json!("https://example.org/other"), json!(["https://example.org/other"]), json!([CONTEXT, 5]), json!([]), json!({}), Value::Null] {
            assert!(!with(context.clone()), "{context}");
        }
        for member in ["@context", "created", "liveTransports"] {
            assert!(!is_live_link(&changed(|link| { link.as_object_mut().unwrap().remove(member); })), "{member}");
        }
        assert!(!is_live_link(&json!([])) && !is_live_link(&Value::Null));
    }

    #[test]
    fn a_session_without_readings_yet() {
        let waiting = parse(include_str!("../../tests/fixtures/live-session/00-waiting.json")).unwrap();
        assert!(is_live_link(&waiting) && Chargy::default().verify_live_link_meter_values(&waiting).is_none());
        for values in [json!([]), json!([""]), json!([5]), json!(["OCMF|"]), Value::Null] {
            let link = changed(|link| link["signedMeterValues"]["values"] = values.clone());
            assert!(Chargy::default().verify_live_link_meter_values(&link).is_none(), "{values}");
        }
    }

    fn session(live_link: &Value) -> Value {
        Chargy::default().verify_live_link_meter_values(live_link).unwrap().json["chargingSessions"][0].clone()
    }

    /// Every key that signs readings in another notation.
    fn rewritten(change: impl Fn(&str) -> (String, Value)) -> Value {
        changed(|link| {
            let operator = link["chargingStationOperator"]["publicKeys"].as_array().unwrap().iter()
                .position(|key| key["keyUsage"].to_string().contains("signEnergyMeterValues")).unwrap();
            for pointer in [format!("/chargingStationOperator/publicKeys/{operator}"), "/chargingStation/EVSE/energyMeter/publicKeys/0".into()] {
                let key = link.pointer_mut(&pointer).unwrap();
                let (value, encodings) = change(key["value"].as_str().unwrap());
                key["value"] = value.into();
                key["encodings"] = encodings;
            }
        })
    }

    #[test]
    fn readings_with_keys_in_other_notations() {
        let (valid, ..) = statuses(&parse(LIVE_LINK).unwrap());
        let point = |info: &str| info[info.len() - 130..].to_string();
        let cose = |info: &str| {
            let point = from_hex(&point(info)).unwrap();
            let key = CoseKey::from_coordinates(CoseCurve::P256, &point[1..33], &point[33..], Default::default()).unwrap();
            (to_hex(&key.to_bytes().unwrap()), json!(["COSE_Key", "CBOR", "hex"]))
        };
        for link in [rewritten(cose), rewritten(|info| (point(info), json!(["ECPoint", "hex"])))] {
            assert_eq!(statuses(&link), (valid, 0, 0, vec![]));
            assert_eq!(session(&link)["verificationResult"]["status"], "ValidSignature");
        }

        // A meter on another curve, which signs all of the readings.
        let key = TestKey::of("ECDSA-secp256k1", 9);
        let link = changed(|link| {
            for value in link["signedMeterValues"]["values"].as_array_mut().unwrap() {
                let text = value.as_str().unwrap();
                let payload = &text[5..text.rfind('|').unwrap()];
                let signature = json!({ "SA": "ECDSA-secp256k1-SHA256", "SE": "hex", "SD": to_hex(&key.sign(payload.as_bytes())) });
                *value = format!("OCMF|{payload}|{signature}").into();
            }
            let public = key.public();
            let cose = CoseKey::from_coordinates(CoseCurve::Secp256k1, &public[1..33], &public[33..], Default::default()).unwrap();
            link["chargingStationOperator"]["publicKeys"] = json!([]);
            link["chargingStation"]["EVSE"]["energyMeter"]["publicKeys"] = json!([{
                "keyUsage": ["signMeterValues"], "algorithm": "ECDSA-secp256k1", "encodings": ["COSE_Key", "CBOR", "hex"],
                "value": to_hex(&cose.to_bytes().unwrap()),
            }]);
        });
        assert_eq!(statuses(&link), (valid, 0, 0, vec![]));
    }

    #[test]
    fn what_an_unusable_key_means_for_the_session() {
        let dimensions = |link: &Value| session(link)["verificationResult"]["dimensions"].clone();
        // A curve COSE has no number for.
        let private_use = changed(|link| {
            let point = meter_key(link)["value"].as_str().unwrap().to_string();
            let (x, y) = point[point.len() - 128..].split_at(64);
            meter_key(link)["value"] = format!("A40102203A00010000215820{x}225820{y}").into();
            meter_key(link)["encodings"] = json!(["COSE_Key", "CBOR", "hex"]);
        });
        let (_, invalid, unknown, errors) = statuses(&private_use);
        assert!(invalid == 0 && unknown > 0);
        assert_eq!(errors, ["Verification_COSEKeyCurveNotExpressible"]);
        assert_eq!(dimensions(&private_use)["publicKey"], "unsupported");
        assert_eq!(session(&private_use)["verificationResult"]["status"], "UnknownPublicKeyFormat");

        let undecodable = changed(|link| meter_key(link)["value"] = "not hexadecimal".into());
        let found = dimensions(&undecodable);
        assert_eq!((&found["publicKey"], &found["keyTrust"], &found["readings"]["invalid"]), (&json!("invalid"), &json!("not-evaluated"), &json!(0)));

        // It is reported even where it did not matter.
        let (valid, ..) = statuses(&parse(LIVE_LINK).unwrap());
        let additional = changed(|link| {
            let key = json!({ "keyUsage": ["signMeterValues"], "encodings": ["JWK"], "value": "{}" });
            link["chargingStation"]["EVSE"]["energyMeter"]["publicKeys"].as_array_mut().unwrap().push(key);
        });
        assert_eq!(statuses(&additional), (valid, 0, 0, vec!["UnknownOrInvalidPublicKeyFormat".to_string()]));
    }
}
