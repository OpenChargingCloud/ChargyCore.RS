/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! What a certificate says about a meter, and what becomes of it when the
//! meter, the time, the keys or the certificate are others.

use serde_json::{json, Value};

use super::balance;
use super::signature::canonical;
use super::tests::{codes, fixture, Case};
use super::{document, is_certificate_xml, SignaturePolicy, TrustedKey};
use crate::bytes::{from_hex, sha256, to_base64, to_hex};
use crate::chargy::{Chargy, Outcome};
use crate::json::Object;
use crate::model::{InputFile, SessionVerificationResult};
use crate::obis::EnergyDirection;
use crate::testing::{Random, TestKey};

const STATION: &str = "DE-PTB-DC-2026-8801";
const VEHICLE: &str = "EV-INLET-REF-4401";

fn connector() -> Case {
    Case::new(fixture!("hpc-connector-degradation/session.json"), fixture!("hpc-connector-degradation/dcc-trust-policy.json"),
        &[fixture!("hpc-connector-degradation/hpc-station-cable-dcc.xml")])
}

fn both_directions() -> Case {
    Case::new(fixture!("v2g-asymmetric-bias/session.json"), fixture!("v2g-asymmetric-bias/dcc-trust-policy.json"),
        &[fixture!("v2g-asymmetric-bias/v2g-station-meter-dcc.xml")])
}

fn laboratory() -> TestKey {
    TestKey::of("EdDSA-Ed25519", 77)
}

fn public_info(key: &TestKey) -> Vec<u8> {
    [&from_hex("302a300506032b6570032100").unwrap()[..], &key.public()].concat()
}

/// Replaces the signature with one of the test laboratory.
fn signed(xml: &str) -> String {
    let (start, end) = (xml.find("<Signature ").unwrap(), xml.find("</Signature>").unwrap() + "</Signature>".len());
    let bare = xml[..start].to_string() + &xml[end..];
    let digest = to_base64(&sha256(canonical(&document::parse(&bare).unwrap(), true).unwrap().as_bytes()));
    let info = format!(
        "<SignedInfo xmlns=\"http://www.w3.org/2000/09/xmldsig#\">\
         <CanonicalizationMethod Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></CanonicalizationMethod>\
         <SignatureMethod Algorithm=\"http://www.w3.org/2021/04/xmldsig-more#eddsa-ed25519\"></SignatureMethod><Reference URI=\"\">\
         <Transforms><Transform Algorithm=\"http://www.w3.org/2000/09/xmldsig#enveloped-signature\"></Transform>\
         <Transform Algorithm=\"http://www.w3.org/2001/10/xml-exc-c14n#\"></Transform></Transforms>\
         <DigestMethod Algorithm=\"http://www.w3.org/2001/04/xmlenc#sha256\"></DigestMethod><DigestValue>{digest}</DigestValue>\
         </Reference></SignedInfo>"
    );
    let signature = format!(
        "<Signature xmlns=\"http://www.w3.org/2000/09/xmldsig#\">{info}<SignatureValue>{}</SignatureValue><KeyInfo>\
         <dsig11:DEREncodedKeyValue xmlns:dsig11=\"http://www.w3.org/2009/xmldsig11#\">{}</dsig11:DEREncodedKeyValue></KeyInfo></Signature>",
        to_base64(&laboratory().sign(info.as_bytes())), to_base64(&public_info(&laboratory())),
    );
    xml[..start].to_string() + &signature + &xml[end..]
}

impl Case {
    fn station(&mut self) -> &mut Value {
        &mut self.record["chargingStations"][0]["energyMeters"][0]
    }

    fn vehicle(&mut self) -> &mut Value {
        &mut self.record["electricVehicles"][0]["energyMeters"][0]
    }

    /// Changes the certificate without signing it again.
    fn edit(&mut self, index: usize, change: impl Fn(&str) -> String) {
        let text = String::from_utf8(self.policy.certificates[index].data.clone()).unwrap();
        let changed = change(&text);
        assert_ne!(text, changed);
        self.policy.certificates[index].data = changed.into_bytes();
        let meter = if index == 0 { self.station() } else { self.vehicle() };
        meter.as_object_mut().unwrap().remove("dccHash");
    }

    /// Changes the certificate. A trusted laboratory signs the result.
    fn reissue(&mut self, index: usize, change: impl Fn(&str) -> String) {
        self.edit(index, |text| signed(&change(text)));
        self.policy.trusted_keys.push(TrustedKey {
            algorithm: "ed25519".into(), spki_hex: Some(to_hex(&public_info(&laboratory()))), ..TrustedKey::default()
        });
    }

    /// Another time for everything in the session.
    fn postpone(&mut self, from: &str, to: &str) {
        self.record = serde_json::from_str(&self.record.to_string().replace(from, to)).unwrap();
    }
}

fn replace(text: &str, from: &str, to: &str) -> String {
    assert!(text.contains(from), "{from}");
    text.replace(from, to)
}

#[test]
fn device_time_and_uncertainty() {
    type Change = fn(&mut Case);
    let cases: [(&str, Change, &str, &str, &str); 19] = [
        ("serial number", |case| {
            let meter = json!({ "@id": STATION, "hardware": { "serialNumber": "DE-CHEAP-9999" }, "dccXml": fixture!("dc-overbilling-60kwh/ev-inlet-meter-dcc.xml") });
            *case.station() = meter;
        }, STATION, "device-mismatch", "DCC_DEVICE_MISMATCH"),
        ("manufacturer", |case| case.station()["manufacturer"]["name"] = "Counterfeit Meters Ltd".into(),
            STATION, "device-mismatch", "DCC_MANUFACTURER_MISMATCH"),
        ("model", |case| case.station()["model"]["name"] = "AST-AC11".into(), STATION, "device-mismatch", "DCC_MODEL_MISMATCH"),
        ("firmware", |case| case.station()["firmware"]["version"] = "3.0.0".into(),
            STATION, "firmware-mismatch", "DCC_FIRMWARE_MISMATCH"),
        ("unknown firmware in the certificate", |case| {
            case.policy.require_firmware_match = true;
            case.reissue(0, |text| replace(text, "<dcc:type>firmware", "<dcc:type>application"));
        }, STATION, "firmware-mismatch", "DCC_FIRMWARE_MISMATCH"),
        ("before the calibration", |case| case.postpone("2026-12-10T14", "2026-06-14T22"),
            STATION, "not-yet-valid", "DCC_NOT_YET_VALID"),
        ("after the period of the certificate", |case| case.postpone("2026-12-10T14", "2027-09-02T10"),
            VEHICLE, "expired", "DCC_EXPIRED"),
        ("too old for the policy", |case| case.policy.max_calibration_age_days = Some(90.0), STATION, "expired", "DCC_EXPIRED"),
        ("no age", |case| case.policy.max_calibration_age_days = Some(0.0), STATION, "expired", "DCC_EXPIRED"),
        ("not a number", |case| case.policy.max_calibration_age_days = Some(f64::NAN), STATION, "expired", "DCC_EXPIRED"),
        ("withdrawn", |case| case.reissue(0, |text| replace(text, "<dcc:valid>true", "<dcc:valid>false")),
            STATION, "expired", "DCC_STATEMENT_INVALID"),
        ("failed", |case| case.reissue(0, |text| replace(text, "<dcc:conformity>pass", "<dcc:conformity>fail")),
            STATION, "expired", "DCC_STATEMENT_INVALID"),
        ("current", |case| case.record["chargingSessions"][0]["evMeasurements"][0]["values"][0]["contextTelemetry"]["current"] = "580 A".into(),
            STATION, "out-of-range", "DCC_OPERATING_RANGE_EXCEEDED"),
        ("discharge current", |case| {
            case.record["chargingSessions"][0]["evMeasurements"][0]["values"][0]["contextTelemetry"]["current"] = "-580 A".into();
        }, STATION, "out-of-range", "DCC_OPERATING_RANGE_EXCEEDED"),
        ("voltage", |case| case.record["chargingSessions"][0]["evMeasurements"][0]["values"][0]["contextTelemetry"]["voltage"] = "1050 V".into(),
            STATION, "out-of-range", "DCC_OPERATING_RANGE_EXCEEDED"),
        ("temperature", |case| {
            case.record["chargingSessions"][0]["evMeasurements"][0]["values"][0]["contextTelemetry"]["batteryTemperature"] = "65 °C".into();
        }, STATION, "out-of-range", "DCC_OPERATING_RANGE_EXCEEDED"),
        ("better than certified", |case| case.vehicle()["estimatedRelativeUncertainty"] = "(0.0 ±0.05) %, k=2".into(),
            VEHICLE, "uncertainty-understated", "DCC_UNCERTAINTY_UNDERSTATED"),
        ("plain number better than certified", |case| case.vehicle()["estimatedRelativeUncertainty"] = "0.05 %".into(),
            VEHICLE, "uncertainty-understated", "DCC_UNCERTAINTY_UNDERSTATED"),
        ("reading better than certified", |case| {
            let last = case.record["chargingSessions"][0]["evMeasurements"][0]["values"].as_array_mut().unwrap().last_mut().unwrap();
            last["value"] = "(48257.600 ±0.020) kWh, k=2".into();
        }, VEHICLE, "uncertainty-understated", "DCC_UNCERTAINTY_UNDERSTATED"),
    ];
    for (name, change, meter, status, code) in cases {
        let mut case = Case::overbilling();
        change(&mut case);
        let result = case.run();
        let group = if meter == STATION { "stationMeters" } else { "evMeters" };
        let meter = &result[group][meter];
        assert_eq!((&meter["status"], &meter["trusted"]), (&json!(status), &json!(false)), "{name}: {meter}");
        assert!(codes(meter).contains(&code), "{name}: {meter}");
        assert_eq!(meter["uncertaintyConsistent"], status != "uncertainty-understated", "{name}");
        // No credit for the uncertainty of a certificate that does not apply.
        assert_eq!(result["chargeBalance"]["budget"]["decision"], "notEvaluated", "{name}");
        assert_eq!(result["chargeBalance"]["budget"]["reason"], "UNCERTAINTY_UNAVAILABLE", "{name}");
    }
}

#[test]
fn limits_that_are_just_kept() {
    type Change = fn(&mut Case);
    let cases: [(&str, Change); 6] = [
        // The calibration ended on 2026-06-15, 178 days before the session.
        ("age", |case| case.policy.max_calibration_age_days = Some(178.9)),
        ("day of the calibration", |case| case.postpone("2026-12-10T14", "2026-06-15T00")),
        ("current", |case| case.record["chargingSessions"][0]["evMeasurements"][0]["values"][0]["contextTelemetry"]["current"] = "500 A".into()),
        ("temperature", |case| {
            case.record["chargingSessions"][0]["evMeasurements"][0]["values"][0]["contextTelemetry"]["batteryTemperature"] = "55 °C".into();
        }),
        ("shorter manufacturer", |case| case.station()["manufacturer"]["name"] = "ast international".into()),
        ("firmware", |case| case.policy.require_firmware_match = true),
    ];
    for (name, change) in cases {
        let mut case = Case::overbilling();
        change(&mut case);
        let result = case.run();
        assert_eq!(result["stationMeters"][STATION]["status"], "verified", "{name}: {result}");
    }
    let mut case = Case::overbilling();
    case.policy.max_calibration_age_days = Some(177.0);
    assert_eq!(case.run()["stationMeters"][STATION]["status"], "expired");
}

#[test]
fn healthy_connector() {
    let mut case = connector();
    case.record["chargingSessions"][0]["evReconciliation"]["connectorDiagnostics"]["estimatedContactAndCableResistance"] =
        "(1.12 ±0.05) mΩ, k=2".into();
    let result = case.run();
    assert_eq!(result["connectorCheck"]["status"], "withinCalibratedBounds");
    assert!(result["connectorCheck"].get("peakExcessHeatPowerWatts").is_none());
    assert!(!codes(&result).contains(&"DCC_CONNECTOR_RESISTANCE_EXCEEDED"));
    // sqrt(0.05² + 0.05²) mΩ above the calibrated resistance is still possible.
    for (resistance, status) in [("(1.1707 ±0.05) mΩ, k=2", "withinCalibratedBounds"), ("(1.1708 ±0.05) mΩ, k=2", "degraded")] {
        case.record["chargingSessions"][0]["evReconciliation"]["connectorDiagnostics"]["estimatedContactAndCableResistance"] = resistance.into();
        assert_eq!(case.run()["connectorCheck"]["status"], status, "{resistance}");
    }
    case.record["chargingSessions"][0]["evReconciliation"].as_object_mut().unwrap().remove("connectorDiagnostics");
    assert!(case.run().get("connectorCheck").is_none());
}

fn between<'a>(text: &'a str, from: &str, to: &str) -> &'a str {
    let start = text.find(from).unwrap();
    &text[start..start + text[start..].find(to).unwrap() + to.len()]
}

/// Adds an element after the unit of each reference and measured value.
fn with_uncertainties(text: &str, element: &str) -> String {
    let mut parts = text.split_inclusive("<dcc:quantity refType=\"basic_");
    let mut out = parts.next().unwrap().to_string();
    for part in parts {
        let has_energy = part.starts_with("referenceValue") || part.starts_with("measuredValue");
        out += &if has_energy { part.replacen("</si:unitXMLList>", &format!("</si:unitXMLList>{element}"), 1) } else { part.to_string() };
    }
    assert_ne!(out, text);
    out
}

const EXPANDED: &str = "<si:measurementUncertaintyUnivariateXMLList><si:expandedMUXMLList>\
    <si:valueExpandedMUXMLList>0.03</si:valueExpandedMUXMLList><si:coverageFactorXMLList>2</si:coverageFactorXMLList>\
    <si:coverageProbabilityXMLList>0.95</si:coverageProbabilityXMLList></si:expandedMUXMLList></si:measurementUncertaintyUnivariateXMLList>";

#[test]
fn a_negative_zero_is_a_zero() {
    for zero in ["0.000", "-0.000"] {
        // The meter shows nothing at the load point without energy.
        let mut case = both_directions();
        case.edit(0, |text| {
            let text = replace(text, ">10.000 ", ">0.000 ").replace(">10.140 ", &format!(">{zero} ")).replace(">9.860 ", &format!(">{zero} "));
            with_uncertainties(&text, EXPANDED)
        });
        let result = case.run();
        let meter = &result["stationMeters"]["DE-V2G-METER-7703"];
        // sqrt(0.03² + 0.03²) kWh at the load point of 25 kWh.
        for (direction, bias) in [("chargeCalibration", "1.4 %"), ("dischargeCalibration", "-1.4 %")] {
            assert_eq!(meter[direction]["relativePercent"], "0.169706 %", "{zero}: {meter}");
            assert_eq!(meter[direction]["systematicBiasPercent"], bias, "{zero}");
        }

        let mut case = Case::overbilling();
        case.edit(0, |text| ["20", "200", "-25"].iter().fold(text.to_string(), |text, limit| {
            replace(&text, &format!("<si:valueLowerBoundIncluded>{limit}<"), &format!("<si:valueLowerBoundIncluded>{zero}<"))
        }));
        assert_eq!(case.run()["stationMeters"][STATION]["calibratedRanges"], json!([
            { "quantity": "current", "min": "0", "max": "500", "unit": "A" },
            { "quantity": "voltage", "min": "0", "max": "1000", "unit": "V" },
            { "quantity": "temperature", "min": "273.15", "max": "328.15", "unit": "K" },
        ]), "{zero}");

        let single = |text: &str| replace(text, "<si:value>1.10<", &format!("<si:value>{zero}<"));
        let hybrid = |text: &str| {
            let text = single(text);
            let at = text.find("\\milli\\ohm").unwrap();
            let start = text[..at].rfind("<si:real>").unwrap();
            let real = between(&text[start..], "<si:real>", "</si:real>");
            let ohm = replace(&replace(real, "\\milli\\ohm", "\\ohm"), ">0.05<", ">0.00005<");
            replace(&text, real, &format!("<si:hybrid>{real}{ohm}</si:hybrid>"))
        };
        for change in [&single as &dyn Fn(&str) -> String, &hybrid] {
            let mut case = connector();
            case.edit(0, change);
            let result = case.run();
            let meter = &result["stationMeters"]["DE-HPC-METER-9902"];
            assert_eq!(meter["cableResistance"]["displayText"], "(0 ±0.05) mΩ, k=2", "{zero}: {meter}");
        }
    }
}

/// Older certificates state the uncertainty directly within the value.
#[test]
fn outdated_uncertainties_count_like_the_current_ones() {
    let list = |value: &str| format!("<si:expandedUncXMLList><si:uncertaintyXMLList>{value}</si:uncertaintyXMLList>\
        <si:coverageFactorXMLList>2</si:coverageFactorXMLList><si:coverageProbabilityXMLList>0.95</si:coverageProbabilityXMLList></si:expandedUncXMLList>");
    let mut case = both_directions();
    case.edit(0, |text| with_uncertainties(text, &list("0.03")));
    let result = case.run();
    let meter = &result["stationMeters"]["DE-V2G-METER-7703"];
    let mut current = both_directions();
    current.edit(0, |text| with_uncertainties(text, EXPANDED));
    for direction in ["chargeCalibration", "dischargeCalibration"] {
        // sqrt(0.03² + 0.03²) kWh at the load point of 10 kWh.
        assert_eq!(meter[direction]["relativePercent"], "0.424264 %", "{meter}");
        assert_eq!(meter[direction], current.run()["stationMeters"]["DE-V2G-METER-7703"][direction]);
    }

    let mut case = connector();
    case.edit(0, |text| {
        let at = text.find("<si:valueExpandedMU>0.05<").unwrap();
        let start = text[..at].rfind("<si:measurementUncertaintyUnivariate>").unwrap();
        let real = between(&text[start..], "<si:measurementUncertaintyUnivariate>", "</si:measurementUncertaintyUnivariate>");
        replace(text, real, "<si:expandedUnc><si:uncertainty>0.05</si:uncertainty><si:coverageFactor>2</si:coverageFactor>\
            <si:coverageProbability>0.95</si:coverageProbability></si:expandedUnc>")
    });
    let result = case.run();
    assert_eq!(result["stationMeters"]["DE-HPC-METER-9902"]["cableResistance"]["displayText"], "(1.1 ±0.05) mΩ, k=2");
}

#[test]
fn a_hybrid_signature_can_be_required() {
    for (policy, station, vehicle) in [
        (SignaturePolicy::RequireAllPresentValid, "verified", "verified"),
        (SignaturePolicy::RequireHybrid, "verified", "signature-invalid"),
        (SignaturePolicy::RequirePostQuantum, "verified", "signature-invalid"),
    ] {
        let mut case = Case::overbilling();
        case.policy.signature_policy = policy;
        let result = case.run();
        assert_eq!(result["stationMeters"][STATION]["status"], station, "{policy:?}");
        let meter = &result["evMeters"][VEHICLE];
        assert_eq!(meter["status"], vehicle, "{policy:?}");
        assert_eq!(codes(meter).contains(&"DCC_SIGNATURE_POLICY_UNSATISFIED"), vehicle != "verified", "{policy:?}");
    }
}

#[test]
fn what_an_unknown_signer_says_is_shown_but_not_trusted() {
    let mut case = Case::overbilling();
    case.policy.trusted_keys.clear();
    case.policy.max_calibration_age_days = None;
    let result = case.run();
    assert_eq!(result["status"], "not-evaluated");
    let hash = |data: &[u8]| format!("sha256:{}", to_hex(&sha256(data)));
    assert_eq!(result["declaredMeters"], json!([
        { "role": "station", "meterId": STATION, "dccHash": hash(&case.policy.certificates[0].data),
          "dccUrl": "https://dcc.open.charging.cloud/DE-DAKKS-DC-2026-8801.dcc.xml", "hasInlineXml": false },
        { "role": "vehicle", "meterId": VEHICLE, "dccHash": hash(&case.policy.certificates[1].data),
          "dccUrl": "https://dcc.open.charging.cloud/DE-PTB-EVREF-2026-4401.dcc.xml", "hasInlineXml": false },
    ]));
    let station = &result["stationMeters"][STATION];
    for (key, value) in [
        ("status", "untrusted-signer"), ("binding", "match"), ("schema", "valid"), ("signature", "intact"), ("signer", "noTrustAnchors"),
        ("contentBasis", "unauthenticated"), ("certificateId", "DE-DAKKS-DC-2026-8801"), ("validUntilDate", "2028-06-15"),
        ("laboratoryName", "DAkkS Accredited DC Metrology Lab"),
    ] {
        assert_eq!(station[key], value, "{key}");
    }
    assert_eq!((&station["trusted"], &station["chargeCalibration"]["relativePercent"]), (&json!(false), &json!("0.18 %")));
    assert_eq!(result["chargeBalance"]["budget"]["decision"], "notEvaluated");
    for finding in station["findings"].as_array().unwrap() {
        assert_eq!(finding["severity"], "informational", "{finding}");
    }
    // Without keys a deviation is no more than a hint.
    case.postpone("2026-12-10T14", "2029-01-10T14");
    case.station()["model"]["name"] = "AST-AC11".into();
    let result = case.run();
    assert_eq!((&result["status"], &result["stationMeters"][STATION]["status"]), (&json!("not-evaluated"), &json!("untrusted-signer")));
    for code in ["DCC_EXPIRED", "DCC_MODEL_MISMATCH"] {
        let found = result["stationMeters"][STATION]["findings"].as_array().unwrap().iter().find(|f| f["code"] == code).unwrap();
        assert_eq!(found["severity"], "informational", "{code}");
    }
    // A forgery is one without any key.
    let mut case = Case::overbilling();
    case.policy.trusted_keys.clear();
    case.edit(0, |text| replace(text, ">0.18<", ">0.01<"));
    let result = case.run();
    assert_eq!((&result["status"], &result["stationMeters"][STATION]["status"]), (&json!("invalid"), &json!("signature-invalid")));
    // Another laboratory.
    let mut case = Case::overbilling();
    case.policy.trusted_keys = vec![TrustedKey {
        algorithm: "ed25519".into(), spki_hex: Some(to_hex(&public_info(&laboratory()))), ..TrustedKey::default()
    }];
    let result = case.run();
    let station = &result["stationMeters"][STATION];
    assert_eq!((&result["status"], &station["signer"], &station["signature"]), (&json!("warning"), &json!("unknown"), &json!("intact")));
    assert_eq!((&station["trusted"], codes(station)), (&json!(false), vec!["DCC_UNTRUSTED_SIGNER"]));
}

#[test]
fn a_signature_without_a_key_cannot_be_checked() {
    let without_key = |text: &str| replace(text, between(text, "<KeyInfo>", "</KeyInfo>"), "");
    for (keep, signer, code) in [(0, "noTrustAnchors", "DCC_NO_TRUST_ANCHORS"), (1, "unknown", "DCC_UNTRUSTED_SIGNER")] {
        let mut case = both_directions();
        case.edit(0, without_key);
        case.policy.trusted_keys = vec![TrustedKey {
            algorithm: "ed25519".into(), raw_public_key_hex: Some(to_hex(&laboratory().public())), ..TrustedKey::default()
        }; keep];
        let result = case.run();
        let meter = &result["stationMeters"]["DE-V2G-METER-7703"];
        assert_eq!((&meter["signature"], &meter["signer"]), (&json!("notCheckable"), &json!(signer)), "{meter}");
        assert!(codes(meter).contains(&code));
    }
    // The right key needs no hint.
    let mut case = both_directions();
    case.edit(0, without_key);
    assert_eq!(case.run()["stationMeters"]["DE-V2G-METER-7703"]["signature"], "intact");
}

#[test]
fn unsigned_or_hostile_certificates() {
    type Change = fn(&str) -> String;
    let cases: [(&str, Change, &str, &str); 4] = [
        ("unsigned", |text| replace(text, between(text, "<Signature ", "</Signature>"), ""), "unsigned", "DCC_UNSIGNED"),
        ("document type", |text| replace(text, "<dcc:digitalCalibrationCertificate ",
            "<!DOCTYPE foo [<!ENTITY xxe \"bar\">]><dcc:digitalCalibrationCertificate "), "schema-invalid", "DCC_SCHEMA_INVALID"),
        ("without customer", |text| replace(text, between(text, "<dcc:customer>", "</dcc:customer>"), ""), "schema-invalid", "DCC_SCHEMA_INVALID"),
        ("cut", |text| text[..text.len() / 2].into(), "schema-invalid", "DCC_SCHEMA_INVALID"),
    ];
    for (name, change, status, code) in cases {
        let mut case = Case::overbilling();
        case.edit(0, change);
        let text = String::from_utf8(case.policy.certificates.remove(0).data).unwrap();
        case.station()["dccXml"] = text.into();
        let result = case.run();
        let meter = &result["stationMeters"][STATION];
        assert_eq!((&meter["status"], &meter["trusted"]), (&json!(status), &json!(false)), "{name}: {meter}");
        assert!(codes(meter).contains(&code), "{name}: {meter}");
    }
    let xml = fixture!("dc-overbilling-60kwh/station-meter-dcc.xml");
    assert!(is_certificate_xml(xml));
    for text in ["<signedMeterValues/>", "<digitalCalibrationCertificate xmlns=\"https://evil.example/dcc\"/>", "not xml", ""] {
        assert!(!is_certificate_xml(text), "{text}");
    }
    for hash in ["md5:1234", "sha256:", "sha256:00", "sha1:0000000000000000000000000000000000000000"] {
        assert_eq!(super::checks::declared_digest(hash), None, "{hash}");
    }
}

#[test]
fn keys_in_every_notation() {
    let case = connector();
    let info = from_hex(case.policy.trusted_keys[0].spki_hex.as_deref().unwrap()).unwrap();
    let key = || TrustedKey { algorithm: "ed25519".into(), ..TrustedKey::default() };
    let pem = format!("-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n", to_base64(&info));
    for (name, key, is_trusted, is_invalid) in [
        ("PEM", TrustedKey { public_key_pem: Some(pem), ..key() }, true, false),
        ("raw", TrustedKey { raw_public_key_hex: Some(to_hex(&info[12..])), ..key() }, true, false),
        ("nothing", key(), false, true),
        ("short", TrustedKey { raw_public_key_hex: Some("00".into()), ..key() }, false, true),
        ("no PEM", TrustedKey { public_key_pem: Some("-----BEGIN".into()), ..key() }, false, true),
        ("other algorithm", TrustedKey { algorithm: "p256".into(), spki_hex: Some(to_hex(&info)), ..key() }, false, true),
        ("unknown algorithm", TrustedKey { algorithm: "rsa".into(), spki_hex: Some(to_hex(&info)), ..key() }, false, true),
    ] {
        let mut case = connector();
        case.policy.trusted_keys = vec![key];
        let result = case.run();
        let meter = &result["stationMeters"]["DE-HPC-METER-9902"];
        assert_eq!(meter["signer"] == "trusted", is_trusted, "{name}: {meter}");
        assert_eq!(codes(meter).contains(&"DCC_TRUST_KEY_INVALID"), is_invalid, "{name}");
    }
}

/// Parts of a device, nested lists and the units a laboratory may use.
#[test]
fn other_ways_to_write_a_certificate() {
    let real = |value: &str, unit: &str, uncertainty: &str| {
        format!("<si:real><si:value>{value}</si:value><si:unit>{unit}</si:unit>{uncertainty}</si:real>")
    };
    let univariate = |text: &str| format!("<si:measurementUncertaintyUnivariate>{text}</si:measurementUncertaintyUnivariate>");
    let standard = univariate("<si:standardMU><si:valueStandardMU>250</si:valueStandardMU></si:standardMU>");
    let expanded = univariate("<si:expandedMU><si:valueExpandedMU>36000</si:valueExpandedMU><si:coverageFactor>2</si:coverageFactor>\
        <si:coverageProbability>0.95</si:coverageProbability></si:expandedMU>");
    let quantity = |kind: &str, value: String| format!("<dcc:quantity{kind}>{value}</dcc:quantity>");
    let data = format!(
        "<dcc:list refType=\"chargy_charge\">{}{}{}<dcc:uncertainties><dcc:uncertainty><dcc:relativeUncertainty>\
         <dcc:relativeUncertaintyValue>0.001</dcc:relativeUncertaintyValue><si:unitRelativeUncertainty>\\one</si:unitRelativeUncertainty>\
         <si:coverageFactor>2</si:coverageFactor></dcc:relativeUncertainty></dcc:uncertainty></dcc:uncertainties></dcc:list>",
        quantity(" refType=\"basic_measurementErrorRelative\"", real("500", "\\ppm", &standard)),
        quantity(" refType=\"chargy_absoluteEnergyUncertainty\"", real("36000", "\\joule", &expanded)),
        quantity("", real("1.5", "\\ohm", "")),
    );
    let power = "<dcc:quantity refType=\"chargy_operatingRange\"><si:realListXMLList><si:valueXMLList>1000 150000</si:valueXMLList>\
        <si:unitXMLList>\\watt</si:unitXMLList></si:realListXMLList></dcc:quantity>";
    let part = format!("</dcc:identification></dcc:identifications><dcc:subItems><dcc:item><dcc:name><dcc:content>Part</dcc:content></dcc:name>\
        <dcc:identifications><dcc:identification><dcc:issuer>manufacturer</dcc:issuer><dcc:value>{STATION}</dcc:value></dcc:identification>\
        </dcc:identifications></dcc:item></dcc:subItems></dcc:item>");

    let mut case = Case::overbilling();
    case.reissue(0, |text| {
        let text = replace(text, &format!("<dcc:value>{STATION}"), "<dcc:value>DISPENSER-01");
        let text = replace(&text, "</dcc:identification></dcc:identifications></dcc:item>", &part);
        let text = replace(&text, "<dcc:data><dcc:quantity refType=\"chargy_operatingRange\">",
            &format!("<dcc:data>{power}<dcc:quantity refType=\"chargy_operatingRange\">"));
        let quantity = between(&text, "<dcc:quantity refType=\"basic_nominalValue\">", "</dcc:quantity>").to_string();
        replace(&text, &quantity, &data)
    });
    case.station().as_object_mut().unwrap().remove("manufacturer");
    case.station().as_object_mut().unwrap().remove("model");
    let result = case.run();
    let meter = &result["stationMeters"][STATION];
    assert_eq!(meter["status"], "verified", "{meter}");
    assert!(meter["matchedItemIdentifications"].as_array().unwrap().contains(&json!(STATION)));
    let calibration = &meter["chargeCalibration"];
    assert_eq!(calibration["relativePercent"], "0.1 %");
    assert_eq!(calibration["absoluteEnergyJoules"], "36000 J");
    assert_eq!(calibration["systematicBiasPercent"], "0.05 %");
    assert_eq!(meter["cableResistance"]["displayText"], "(1.5 ±0) Ω, k=1");
    assert_eq!(meter["calibratedRanges"][2], json!({ "quantity": "power", "min": "1000", "max": "150000", "unit": "W" }));

    // The meter of the vehicle reports more power than the calibration covers.
    case.record["chargingSessions"][0]["evMeasurements"].as_array_mut().unwrap().push(json!({
        "energyMeterId": VEHICLE, "name": "EV_POWER_ACTIVE", "valueType": "gauge", "direction": "charge",
        "values": [{ "timestamp": "2026-12-10T14:10:00.000Z", "value": "200 kW" }]
    }));
    let result = case.run();
    assert_eq!(result["stationMeters"][STATION]["rangeViolations"][0]["quantity"], "power");
    // The gauge is no second energy.
    assert!(result.get("chargeBalance").is_some());
}

/// A certificate within the record, and a meter without one.
#[test]
fn certificates_within_the_record() {
    let mut case = Case::overbilling();
    let xml = String::from_utf8(case.policy.certificates.remove(0).data).unwrap();
    case.station()["dccXml"] = xml.into();
    let result = case.run();
    assert_eq!(result["stationMeters"][STATION]["status"], "verified");
    assert_eq!(result["declaredMeters"][0]["hasInlineXml"], true);

    let mut case = Case::overbilling();
    case.policy.certificates.clear();
    for name in ["dccHash", "dccUrl"] {
        case.station().as_object_mut().unwrap().remove(name);
        case.vehicle().as_object_mut().unwrap().remove(name);
    }
    let result = case.run();
    assert_eq!((&result["status"], &result["declaredMeters"], codes(&result)), (&json!("not-evaluated"), &json!([]), vec![]));
    assert!(result.get("chargeBalance").is_none());
}

fn of_both(station: Value, vehicle: Value, energies: (i64, i64), direction: EnergyDirection, tolerance: i64) -> Value {
    let is_charge = direction == EnergyDirection::Charge;
    let (name, obis) = if is_charge { ("charge", "1-0:1.8.0") } else { ("discharge", "1-0:2.8.0") };
    let session = json!({
        "measurements": [{ "energyMeterId": "S", "name": "ENERGY", "obis": obis, "unit": "J", "scale": 0, "alreadyScaled": true, "values": [
            { "timestamp": "2026-01-01T00:00:00Z", "value": "0" },
            { "timestamp": "2026-01-01T01:00:00Z", "value": energies.0.to_string() },
        ] }],
        "evMeasurements": [{ "energyMeterId": "V", "name": "EV_ENERGY", "direction": name, "measuringPoint": "inlet", "values": [
            { "timestamp": "2026-01-01T00:00:00Z", "value": "(0 ±1) J, k=2" },
            { "timestamp": "2026-01-01T01:00:00Z", "value": format!("({} ±1) J, k=2", energies.1) },
        ] }],
    });
    let policy = json!({ "tolerance": format!("{tolerance} J"), "coverageFactor": "2", "unlistedCorrelations": "independent" });
    let results = |id: &str, result| Object::from_iter([(id.to_string(), result)]);
    balance::of(&session, direction, &policy, &results("S", station), &results("V", vehicle)).unwrap()
}

/// INV-013: the balance decides like exact integers. A better certificate
/// never turns a decision around, and one that is not trusted decides nothing.
#[test]
fn the_balance_decides_like_exact_integers() {
    let certificate = |basis_points: i64, trusted: bool| {
        let percent = crate::decimal::Decimal::new(basis_points, -2).to_fixed();
        let calibration = json!({ "relativePercent": format!("{percent} %"), "coverageFactor": "2" });
        json!({ "trusted": trusted, "certificateId": "C", "chargeCalibration": calibration, "dischargeCalibration": calibration })
    };
    let decide = |residual: i64, tolerance: i64, variance: i128| {
        let margin = i128::from(tolerance - residual.abs());
        match (margin >= 0, margin * margin - 4 * variance) {
            (true, beyond) if beyond >= 0 => "conforming",
            (false, beyond) if beyond > 0 => "nonConforming",
            _ => "indeterminate",
        }
    };
    let mut random = Random::new(13);
    let mut seen = std::collections::BTreeMap::new();
    for _ in 0..300 {
        let direction = *random.pick(&[EnergyDirection::Charge, EnergyDirection::Discharge]);
        // An expanded uncertainty of n hundredths of a per cent is 2 · units · n joules.
        let (station, vehicle) = (random.between(1, 500), random.between(1, 500));
        let vehicle = if random.flag() { vehicle } else { (station + random.between(-20, 20)).max(1) };
        let energies = (station * 20000, vehicle * 20000);
        let (p, q) = (random.between(1, 150), random.between(1, 150));
        let (worse_p, worse_q) = (p + random.between(0, 150), q + random.between(0, 150));
        let tolerance = random.between(1, 2_000_000);
        let residual = if direction == EnergyDirection::Charge { energies.0 - energies.1 } else { energies.1 - energies.0 };
        let check = |p: i64, q: i64| {
            let result = of_both(certificate(p, true), certificate(q, true), energies, direction, tolerance);
            let budget = &result["budget"];
            let (u, v) = (i128::from(station * p), i128::from(vehicle * q));
            let variance = u * u + v * v;
            assert_eq!(budget["residual"], format!("{residual} J"));
            assert_eq!(budget["varianceJoulesSquared"], variance.to_string());
            let decision = decide(residual, tolerance, variance);
            assert_eq!(budget["decision"], decision, "{result}");
            decision
        };
        let (better, worse) = (check(p, q), check(worse_p, worse_q));
        *seen.entry(better).or_insert(0) += 1;
        if worse != "indeterminate" {
            assert_eq!(better, worse);
        }
        for (station, vehicle) in [(false, true), (true, false), (false, false)] {
            let result = of_both(certificate(p, station), certificate(q, vehicle), energies, direction, tolerance);
            assert_eq!(result["budget"]["decision"], "notEvaluated");
            assert_eq!(result["budget"]["varianceJoulesSquared"], Value::Null);
        }
    }
    assert!(seen.len() == 3 && seen.values().all(|count| *count > 10), "{seen:?}");
}

/// INV-014: the age of the calibration and the guard band of a whole session.
#[test]
fn age_of_the_calibration_and_tolerance() {
    let mut random = Random::new(14);
    let ages = [207, 208].into_iter().chain((0..20).map(|_| random.between(50, 400))).collect::<Vec<_>>();
    for age in ages {
        let tolerance = random.between(100, 1500);
        let mut case = both_directions();
        case.policy.max_calibration_age_days = Some(age as f64);
        case.balance = Some(json!({ "tolerance": format!("{tolerance} Wh"), "coverageFactor": "2", "unlistedCorrelations": "independent" }));
        let result = case.run();
        // From 2026-05-21 to 2026-12-15 it is 208 days. The residual is 0.7 kWh.
        for (balance, variance) in [("chargeBalance", 51_138_872_100i128), ("dischargeBalance", 50_118_272_100)] {
            let margin = i128::from(tolerance * 3600 - 2_520_000);
            let expected = match margin * margin - 4 * variance {
                _ if age < 208 => "notEvaluated",
                beyond if margin >= 0 && beyond >= 0 => "conforming",
                beyond if margin < 0 && beyond > 0 => "nonConforming",
                _ => "indeterminate",
            };
            assert_eq!(result[balance]["budget"]["decision"], expected, "{age} days, {tolerance} Wh, {balance}");
        }
    }
}

fn files(names: &[(&str, &str)]) -> Vec<InputFile> {
    names.iter().map(|(name, text)| InputFile::new(*name, text.as_bytes().to_vec())).collect()
}

/// Certificates next to the record find their meters on import. Alone they
/// are no charge transparency record.
#[test]
fn certificates_among_the_files() {
    let station = ("station.xml", fixture!("dc-overbilling-60kwh/station-meter-dcc.xml"));
    let vehicle = ("vehicle.xml", fixture!("dc-overbilling-60kwh/ev-inlet-meter-dcc.xml"));
    let session = ("session.json", fixture!("dc-overbilling-60kwh/session.json"));
    let verified = |chargy: &Chargy, names: &[(&str, &str)]| match chargy.verify(&files(names)) {
        Outcome::Record(record) => record.json["chargingSessions"][0]["evVerificationResult"]["dccVerification"].clone(),
        other => panic!("{other:?}"),
    };
    let plain = Chargy::new(["en"]);
    let result = verified(&plain, &[session, station, vehicle]);
    assert_eq!((&result["status"], &result["stationMeters"][STATION]["signer"]), (&json!("not-evaluated"), &json!("noTrustAnchors")));

    let policy = Case::overbilling().policy;
    let trusting = Chargy::new(["en"]).with_dcc_trust(Some(super::TrustPolicy { certificates: Vec::new(), ..policy }));
    for names in [[session, station, vehicle], [vehicle, station, session]] {
        let result = verified(&trusting, &names);
        for (group, meter) in [("stationMeters", STATION), ("evMeters", VEHICLE)] {
            assert_eq!(result[group][meter]["status"], "verified", "{result}");
        }
    }
    let result = verified(&trusting, &[session]);
    for (group, meter) in [("stationMeters", STATION), ("evMeters", VEHICLE)] {
        let meter = &result[group][meter];
        for (key, value) in [
            ("status", json!("missing-certificate")), ("trusted", json!(false)), ("sha256", Value::Null), ("binding", json!("undeclared")),
            ("schema", json!("invalid")), ("signature", json!("notCheckable")), ("contentBasis", json!("unauthenticated")),
            ("signatureAlgorithms", json!([])), ("uncertaintyConsistent", json!(true)),
        ] {
            assert_eq!(meter[key], value, "{key}");
        }
    }
    assert_eq!(verified(&Chargy::new(["en"]).with_dcc_trust(None), &[session]), Value::Null);

    for chargy in [&plain, &trusting] {
        for text in [station.1, &format!("\u{feff}{}", station.1)] {
            let Outcome::Failed(result) = chargy.verify(&files(&[("only.xml", text)])) else { panic!() };
            assert_eq!(result.status, SessionVerificationResult::NoChargeTransparencyRecordsFound);
        }
    }
}
