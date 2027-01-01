/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use serde_json::{json, Value};

use super::certificate::{Document, Signature, Trust};
use super::{is_certificate_mcbor, is_certificate_xml, verify_session, Certificate, TrustPolicy};

macro_rules! fixture {
    ($name:literal) => { include_str!(concat!("../../tests/fixtures/dcc/", $name)) };
}
pub(super) use fixture;

pub(super) struct Case {
    pub(super) record: Value,
    pub(super) policy: TrustPolicy,
    pub(super) balance: Option<Value>,
}

impl Case {
    pub(super) fn new(record: &str, policy: &str, certificates: &[&str]) -> Self {
        let mut policy = TrustPolicy::from_json(&serde_json::from_str(policy).unwrap()).unwrap();
        policy.certificates = certificates.iter().map(|xml| Certificate { name: None, data: xml.as_bytes().to_vec() }).collect();
        let balance = json!({ "tolerance": "0.2 kWh", "coverageFactor": "2", "unlistedCorrelations": "independent" });
        Self { record: serde_json::from_str(record).unwrap(), policy, balance: Some(balance) }
    }

    pub(super) fn overbilling() -> Self {
        Self::new(fixture!("dc-overbilling-60kwh/session.json"), fixture!("dc-overbilling-60kwh/dcc-trust-policy.json"),
            &[fixture!("dc-overbilling-60kwh/station-meter-dcc.xml"), fixture!("dc-overbilling-60kwh/ev-inlet-meter-dcc.xml")])
    }

    pub(super) fn run(&self) -> Value {
        verify_session(&self.record["chargingSessions"][0], &self.record, &self.policy, self.balance.as_ref()).unwrap()
    }
}

pub(super) fn codes(result: &Value) -> Vec<&str> {
    result["findings"].as_array().unwrap().iter().map(|finding| finding["code"].as_str().unwrap()).collect()
}

#[test]
fn energy_balance_with_certified_uncertainties() {
    let result = Case::overbilling().run();
    let (station, vehicle) = (&result["stationMeters"]["DE-PTB-DC-2026-8801"], &result["evMeters"]["EV-INLET-REF-4401"]);
    assert_eq!((&station["status"], &vehicle["status"]), (&json!("verified"), &json!("verified")));
    assert_eq!(station["chargeCalibration"], json!({ "relativePercent": "0.18 %", "coverageFactor": "2" }));
    assert_eq!(vehicle["chargeCalibration"]["relativePercent"], "0.25 %");
    assert_eq!((&station["isHybridProtected"], &vehicle["isHybridProtected"]), (&json!(true), &json!(false)));
    let budget = &result["chargeBalance"]["budget"];
    assert_eq!((&budget["residual"], &budget["expandedUncertainty"]), (&json!("8640000 J"), &json!("648000 J")));
    assert_eq!(budget["decision"], "nonConforming");
    assert_eq!((&result["status"], codes(&result)), (&json!("warning"), vec!["DCC_BALANCE_NON_CONFORMING"]));
}

#[test]
fn heat_of_a_worn_connector() {
    let case = Case::new(fixture!("hpc-connector-degradation/session.json"), fixture!("hpc-connector-degradation/dcc-trust-policy.json"),
        &[fixture!("hpc-connector-degradation/hpc-station-cable-dcc.xml")]);
    assert_eq!(case.run()["connectorCheck"], json!({
        "status": "degraded", "calibratedResistance": "(1.1 ±0.05) mΩ, k=2", "observedResistance": "6.5 mΩ",
        "excessResistanceOhm": "0.0054", "peakExcessHeatPowerWatts": "864 W", "estimatedUncompensatedLossKWh": "0.432 kWh"
    }));
}

#[test]
fn bias_between_both_directions() {
    let case = Case::new(fixture!("v2g-asymmetric-bias/session.json"), fixture!("v2g-asymmetric-bias/dcc-trust-policy.json"),
        &[fixture!("v2g-asymmetric-bias/v2g-station-meter-dcc.xml")]);
    let result = case.run();
    assert_eq!(codes(&result)[0], "DCC_V2G_ASYMMETRIC_BIAS");
    for (balance, bias) in [("chargeBalance", "0.7 kWh"), ("dischargeBalance", "-0.7 kWh")] {
        assert_eq!(result[balance]["estimatedStationSystematicBiasKWh"], bias);
        assert_eq!(result[balance]["biasCorrectedResidualKWh"], "0 kWh");
    }
}

/// Many digits of the variances must not make the square root slow.
#[test]
fn absolute_uncertainties_of_a_calibration() {
    let mut case = Case::new(fixture!("v2g-asymmetric-bias/session.json"), fixture!("v2g-asymmetric-bias/dcc-trust-policy.json"),
        &[fixture!("v2g-asymmetric-bias/v2g-station-meter-dcc.xml")]);
    let mut text = String::from_utf8(case.policy.certificates[0].data.clone()).unwrap();
    for (quantity, uncertainty) in [("basic_referenceValue", "0.02"), ("basic_measuredValue", "0.03")] {
        let parts: Vec<String> = text.split_inclusive(&format!("<dcc:quantity refType=\"{quantity}\">")).map(str::to_string).collect();
        assert!(parts.len() > 1);
        text = parts.iter().enumerate().map(|(index, part)| if index == 0 { part.clone() } else {
            part.replacen("</si:unitXMLList>", &format!(
                "</si:unitXMLList><si:measurementUncertaintyUnivariateXMLList><si:expandedMUXMLList>\
                 <si:valueExpandedMUXMLList>{uncertainty}</si:valueExpandedMUXMLList><si:coverageFactorXMLList>2</si:coverageFactorXMLList>\
                 <si:coverageProbabilityXMLList>0.95</si:coverageProbabilityXMLList></si:expandedMUXMLList>\
                 </si:measurementUncertaintyUnivariateXMLList>"), 1)
        }).collect();
    }
    case.policy.certificates[0].data = text.into_bytes();
    let started = std::time::Instant::now();
    let result = case.run();
    assert!(started.elapsed().as_secs() < 10);
    // sqrt(0.02² + 0.03²) kWh at the load point of 10 kWh.
    let meter = result["stationMeters"].as_object().unwrap().values().next().unwrap();
    for (calibration, bias) in [("chargeCalibration", "1.4 %"), ("dischargeCalibration", "-1.4 %")] {
        let calibration = &meter[calibration];
        assert_eq!((&calibration["relativePercent"], &calibration["systematicBiasPercent"]), (&json!("0.360555 %"), &json!(bias)));
    }
}

#[test]
fn only_what_is_trusted_counts() {
    let check = |change: &dyn Fn(&mut Case), status: &str, code: &str| {
        let mut case = Case::overbilling();
        change(&mut case);
        let result = case.run();
        let station = &result["stationMeters"]["DE-PTB-DC-2026-8801"];
        assert_eq!(station["status"], status, "{station}");
        assert_eq!(station["trusted"], false);
        assert!(codes(station).contains(&code), "{station}");
        // Without a trusted certificate there is no certified energy balance.
        assert_ne!(result["chargeBalance"]["budget"]["terms"][0]["source"], "DCC:DE-DAKKS-DC-2026-8801");
    };
    let edit = |case: &mut Case, from: &str, to: &str| {
        let text = String::from_utf8(case.policy.certificates[0].data.clone()).unwrap();
        assert!(text.contains(from));
        case.policy.certificates[0].data = text.replacen(from, to, 1).into_bytes();
        case.record["chargingStations"][0]["energyMeters"][0].as_object_mut().unwrap().remove("dccHash");
    };
    let declare = |case: &mut Case, name: &str, value: Value| case.record["chargingStations"][0]["energyMeters"][0][name] = value;
    check(&|case| case.policy.trusted_keys.clear(), "untrusted-signer", "DCC_NO_TRUST_ANCHORS");
    check(&|case| { case.policy.trusted_keys.remove(0); }, "untrusted-signer", "DCC_UNTRUSTED_SIGNER");
    check(&|case| case.policy.trusted_keys[0].spki_hex = Some("30".into()), "untrusted-signer", "DCC_TRUST_KEY_INVALID");
    check(&|case| case.policy.certificates.clear(), "missing-certificate", "DCC_CERTIFICATE_MISSING");
    check(&|case| case.policy.max_calibration_age_days = Some(30.0), "expired", "DCC_EXPIRED");
    check(&|case| edit(case, "0.18", "0.01"), "signature-invalid", "DCC_SIGNATURE_INVALID");
    check(&|case| edit(case, "<dcc:measurementResults>", "<dcc:measurementResults refId=\"x\">"), "schema-invalid", "DCC_SCHEMA_INVALID");
    check(&|case| declare(case, "dccHash", json!("0".repeat(64))), "hash-mismatch", "DCC_HASH_MISMATCH");
    check(&|case| {
        declare(case, "dccXml", json!(fixture!("dc-overbilling-60kwh/ev-inlet-meter-dcc.xml")));
        case.record["chargingStations"][0]["energyMeters"][0].as_object_mut().unwrap().remove("dccHash");
    }, "device-mismatch", "DCC_DEVICE_MISMATCH");
}

#[test]
fn signatures_of_binary_certificates() {
    let keys: Value = serde_json::from_str(fixture!("binary/keys.json")).unwrap();
    macro_rules! binary {
        ($name:literal) => { ($name, &include_bytes!(concat!("../../tests/fixtures/dcc/binary/", $name, ".cbor"))[..]) };
    }
    for (name, data) in [
        binary!("certificate"), binary!("composite"), binary!("hash-ml-dsa"), binary!("hash-slh-dsa"), binary!("preserved"),
        binary!("slh-dsa"), binary!("two-signatures"),
    ] {
        assert!(is_certificate_mcbor(data) && !is_certificate_xml(&String::from_utf8_lossy(data)));
        let policy = |keys: &Value| TrustPolicy::from_json(&json!({ "trustedKeys": keys })).unwrap();
        let integrity = |data: &[u8], policy: &TrustPolicy| {
            let trust = Trust::new(policy);
            let signature = Signature::check(&Document::new(data, true), &trust, &mut Vec::new());
            (signature.integrity, signature.is_trusted())
        };
        let trusted = policy(&keys[name]);
        assert_eq!(integrity(data, &trusted), ("intact", true), "{name}");
        assert_eq!(integrity(data, &policy(&json!([]))), ("intact", false), "{name}");
        // The hexadecimal notation is the same certificate.
        let hex = format!("mcbor-hex:{}", crate::bytes::to_hex(data));
        assert_eq!(integrity(hex.as_bytes(), &trusted), ("intact", true), "{name}");
        // Everything but the public key, which is only a hint, is protected.
        for at in (1500..2400).step_by(97).chain([data.len() - 1]) {
            let mut changed = data.to_vec();
            changed[at] ^= 1;
            assert!(!integrity(&changed, &trusted).1, "{name} {at}");
        }
        assert!(!is_certificate_mcbor(&data[..data.len() - 1]));
    }
}

#[test]
fn hostile_input() {
    let nested = [&[0xD9, 0xD9, 0xF7][..], &[0x81; 100_000]].concat();
    for data in [&b""[..], b"mcbor-hex:", b"mcbor-hex:zz00", b"\xD8\x62", b"\xD9\xD9\xF7\xA0", b"\xD8\x62\x84\x40\xA0\x40\x80", &nested] {
        assert!(!is_certificate_mcbor(data));
        assert!(Document::new(data, true).root.is_err());
    }
    for policy in [json!({ "signaturePolicy": "None" }), json!({ "signaturePolicy": 1 }), json!({ "trustedKeys": "p256" })] {
        assert!(TrustPolicy::from_json(&policy).is_err());
    }
}
