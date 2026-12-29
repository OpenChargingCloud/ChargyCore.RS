/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Checks of JSON containers that have no format identifier. The share of
//! passed checks tells how certain it is that a document has the format.

use crate::i18n::I18n;
use crate::json::Value;
use crate::model::{Issue, Level, SessionCryptoResult, SessionVerificationResult};

type Kind = fn(Option<&Value>) -> bool;

/// What a member has to be, its name, and the message when it is not.
pub(super) type Field = (Kind, &'static str, &'static str);

pub(super) fn text(value: Option<&Value>) -> bool {
    value.is_some_and(Value::is_string)
}

pub(super) fn number(value: Option<&Value>) -> bool {
    value.is_some_and(Value::is_number)
}

pub(super) fn optional_text(value: Option<&Value>) -> bool {
    value.is_none_or(|v| v.is_string() || v.is_null())
}

pub(super) fn optional_list(value: Option<&Value>) -> bool {
    value.is_none_or(|v| v.is_array() || v.is_null())
}

pub(super) fn optional_url(value: Option<&Value>) -> bool {
    value.is_none_or(|v| v.is_null() || v.as_str().is_some_and(|url| url.starts_with("https://")))
}

/// The description of the charging station, the same in chargeIT and OCPI.
pub(super) const CHARGING_STATION: [Field; 12] = [
    (optional_text, "manufacturer", "Invalid charging station manufacturer!"),
    (optional_text, "type", "Invalid charging station type!"),
    (optional_text, "serialNumber", "Invalid charging station serial number!"),
    (optional_text, "controllerSoftwareVersion", "Invalid charging station controller software version!"),
    (optional_text, "compliance", "Invalid charging station compliance!"),
    (optional_url, "complianceURL", "Invalid charging station compliance URL!"),
    (optional_text, "conformity", "Invalid charging station conformity!"),
    (optional_url, "conformityURL", "Invalid charging station conformity URL!"),
    // An identification such as DE-MTP-20-B-012-M is a text, not a URL.
    (optional_text, "conformityCertificateId", "Invalid charging station conformity certificate identification!"),
    (optional_text, "calibration", "Invalid charging station calibration!"),
    (optional_url, "calibrationURL", "Invalid charging station calibration URL!"),
    (optional_text, "calibrationCertificateId", "Invalid charging station calibration certificate identification!"),
];
pub(super) const ENERGY_METER: [Field; 12] = [
    (optional_text, "meterId", "Invalid energy meter identification!"),
    (optional_text, "manufacturer", "Invalid energy meter manufacturer!"),
    (optional_text, "manufacturerURL", "Invalid energy meter manufacturer URL!"),
    (optional_text, "model", "Invalid energy meter model!"),
    (optional_text, "modelURL", "Invalid energy meter model URL!"),
    (optional_text, "firmwareVersion", "Invalid energy meter firmware version!"),
    (optional_text, "hardwareVersion", "Invalid energy meter hardware version!"),
    (optional_text, "publicKey", "Invalid energy meter public key!"),
    (optional_text, "publicKeyFormat", "Invalid energy meter public key format!"),
    (optional_text, "publicKeyEncoding", "Invalid energy meter public key encoding!"),
    (optional_text, "signatureFormat", "Invalid energy meter signature format!"),
    (optional_text, "signatureEncoding", "Invalid energy meter signature encoding!"),
];
pub(super) const CONNECTOR: [Field; 2] = [
    (optional_text, "type", "Invalid connector type!"),
    (optional_text, "losses", "Invalid connector losses!"),
];

pub(super) struct Checks<'a> {
    i18n: &'a I18n,
    /// The number of the meter value in the messages.
    pub number: usize,
    pub errors: Vec<Issue>,
    /// Checks that could not be made, because the object around them is missing.
    pub skipped: usize,
}

impl<'a> Checks<'a> {
    pub fn new(i18n: &'a I18n) -> Self {
        Self { i18n, number: 1, errors: Vec::new(), skipped: 0 }
    }

    pub fn error(&mut self, message: &str) {
        self.errors.push(Issue::new(self.i18n.multilanguage_with(message, &self.number.to_string()), Level::High));
    }

    pub fn require(&mut self, passed: bool, message: &str) {
        if !passed {
            self.error(message);
        }
    }

    pub fn fields(&mut self, object: &Value, fields: &[Field]) {
        for (is_valid, name, message) in fields {
            self.require(is_valid(object.get(name)), message);
        }
    }

    /// An object with `inner` further checks.
    pub fn object<'v>(&mut self, parent: &'v Value, name: &str, inner: usize, message: &str) -> Option<&'v Value> {
        let object = parent.get(name).filter(|value| value.is_object());
        if object.is_none() {
            self.error(message);
            self.skipped += inner;
        }
        object
    }

    pub fn certainty(&self, checks: usize) -> f64 {
        (checks as f64 - self.errors.len() as f64 - self.skipped as f64) / checks as f64
    }

    pub fn failed(self, checks: usize) -> SessionCryptoResult {
        let mut result = SessionCryptoResult::new(SessionVerificationResult::InvalidSessionFormat).with_certainty(self.certainty(checks));
        result.errors = self.errors;
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::formats::{charge_it, ocpi};
    use crate::json::json;
    use crate::model::Parsed;

    /// The English texts of the errors in a container of chargeIT and of OCPI
    /// with this member. Their readings are of an unknown format, so the errors
    /// of the container are the result.
    fn errors(part: &str, member: &str, value: Value) -> [Vec<String>; 2] {
        let i18n = I18n::new(["en"]);
        let mut document = json!({
            "@context": "https://www.chargeit-mobility.com/contexts/charging-station-json-v1", "@id": "1",
            "chargePointInfo": { "evseId": "DE*GEF*E1*1", "placeInfo": {
                "geoLocation": { "lat": 1, "lon": 2 }, "address": { "street": "s", "zipCode": "z", "town": "t" },
            } },
            "chargingStationInfo": {}, "meterInfo": {}, "connectorInfo": {},
            "signedMeterValues": [{ "format": "other" }, { "format": "other" }],
        });
        document[part][member] = value;
        let texts = |parsed: Parsed| match parsed {
            Parsed::Failed(failure) => {
                failure.errors.iter().map(|error| error.message["en"].as_str().unwrap().to_string()).collect()
            }
            other => panic!("{other:?}"),
        };
        let charge_it = texts(charge_it::parse(&i18n, &document));
        document["@context"] = "https://open.charging.cloud/contexts/ocpi-2.1".into();
        [charge_it, texts(ocpi::parse(&i18n, &document))]
    }

    #[test]
    fn errors_name_the_member_itself() {
        for (part, member, name) in [
            ("chargingStationInfo", "serialNumber", "charging station serial number"),
            ("chargingStationInfo", "conformityURL", "charging station conformity URL"),
            ("chargingStationInfo", "conformityCertificateId", "charging station conformity certificate identification"),
            ("chargingStationInfo", "calibrationCertificateId", "charging station calibration certificate identification"),
            ("meterInfo", "meterId", "energy meter identification"),
            ("meterInfo", "manufacturer", "energy meter manufacturer"),
            ("meterInfo", "manufacturerURL", "energy meter manufacturer URL"),
            ("meterInfo", "model", "energy meter model"),
            ("meterInfo", "modelURL", "energy meter model URL"),
            ("meterInfo", "firmwareVersion", "energy meter firmware version"),
            ("meterInfo", "hardwareVersion", "energy meter hardware version"),
            ("meterInfo", "publicKey", "energy meter public key"),
            ("meterInfo", "publicKeyFormat", "energy meter public key format"),
            ("meterInfo", "publicKeyEncoding", "energy meter public key encoding"),
            ("meterInfo", "signatureFormat", "energy meter signature format"),
            ("meterInfo", "signatureEncoding", "energy meter signature encoding"),
            ("connectorInfo", "type", "connector type"),
            ("connectorInfo", "losses", "connector losses"),
        ] {
            let expected = vec![format!("Invalid {name}!")];
            assert_eq!(errors(part, member, 1.into()), [expected.clone(), expected], "{part}.{member}");
            assert_eq!(errors(part, member, Value::Null), [Vec::<String>::new(), Vec::new()], "{part}.{member}");
        }
    }

    #[test]
    fn the_id_of_a_certificate_is_a_text() {
        for (member, count) in [
            ("conformityCertificateId", 0), ("calibrationCertificateId", 0),
            ("complianceURL", 1), ("conformityURL", 1), ("calibrationURL", 1),
        ] {
            let errors = errors("chargingStationInfo", member, "DE-MTP-20-B-012-M".into());
            assert_eq!(errors.map(|errors| errors.len()), [count, count], "{member}");
        }
    }
}
