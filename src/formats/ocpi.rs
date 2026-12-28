/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Charge detail records of OCPI with signed data.

use super::{alfen, bsm, contexts, ocmf};
use crate::i18n::I18n;
use crate::json::{json, JsonExt, Object, ObjectBuilder, Value};
use crate::model::{Issue, Level, Parsed, SessionCryptoResult, SessionVerificationResult};

pub(crate) fn parse(i18n: &I18n, document: &Value) -> Parsed {
    let context = document.str_at("@context").map(str::trim);
    if document.is_object() && (context == Some("") || document.get("@context").is_none()) {
        if let Some(outcome) = signed_data(i18n, document) {
            return outcome;
        }
    } else if context == Some("https://open.charging.cloud/contexts/ocpi-2.1") {
        return container(i18n, document);
    }
    Parsed::Failed(failure(i18n, "No chargeIT charge transparency record", 0.0))
}

fn failure(i18n: &I18n, message: &str, certainty: f64) -> SessionCryptoResult {
    i18n.failure(SessionVerificationResult::InvalidSessionFormat, message).with_certainty(certainty)
}

/// The errors found so far, and how many further ones follow from them.
struct Checks<'a> {
    i18n: &'a I18n,
    errors: Vec<Issue>,
    implied: usize,
}

impl Checks<'_> {
    fn check(&mut self, valid: bool, message: &str) {
        if !valid {
            self.errors.push(Issue::new(self.i18n.multilanguage(message), Level::High));
        }
    }

    /// A part of the container. A missing one implies further errors.
    fn part<'v>(&mut self, object: &'v Object, name: &str, message: &str, implied: usize) -> Option<&'v Object> {
        let part = object.obj_at(name);
        self.check(part.is_some(), message);
        self.implied += if part.is_some() { 0 } else { implied };
        part
    }

    fn failed(self, certainty: f64) -> Parsed {
        let mut failure = SessionCryptoResult::new(SessionVerificationResult::InvalidSessionFormat).with_certainty(certainty);
        failure.errors = self.errors;
        Parsed::Failed(failure)
    }
}

/// The `signed_data` of a charge detail record. `None` when it has another
/// encoding method than OCMF.
fn signed_data(i18n: &I18n, document: &Value) -> Option<Parsed> {
    let mut checks = Checks { i18n, errors: Vec::new(), implied: 0 };
    let key = document.str_at("public_key");
    checks.check(document.str_at("encoding_method").is_some(), "MissingOrInvalidEncodingMethod");
    checks.check(key.is_some_and(|key| !key.trim().is_empty()), "MissingOrInvalidPublicKey");
    checks.check(document.arr_at("signed_values").is_some(), "MissingOrInvalidSignedValues");
    if !checks.errors.is_empty() {
        return Some(checks.failed(0.0));
    }
    if document.str_at("encoding_method") != Some("OCMF") {
        return None;
    }
    let documents = document.items("signed_values")
        .map(|value| value.str_at("signed_data").filter(|data| !data.trim().is_empty()))
        .collect::<Option<Vec<_>>>().filter(|documents| !documents.is_empty())?;

    // The signed payload wins over what the container states about the meter.
    let meter = document.obj_at("meterInfo").map(|meter| json!({
        "@id": meter.str_at("meterId").unwrap_or_default(),
        "manufacturer": texts(meter, &[("name", "manufacturer"), ("url", "manufacturerURL")]),
        "model": texts(meter, &[("name", "model"), ("url", "modelURL")]),
        "hardware": texts(meter, &[("revision", "hardwareVersion")]),
        "firmware": texts(meter, &[("version", "firmwareVersion")]),
    }));
    let place = document.obj_at("placeInfo");
    let evse_id = place.and_then(|place| place.str_at("evseId"));
    let evse = evse_id.map(|id| ObjectBuilder::new().set("@id", id).opt("energyMeters", meter.map(|meter| json!([meter]))).build());
    let location = place.and_then(|place| place.obj_at("geoLocation"))
        .filter(|location| location.num_at("lat").and(location.num_at("lon")).is_some())
        .map(|location| json!({ "lat": location["lat"], "lng": location["lon"] }));
    let address = place.and_then(|place| place.obj_at("address")).map(|address| {
        let mut parts = texts(address, &[("street", "street"), ("postalCode", "zipCode"), ("city", "town"), ("country", "country")]);
        for part in ["postalCode", "country"] {
            parts.entry(part).or_insert_with(|| "".into());
        }
        parts
    });
    let station = ObjectBuilder::new()
        .set("@id", station_id(evse_id.unwrap_or_default()))
        .opt("geoLocation", location)
        .opt("address", address);
    let container = ObjectBuilder::new()
        .opt("EVSEs", evse.map(|evse| json!([evse])))
        .set("chargingStations", json!([station.build()]))
        .build();
    Some(ocmf::parse_exactly(i18n, &documents, ocmf::ExternalKey { value: key, encoding: None }, &container))
}

/// The members of an object that are texts, under new names.
fn texts(object: &Object, names: &[(&str, &str)]) -> Object {
    names.iter().filter_map(|(new, name)| Some((new.to_string(), object.str_at(name)?.into()))).collect()
}

/// The EVSE identification without its last part.
fn station_id(evse_id: &str) -> &str {
    evse_id.rsplit_once('*').map_or("", |(station, _)| station)
}

const CHECKS: usize = 81;

/// The container of chargeIT within OCPI 2.1.
fn container(i18n: &I18n, document: &Value) -> Parsed {
    let Some(root) = document.as_object() else { return Parsed::Failed(failure(i18n, "No chargeIT charge transparency record", 0.0)) };
    let is_optional = |object: &Object, name: &str| object.get(name).is_none_or(|value| value.is_string() || value.is_null());
    let mut checks = Checks { i18n, errors: Vec::new(), implied: 0 };

    let costs = root.obj_at("chargingCostsInfo");
    for (parent, fields) in [(Some(root), &["meterInfo", "connectorInfo", "chargingCostsInfo"][..]),
                             (costs, &["reservation", "energy", "time", "idle", "flat"])] {
        for field in fields {
            let valid = parent.and_then(|parent| parent.get(*field)).is_none_or(Value::is_object);
            checks.check(valid, &format!("Invalid OCPI object: {field}"));
        }
    }
    checks.check(root.str_at("@id").is_some(), "Missing or invalid charge transparency record identification!");

    let charge_point = checks.part(root, "chargePointInfo", "MissingOrInvalidChargePointInfo", 19);
    let (mut location, mut address) = (None, None);
    if let Some(charge_point) = charge_point {
        checks.check(charge_point.str_at("evseId").is_some(), "MissingOrInvalidEVSEIdentification");
        if let Some(place) = checks.part(charge_point, "placeInfo", "MissingOrInvalidPlaceInfo", 8) {
            location = checks.part(place, "geoLocation", "MissingOrInvalidGeoLocation", 2);
            if let Some(location) = location {
                checks.check(location.num_at("lat").is_some(), "MissingOrInvalidGeoLocationLatitude");
                checks.check(location.num_at("lon").is_some(), "MissingOrInvalidGeoLocationLongitude");
            }
            address = checks.part(place, "address", "MissingOrInvalidAddress", 4);
            if let Some(address) = address {
                checks.check(address.str_at("street").is_some(), "MissingOrInvalidAddressStreetName");
                checks.check(address.str_at("zipCode").is_some(), "MissingOrInvalidAddressZIPCode");
                checks.check(address.str_at("town").is_some(), "MissingOrInvalidAddressCityName");
                checks.check(is_optional(address, "country"), "MissingOrInvalidAddressCountryName");
            }
        }
    }

    let station = checks.part(root, "chargingStationInfo", "MissingOrInvalidChargingStationInfo", 5);
    if let Some(station) = station {
        for (name, label, is_url) in [
            ("manufacturer", "manufacturer", false), ("type", "type", false), ("serialNumber", "serial number", false),
            ("controllerSoftwareVersion", "controller software version", false),
            ("compliance", "compliance", false), ("complianceURL", "compliance URL", true),
            ("conformity", "conformity", false), ("conformityURL", "conformity URL", true),
            ("conformityCertificateId", "conformity certificate identification", true),
            ("calibration", "calibration", false), ("calibrationURL", "calibration URL", true),
            ("calibrationCertificateId", "calibration certificate identification", true),
        ] {
            let url = || station.str_at(name).is_none_or(|url| url.starts_with("https://"));
            checks.check(is_optional(station, name) && (!is_url || url()), &format!("Invalid charging station {label}!"));
        }
    }

    for (object, fields) in [
        ("meterInfo", &[
            ("meterId", "MeterId"), ("manufacturer", "Manufacturer"), ("manufacturerURL", "Manufacturer"), ("model", "Manufacturer"),
            ("modelURL", "Manufacturer"), ("firmwareVersion", "FirmwareVersion"), ("hardwareVersion", "FirmwareVersion"),
            ("publicKey", "PublicKey"), ("publicKeyFormat", "PublicKey"), ("publicKeyEncoding", "PublicKey"),
            ("signatureFormat", "PublicKey"), ("signatureEncoding", "PublicKey"),
        ][..]),
        ("connectorInfo", &[("type", "MeterId"), ("losses", "MeterId")]),
    ] {
        let Some(object) = root.obj_at(object) else { continue };
        for (name, label) in fields {
            if !is_optional(object, name) {
                let message = i18n.multilanguage_with(&format!("MissingOrInvalid_SignedMeterValue_MeterInfo_{label}P"), "1");
                checks.errors.push(Issue::new(message, Level::High));
            }
        }
    }

    if let Some(costs) = costs {
        checks.check(costs.num_at("total").is_some(), "Missing or invalid total costs within the charging costs!");
        checks.check(costs.str_at("currency").is_some(), "Missing or invalid currency within the charging costs!");
        for kind in ["reservation", "energy", "time", "idle", "flat"] {
            let Some(cost) = costs.obj_at(kind) else { continue };
            checks.check(cost.num_at("cost").is_some(), &format!("Missing or invalid {kind} cost within the charging costs!"));
            let has_unit = kind == "flat" || cost.str_at("unit").is_some();
            checks.check(has_unit, &format!("Missing or invalid {kind} unit within the charging costs!"));
        }
    }

    let values = root.arr_at("signedMeterValues").filter(|values| values.len() >= 2);
    checks.check(values.is_some(), "MissingOrInvalidSignedMeterValues");
    checks.implied += if values.is_some() { 0 } else { 2 * 39 };
    if let (Some(values), true) = (values, checks.errors.is_empty()) {
        let mut formats = values.iter().map(|value| value.str_at("@context").or_else(|| value.str_at("format")).map(str::trim));
        let format = formats.next().flatten();
        if formats.any(|other| other != format) {
            return Parsed::Failed(failure(i18n, "Inconsistent signed meter value format!", 1.0));
        }
        let evse_id = charge_point.and_then(|charge_point| charge_point.str_at("evseId")).unwrap_or_default();
        match format {
            Some("https://www.chargeit-mobility.com/contexts/bsm-ws36a-json-v0"
                | "https://www.chargeit-mobility.com/contexts/bsm-ws36a-json-v1") => {
                let software = station.and_then(|station| station.str_at("controllerSoftwareVersion"));
                return bsm::parse(i18n, record(evse_id, location, address), evse_id, software, values);
            }
            Some("ALFEN") => {
                let payloads: Vec<&str> = values.iter().map(|value| value.str_at("payload").unwrap_or_default()).collect();
                return alfen::parse(i18n, &payloads, &json!({}));
            }
            _ => {}
        }
    }
    let certainty = CHECKS.saturating_sub(checks.errors.len() + checks.implied) as f64 / CHECKS as f64;
    checks.failed(certainty)
}

/// What the container states about the station. It names no operator, because
/// nothing proves who that is.
fn record(evse_id: &str, location: Option<&Object>, address: Option<&Object>) -> Value {
    let coordinate = |name: &str| location.and_then(|location| location.get(name)).cloned();
    let text = |name: &str| address.and_then(|address| address.str_at(name)).unwrap_or_default();
    json!({
        "@id": "",
        "@context": contexts::RECORD,
        "description": { "de": "Alle Ladevorgänge", "en": "All charging sessions" },
        "chargingStationOperators": [{
            "@id": "",
            "chargingStations": [{
                "@id": station_id(evse_id),
                "geoLocation": { "lat": coordinate("lat"), "lng": coordinate("lon") },
                "address": { "street": text("street"), "postalCode": text("zipCode"), "city": text("town"), "country": text("country") },
                "EVSEs": [{ "@id": evse_id, "energyMeters": [] }],
            }],
        }],
        "certainty": 0,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn failed(document: &Value) -> SessionCryptoResult {
        match parse(&I18n::new(["en"]), document) {
            Parsed::Failed(failure) => failure,
            _ => panic!("expected a failure"),
        }
    }

    fn errors(document: &Value) -> usize {
        failed(document).errors.len()
    }

    #[test]
    fn the_container_completes_what_is_signed() {
        let text = include_str!("../../tests/fixtures/OCMF/OCMF-Testdata-01.ocmf").trim();
        let key = include_str!("../../tests/fixtures/OCMF/OCMF-Testdata-01_publicKey.txt").trim();
        let document = |values: &[&str]| json!({
            "placeInfo": {
                "evseId": "DE*GEF*EVSE*CI*TESTS*2*B*1",
                "geoLocation": { "lat": 50.387945, "lon": 10.4304 },
                "address": { "street": "Biberweg 18", "zipCode": "53111", "town": "Bonn" },
            },
            "meterInfo": { "manufacturer": "?", "manufacturerURL": "https://example.org", "hardwareVersion": "r1.0" },
            "encoding_method": "OCMF",
            "public_key": key,
            "signed_values": values.iter().map(|value| json!({ "signed_data": value })).collect::<Vec<_>>(),
        });
        let Parsed::Record(record) = parse(&I18n::new(["en"]), &document(&[text])) else { panic!("expected a record") };
        let session = &record.json["chargingSessions"][0];
        assert_eq!(session["EVSEId"], "DE*GEF*EVSE*CI*TESTS*2*B*1");
        assert_eq!(session["chargingStation"]["@id"], "DE*GEF*EVSE*CI*TESTS*2*B");
        assert_eq!(session["chargingStation"]["geoLocation"], json!({ "lat": 50.387945, "lng": 10.4304 }));
        assert_eq!(session["chargingStation"]["address"],
                   json!({ "street": "Biberweg 18", "postalCode": "53111", "city": "Bonn", "country": "" }));
        let payload = crate::json::parse(text.split('|').nth(1).unwrap()).unwrap();
        let meter = &session["EVSE"]["energyMeters"][0];
        assert_eq!((&meter["@id"], &meter["manufacturer"]["name"]), (&payload["MS"], &payload["MV"]));
        assert_eq!((&meter["manufacturer"]["url"], &meter["hardware"]["revision"]), (&json!("https://example.org"), &json!("r1.0")));

        // One entry is one document of the same session and user.
        let other = text.replacen("56213C05", "56213C06", 1);
        for values in [&[text, &other][..], &[&format!("{text} {text}")], &[text, "OCMF|{}"]] {
            assert!(matches!(parse(&I18n::new(["en"]), &document(values)), Parsed::Failed(_)), "{values:?}");
        }
    }

    #[test]
    fn problems_of_the_container() {
        assert_eq!(errors(&json!({ "encoding_method": 1, "public_key": " " })), 3);
        assert_eq!(failed(&json!({ "@context": "other" })).message.unwrap()["en"], "No chargeIT charge transparency record");

        let good = json!({
            "@context": "https://open.charging.cloud/contexts/ocpi-2.1", "@id": "1",
            "chargePointInfo": { "evseId": "DE*GEF*E1*1", "placeInfo": {
                "geoLocation": { "lat": 1, "lon": 2 }, "address": { "street": "s", "zipCode": "z", "town": "t", "country": "c" },
            } },
            "chargingStationInfo": { "complianceURL": "https://example.org" },
            "meterInfo": { "meterId": "1" }, "connectorInfo": { "type": "CCS" },
            "chargingCostsInfo": { "total": 1, "currency": "EUR", "energy": { "cost": 1, "unit": "kWh" }, "flat": { "cost": 1 } },
            "signedMeterValues": [{ "format": "other" }, { "@context": "other" }],
        });
        let result = failed(&good);
        assert_eq!((result.errors.len(), result.certainty), (0, 1.0));
        for (path, value, count) in [
            ("/@id", json!(1), 1), ("/chargePointInfo", json!(null), 20), ("/chargePointInfo/placeInfo/geoLocation/lat", json!("1"), 1),
            ("/chargePointInfo/placeInfo/address", json!([]), 5), ("/chargingStationInfo/complianceURL", json!("http://example.org"), 1),
            ("/meterInfo/meterId", json!(1), 1), ("/meterInfo", json!(1), 1), ("/chargingCostsInfo/energy", json!({}), 2),
            ("/chargingCostsInfo/flat/cost", json!("1"), 1), ("/signedMeterValues", json!([{}]), 79),
        ] {
            let mut document = good.clone();
            *document.pointer_mut(path).unwrap() = value;
            assert_eq!(failed(&document).certainty, (81 - count) as f64 / 81.0, "{path}");
        }
        let mut mixed = good;
        mixed["signedMeterValues"][1] = json!({ "format": "ALFEN" });
        assert_eq!(failed(&mixed).message.unwrap()["en"], "Inconsistent signed meter value format!");
    }

    #[test]
    fn meter_values_of_alfen() {
        let status = |second: fn(&str) -> String| {
            let lines: Vec<&str> = include_str!("../../tests/fixtures/alfen/signed-negative-scale.alfen").lines().collect();
            let document = json!({
                "@context": "https://open.charging.cloud/contexts/ocpi-2.1", "@id": "1",
                "chargePointInfo": { "evseId": "DE*GEF*E1*1", "placeInfo": {
                    "geoLocation": { "lat": 1, "lon": 2 }, "address": { "street": "s", "zipCode": "z", "town": "t", "country": "c" },
                } },
                "chargingStationInfo": {},
                "signedMeterValues": [{ "format": "ALFEN", "payload": lines[0] }, { "format": "ALFEN", "payload": second(lines[1]) }],
            });
            let Parsed::Record(record) = parse(&I18n::new(["en"]), &document) else { panic!("expected a record") };
            let record = crate::Chargy::new(["en"]).verify_record(&record).unwrap().json;
            record["chargingSessions"][0]["verificationResult"]["status"].clone()
        };
        assert_eq!(status(str::to_string), "ValidSignature");
        assert_eq!(status(|line| line.replacen("2ZBC", "2ZBD", 1)), "InvalidSignature");
    }
}
