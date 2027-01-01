/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The JSON container of chargeIT mobility, which Lichtblick and Eneco use as
//! well. It describes the charging station and carries the signed values of an
//! EMH, BSM or Alfen meter. The first version has no format identifier.

use super::checks::{number, optional_list, optional_text, text, Checks, Field, CHARGING_STATION, CONNECTOR, ENERGY_METER};
use super::{alfen, bsm, contexts, parsed};
use crate::decimal::Decimal;
use crate::error::Result;
use crate::i18n::I18n;
use crate::json::{json, JsonExt, ObjectBuilder, Value};
use crate::model::{Parsed, SessionCryptoResult, SessionVerificationResult};
use crate::obis::parse_obis;
use crate::time::format_timestamp;

/// Checks of the first version without its meter values.
const CONTAINER_CHECKS: usize = 14;
const METER_VALUE_CHECKS: usize = 39;
/// Checks of the later versions, two meter values included.
const NEW_CONTAINER_CHECKS: usize = 81;

const ADDRESS: [Field; 3] = [
    (text, "street", "MissingOrInvalidAddressStreetName"),
    (text, "zipCode", "MissingOrInvalidAddressZIPCode"),
    (text, "town", "MissingOrInvalidAddressCityName"),
];
const GEO_LOCATION: [Field; 2] = [
    (number, "lat", "MissingOrInvalidGeoLocationLatitude"),
    (number, "lon", "MissingOrInvalidGeoLocationLongitude"),
];

/// `https://www.eneco.com/contexts/{format}-json-v0` and the like.
fn is_context(context: &str, format: &str) -> bool {
    ["https://www.lichtblick.de", "https://www.eneco.com", "https://www.chargeit-mobility.com"].iter()
        .filter_map(|vendor| context.strip_prefix(vendor)?.strip_prefix("/contexts/")?.strip_prefix(format))
        .any(|version| matches!(version, "-json-v0" | "-json-v1"))
}

/// The container of chargeIT, in all of its versions.
pub(crate) fn parse(i18n: &I18n, document: &Value) -> Parsed {
    match document.str_at("@context").map(str::trim) {
        None if document.is_object() => parse_first_version(i18n, document),
        Some(context) if is_context(context, "charging-station") => parse_later_version(i18n, document),
        _ => no_record(i18n),
    }
}

fn no_record(i18n: &I18n) -> Parsed {
    Parsed::Failed(i18n.failure(SessionVerificationResult::InvalidSessionFormat, "No chargeIT charge transparency record"))
}

fn payloads(values: &[Value]) -> Vec<&str> {
    values.iter().map(|value| value.str_at("payload").unwrap_or_default()).collect()
}

/// Billing data next to the signed values.
fn billing(document: &Value) -> ObjectBuilder {
    ["chargingTariffs", "chargingPeriods", "totalCosts"].into_iter()
        .fold(ObjectBuilder::new(), |billing, name| billing.opt(name, document.get(name).cloned()))
}

fn station(evse_id: &str, place: &Value, country: Option<&str>) -> Value {
    let geo = |name| place["geoLocation"].get(name).filter(|v| v.is_number()).cloned().unwrap_or_else(|| 0.into());
    let address = |name| place["address"].str_at(name);
    json!({
        "@id": evse_id.rsplit_once('*').map_or("", |(station, _)| station),
        "geoLocation": { "lat": geo("lat"), "lng": geo("lon") },
        "address": ObjectBuilder::new().opt("street", address("street"))
            .set("postalCode", address("zipCode").unwrap_or_default())
            .set("city", address("town").unwrap_or_default())
            .set("country", country.unwrap_or_default()).build(),
        "EVSEs": [{ "@id": evse_id, "energyMeters": [] }],
    })
}

/// The record of a BSM meter. The empty texts say nothing, but with them the
/// record is the same in all implementations of Chargy.
fn bsm_record(station: Value) -> Value {
    let mut record = record(station);
    let keys = &mut record["chargingStationOperators"][0]["contact"]["publicKeys"];
    keys[0]["signatures"] = json!([{ "@id": "...", "algorithm": "secp192r1", "format": "DER", "value": "..." }]);
    keys[1]["signatures"] = json!([]);
    record
}

fn record(station: Value) -> Value {
    json!({
        "@id": "",
        "@context": contexts::RECORD,
        "description": { "de": "Alle Ladevorgänge" },
        "chargingStationOperators": [{
            "@id": "chargeITmobilityCSO",
            "description": { "de": "chargeIT mobility GmbH - Charging Station Operator Services" },
            "contact": {
                "email": "info@chargeit-mobility.com",
                "web": "https://www.chargeit-mobility.com",
                "logoUrl": "http://www.chargeit-mobility.com/fileadmin/BELECTRIC_Drive/templates/pics/chargeit_logo_408x70.png",
                "publicKeys": [{
                    "algorithm": "secp192r1", "format": "DER", "encoding": "hex",
                    "value": "042313b9e469612b4ca06981bfdecb226e234632b01d84b6a814f63a114b7762c34ddce2e6853395b7a0f87275f63ffe3c",
                }, {
                    "algorithm": "secp256k1", "format": "DER", "encoding": "hex",
                    "value": concat!("04a8ff0d82107922522e004a167cc658f0eef408c5020f98e7a2615be326e61852",
                                     "666877335f4f8d9a0a756c26f0c9fb3f401431416abb5317cc0f5d714d3026fe"),
                }],
            },
            "support": {
                "hotline": "+49 9321 / 2680 - 700",
                "email": "service@chargeit-mobility.com",
                "web": "https://cso.chargeit.charging.cloud/issues",
            },
            "privacy": {
                "contact": "Dr. iur. Christian Borchers, datenschutz süd GmbH",
                "email": "datenschutz@chargeit-mobility.com",
                "web": "http://www.chargeit-mobility.com/de/datenschutz/",
            },
            "chargingStations": [station],
        }],
        "certainty": 0,
    })
}

fn parse_first_version(i18n: &I18n, document: &Value) -> Parsed {
    let values = document.arr_at("signedMeterValues").map_or(&[][..], Vec::as_slice);
    let all_checks = CONTAINER_CHECKS + METER_VALUE_CHECKS * values.len().max(2);
    let mut checks = Checks::new(i18n);
    if let Some(place) = checks.object(document, "placeInfo", 13, "MissingOrInvalidPlaceInfo") {
        checks.require(place.str_at("evseId").is_some(), "MissingOrInvalidEVSEId");
        if let Some(address) = checks.object(place, "address", 3, "MissingOrInvalidAddress") {
            checks.fields(address, &ADDRESS);
        }
        if let Some(location) = checks.object(place, "geoLocation", 2, "MissingOrInvalidGeoLocation") {
            checks.fields(location, &GEO_LOCATION);
        }
    }
    let context = values.first().and_then(|value| value.str_at("@context")).map(str::trim);
    if values.len() < 2 {
        checks.error("MissingOrInvalidSignedMeterValues");
        checks.skipped += 2 * METER_VALUE_CHECKS;
    } else if values.iter().any(|value| value.get("@context").filter(|c| !c.is_null()) != context.map(Value::from).as_ref()) {
        checks.error("InconsistentJSONContextInformation");
    } else if context.is_none() {
        for (index, value) in values.iter().enumerate() {
            checks.number = index + 1;
            check_emh_value(&mut checks, value);
        }
    }
    if !checks.errors.is_empty() {
        return Parsed::Failed(checks.failed(all_checks));
    }
    let place = &document["placeInfo"];
    let evse_id = place.str_at("evseId").unwrap_or_default();
    let country = match place["address"].get("country") {
        None | Some(Value::Null) => "Deutschland",
        Some(Value::String(country)) => country,
        Some(_) => return no_record(i18n),
    };
    if context.is_some_and(|context| is_context(context, "bsm-ws36a")) {
        let mut record = bsm_record(station(evse_id, place, Some("Germany")));
        record["chargingStationOperators"][0]["@context"] = "".into();
        return bsm::parse(i18n, record, evse_id, None, values);
    }
    if context.is_some_and(|context| context.starts_with("ALFEN")) || values[0].str_at("format") == Some("ALFEN") {
        let mut station = station(evse_id, place, Some(country));
        station["@id"] = "?".into();
        return alfen::parse(i18n, &payloads(values), &billing(document).set("chargingStations", json!([station])).build());
    }
    if context.is_some() {
        return Parsed::Failed(checks.failed(all_checks));
    }
    emh_record(i18n, station(evse_id, place, Some(country)), evse_id, values).unwrap_or_else(|e| {
        let message = format!("Exception occured: {e}");
        Parsed::Failed(i18n.failure(SessionVerificationResult::InvalidSessionFormat, &message).with_certainty(1.0))
    })
}

fn check_emh_value(checks: &mut Checks<'_>, value: &Value) {
    if !value.is_object() {
        checks.error("MissingOrInvalidSignedMeterValueP");
        checks.skipped += METER_VALUE_CHECKS - 1;
        return;
    }
    checks.fields(value, &[
        (text, "measurementId", "MissingOrInvalid_SignedMeterValue_MeasurementIdP"),
        (number, "timestamp", "MissingOrInvalid_SignedMeterValue_TimestampP"),
        (text, "transactionId", "MissingOrInvalid_SignedMeterValue_TransactionIdP"),
        (text, "signature", "MissingOrInvalid_SignedMeterValue_SignatureP"),
    ]);
    if let Some(meter) = checks.object(value, "meterInfo", 5, "MissingOrInvalid_SignedMeterValue_MeterInfoP") {
        checks.fields(meter, &[
            (text, "meterId", "MissingOrInvalid_SignedMeterValue_MeterInfo_MeterIdP"),
            (text, "type", "MissingOrInvalid_SignedMeterValue_MeterInfo_TypeP"),
            (text, "firmwareVersion", "MissingOrInvalid_SignedMeterValue_MeterInfo_FirmwareVersionP"),
            (text, "publicKey", "MissingOrInvalid_SignedMeterValue_MeterInfo_PublicKeyP"),
            (text, "manufacturer", "MissingOrInvalid_SignedMeterValue_MeterInfo_ManufacturerP"),
            (optional_list, "publicKeySignatures", "Invalid_SignedMeterValue_MeterInfo_PublicKeySignaturesP"),
        ]);
    }
    if let Some(contract) = checks.object(value, "contract", 7, "MissingOrInvalid_SignedMeterValue_ContractP") {
        checks.fields(contract, &[
            (text, "id", "MissingOrInvalid_SignedMeterValue_Contract_IdP"),
            (text, "type", "MissingOrInvalid_SignedMeterValue_Contract_TypeP"),
            (number, "timestamp", "MissingOrInvalid_SignedMeterValue_Contract_TimestampP"),
        ]);
        if let Some(time) = checks.object(contract, "timestampLocal", 3, "MissingOrInvalid_SignedMeterValue_Contract_TimestampLocalP") {
            checks.fields(time, &[
                (number, "timestamp", "MissingOrInvalid_SignedMeterValue_Contract_TimestampLocal_TimestampP"),
                (number, "localOffset", "MissingOrInvalid_SignedMeterValue_Contract_TimestampLocal_LocalOffsetP"),
                (number, "seasonOffset", "MissingOrInvalid_SignedMeterValue_Contract_TimestampLocal_SeasonOffsetP"),
            ]);
        }
    }
    if let Some(measured) = checks.object(value, "measuredValue", 9, "MissingOrInvalid_SignedMeterValue_MeasuredValueP") {
        checks.fields(measured, &[
            (text, "value", "MissingOrInvalid_SignedMeterValue_MeasuredValue_ValueP"),
            (text, "unit", "MissingOrInvalid_SignedMeterValue_MeasuredValue_UnitP"),
            (number, "scale", "MissingOrInvalid_SignedMeterValue_MeasuredValue_ScaleP"),
            (text, "valueType", "MissingOrInvalid_SignedMeterValue_MeasuredValue_ValueTypeP"),
            (number, "unitEncoded", "MissingOrInvalid_SignedMeterValue_MeasuredValue_UnitEncodedP"),
        ]);
        if let Some(time) = checks.object(measured, "timestampLocal", 3, "MissingOrInvalidMeasuredValueTimestampLocalP") {
            checks.fields(time, &[
                (number, "timestamp", "MissingOrInvalidMeasuredValueTimestampLocalTimestampP"),
                (number, "localOffset", "MissingOrInvalidMeasuredValueTimestampLocalOffsetP"),
                (number, "seasonOffset", "MissingOrInvalidMeasuredValueTimestampSeasonOffsetP"),
            ]);
        }
    }
    if let Some(measurand) = checks.object(value, "measurand", 2, "MissingOrInvalid_SignedMeterValue_MeasurandP") {
        checks.fields(measurand, &[
            (text, "id", "MissingOrInvalid_SignedMeterValue_Measurand_IdP"),
            (text, "name", "MissingOrInvalid_SignedMeterValue_Measurand_NameP"),
        ]);
    }
    if let Some(info) = checks.object(value, "additionalInfo", 4, "MissingOrInvalid_SignedMeterValue_AdditionalInformationP") {
        checks.fields(info, &[(text, "status", "MissingOrInvalid_SignedMeterValue_AdditionalInformation_StatusP")]);
        if let Some(indexes) = checks.object(info, "indexes", 2, "MissingOrInvalid_SignedMeterValue_AdditionalInformation_IndexesP") {
            checks.fields(indexes, &[
                (number, "timer", "MissingOrInvalid_SignedMeterValue_AdditionalInformation_Indexes_TimerP"),
                (text, "logBook", "MissingOrInvalid_SignedMeterValue_AdditionalInformation_Indexes_LogBookP"),
            ]);
        }
    }
    if value.get("chargePoint").is_some() {
        if let Some(info) = checks.object(value, "chargePoint", 1, "MissingOrInvalid_SignedMeterValue_ChargePointInformationP") {
            checks.fields(info, &[(text, "softwareVersion", "MissingOrInvalid_SignedMeterValue_ChargePointInformation_SoftwareVersionP")]);
        }
    }
}

fn local_time(time: &Value) -> String {
    let offset = |name| time.num_at(name).unwrap_or(0.0);
    format_timestamp(time.num_at("timestamp"), offset("localOffset") + offset("seasonOffset"))
}

/// The signed values of an EMH meter, which passed all checks.
fn emh_record(i18n: &I18n, mut station: Value, evse_id: &str, values: &[Value]) -> Result<Parsed> {
    let (Some(first), Some(last)) = (values.first(), values.last()) else { return Ok(no_record(i18n)) };
    let measured = &first["measuredValue"];
    // User interfaces show all readings of a series with one unit and scale,
    // so every signed reading must have the same.
    if values.iter().any(|value| ["unitEncoded", "scale"].iter().any(|name| value["measuredValue"][name] != measured[name])) {
        let mut result = SessionCryptoResult::new(SessionVerificationResult::InvalidSessionFormat);
        result.errors.push(i18n.error("InconsistentSignedMeterValueUnits", None));
        return Ok(Parsed::Failed(result));
    }
    let readings = values.iter().map(|value| {
        let measured = &value["measuredValue"];
        let indexes = &value["additionalInfo"]["indexes"];
        let signature = value.str_at("signature").unwrap_or_default();
        let half = signature.char_indices().nth(48).map_or(signature.len(), |(at, _)| at);
        Ok(json!({
            "timestamp": local_time(&measured["timestampLocal"]),
            "value": Value::from(Decimal::from_json(&measured["value"])?),
            "emhUnit": { "unit": measured["unit"], "unitEncoded": measured["unitEncoded"], "scale": measured["scale"] },
            "infoStatus": value["additionalInfo"]["status"],
            "secondsIndex": indexes["timer"],
            "paginationId": value["measurementId"],
            "logBookIndex": indexes["logBook"],
            "signatures": [{ "r": signature[..half], "s": signature[half..] }],
        }))
    }).collect::<Result<Vec<_>>>()?;

    let (meter, contract) = (&first["meterInfo"], &first["contract"]);
    let key = meter.str_at("publicKey").unwrap_or_default();
    station["firmware"] = ObjectBuilder::new().opt("version", first.get("chargePoint").map(|info| info["softwareVersion"].clone())).build();
    station["EVSEs"][0]["energyMeters"] = json!([{
        "@id": meter["meterId"],
        "manufacturer": { "name": meter["manufacturer"], "contact": { "web": "https://www.emh-metering.de" } },
        "model": { "name": meter["type"] },
        "hardware": { "revision": "1.0" },
        "firmware": { "version": meter["firmwareVersion"] },
        "signatureFormat": "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/EMHCrypt01",
        "publicKeys": [{
            "algorithm": "secp192r1", "format": "DER", "encoding": "hex",
            "value": if key.starts_with("04") { key.to_string() } else { format!("04{key}") },
        }],
    }]);
    let time = |value: &Value| format_timestamp(value["measuredValue"]["timestampLocal"].num_at("timestamp"), 0.0);
    let (begin, end) = (time(first), time(last));
    let mut record = record(station);
    record["@id"] = last["transactionId"].clone();
    record["begin"] = begin.as_str().into();
    record["end"] = end.as_str().into();
    record["contracts"] = json!([{ "@id": contract["id"], "@context": contract["type"] }]);
    record["chargingSessions"] = json!([{
        "@id": last["transactionId"], "@context": contexts::EMH, "begin": begin, "end": end, "EVSEId": evse_id,
        "authorizationStart": { "@id": contract["id"], "type": contract["type"], "timestamp": local_time(&contract["timestampLocal"]) },
        "measurements": [{
            "energyMeterId": meter["meterId"],
            "@context": "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/EMHCrypt01+json",
            "name": first["measurand"]["name"],
            "obis": parse_obis(first["measurand"].str_at("id").unwrap_or_default())?,
            "unit": measured["unit"], "unitEncoded": measured["unitEncoded"],
            "valueType": measured["valueType"], "scale": measured["scale"],
            "signatureInfos": { "hash": "SHA256", "hashTruncation": 24, "algorithm": "ECC", "curve": "secp192r1", "format": "RS" },
            "values": readings,
        }],
    }]);
    record["status"] = SessionVerificationResult::Unvalidated.into();
    Ok(parsed(i18n, record))
}

fn parse_later_version(i18n: &I18n, document: &Value) -> Parsed {
    let mut checks = Checks::new(i18n);
    check_later_version(&mut checks, document);
    let values = document.arr_at("signedMeterValues").map_or(&[][..], Vec::as_slice);
    if values.len() < 2 {
        checks.error("MissingOrInvalidSignedMeterValues");
        checks.skipped += 2 * METER_VALUE_CHECKS;
        return Parsed::Failed(checks.failed(NEW_CONTAINER_CHECKS));
    }
    let format = |value: &Value| value.str_at("@context").or_else(|| value.str_at("format")).map(|f| f.trim().to_string());
    let first = format(&values[0]);
    if values.iter().any(|value| format(value) != first) {
        let failure = i18n.failure(SessionVerificationResult::InvalidSessionFormat, "Inconsistent signed meter value format!");
        return Parsed::Failed(failure.with_certainty(1.0));
    }
    let first = first.unwrap_or_default();
    // The checks above only matter for unknown meter values: signed values
    // stay verifiable when the unsigned description around them has a flaw.
    if first.starts_with("https://www.chargeit-mobility.com/contexts/bsm-ws36a-json") {
        let info = &document["chargePointInfo"];
        let place = &info["placeInfo"];
        let evse_id = info.str_at("evseId").unwrap_or_default();
        let mut record = bsm_record(station(evse_id, place, place["address"].str_at("country")));
        record["description"]["en"] = "All charging sessions".into();
        if let Some(tariffs) = document.get("chargingTariffs").filter(|tariffs| tariffs.is_array()) {
            record["chargingStationOperators"][0]["chargingTariffs"] = tariffs.clone();
        }
        return bsm::parse(i18n, record, evse_id, document["chargingStationInfo"].str_at("controllerSoftwareVersion"), values);
    }
    if first.starts_with("ALFEN") {
        return alfen::parse(i18n, &payloads(values), &billing(document).build());
    }
    Parsed::Failed(checks.failed(NEW_CONTAINER_CHECKS))
}

fn check_later_version(checks: &mut Checks<'_>, document: &Value) {
    checks.require(document.str_at("@id").is_some(), "Missing or invalid charge transparency record identification!");
    if let Some(info) = checks.object(document, "chargePointInfo", 19, "MissingOrInvalidChargePointInfo") {
        checks.require(info.str_at("evseId").is_some(), "MissingOrInvalidEVSEIdentification");
        if let Some(place) = checks.object(info, "placeInfo", 8, "MissingOrInvalidPlaceInfo") {
            if let Some(location) = checks.object(place, "geoLocation", 2, "MissingOrInvalidGeoLocation") {
                checks.fields(location, &GEO_LOCATION);
            }
            if let Some(address) = checks.object(place, "address", 4, "MissingOrInvalidAddress") {
                checks.fields(address, &ADDRESS);
                checks.fields(address, &[(optional_text, "country", "MissingOrInvalidAddressCountryName")]);
            }
        }
    }
    if let Some(info) = checks.object(document, "chargingStationInfo", 5, "MissingOrInvalidChargingStationInfo") {
        checks.fields(info, &CHARGING_STATION);
    }
    for (name, fields) in [("meterInfo", &ENERGY_METER[..]), ("connectorInfo", &CONNECTOR)] {
        if let Some(info) = document.get(name).filter(|info| info.is_object()) {
            checks.fields(info, fields);
        }
    }
    if let Some(costs) = document.get("totalCosts").filter(|costs| costs.is_object()) {
        checks.require(number(costs.get("total")), "Missing or invalid total costs within the charging costs!");
        checks.require(text(costs.get("currency")), "Missing or invalid currency within the charging costs!");
        for kind in ["reservation", "energy", "time", "idle", "flat"] {
            let Some(part) = costs.get(kind).filter(|part| part.is_object()) else { continue };
            checks.require(number(part.get("cost")), &format!("Missing or invalid {kind} cost within the charging costs!"));
            checks.require(kind == "flat" || text(part.get("unit")), &format!("Missing or invalid {kind} unit within the charging costs!"));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse as json;
    use crate::{Chargy, InputFile, Outcome};

    const EMH: &str = include_str!("../../tests/fixtures/chargeIT/chargeIT-Testdata-02.chargy");

    fn verify(document: &Value) -> Outcome {
        Chargy::new(["en"]).verify(&[InputFile::new("chargeit.json", document.to_string())])
    }

    fn failure(document: &Value) -> SessionCryptoResult {
        match parse(&I18n::new(["en"]), document) {
            Parsed::Failed(result) => result,
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn emh_meter() {
        let mut document = json(EMH).unwrap();
        let Outcome::Record(record) = verify(&document) else { panic!() };
        assert_eq!(record.sessions().next().unwrap().status(), SessionVerificationResult::ValidSignature);

        document["signedMeterValues"][1]["measuredValue"]["value"] = "9999999".into();
        let Outcome::Record(record) = verify(&document) else { panic!() };
        assert_eq!(record.sessions().next().unwrap().status(), SessionVerificationResult::InvalidSignature);
    }

    #[test]
    fn why_an_emh_reading_is_not_valid() {
        let key = json(EMH).unwrap()["signedMeterValues"][0]["meterInfo"]["publicKey"].as_str().unwrap().to_string();
        let off_curve = format!("{}7", &key[..key.len() - 1]);
        let signature = "E1939948DDF556867C81094A7A47CCD403FBC955AC272D6B350A17658C84E9749855365B30B5928702706F34998F9D51";
        for (part, member, value, status, code) in [
            ("meterInfo", "publicKey", "1234", "InvalidPublicKey", "Verification_PublicKeyDecodingFailed"),
            ("meterInfo", "publicKey", &off_curve, "InvalidPublicKey", "Verification_PublicKeyNotOnCurve"),
            ("", "signature", signature, "InvalidSignature", "Verification_SignatureMismatch"),
        ] {
            let mut document = json(EMH).unwrap();
            for value_index in 0..2 {
                let target = &mut document["signedMeterValues"][value_index];
                let target = if part.is_empty() { target } else { &mut target[part] };
                target[member] = value.into();
            }
            let Outcome::Record(record) = verify(&document) else { panic!("{code}") };
            let result = &record.json["chargingSessions"][0]["measurements"][0]["values"][0]["result"];
            assert_eq!((&result["status"], &result["errors"][0]["code"]), (&json!(status), &json!(code)), "{result}");
        }
    }

    #[test]
    fn a_changed_unit_text_is_not_signed() {
        for (text, status, plausibility, code) in [
            (EMH.to_string(), "ValidSignature", "plausible", Value::Null),
            (EMH.replace("WATT_HOUR", "J"), "InvalidSignature", "not-evaluated", json!("Verification_UnitDescriptorMismatch")),
        ] {
            let Outcome::Record(record) = verify(&json(&text).unwrap()) else { panic!() };
            let session = &record.json["chargingSessions"][0];
            let result = &session["verificationResult"];
            assert_eq!((&result["status"], &result["totalEnergyPlausibility"]), (&json!(status), &json!(plausibility)));
            for reading in session["measurements"][0].items("values") {
                assert_eq!(reading["result"]["errors"][0]["code"], code);
            }
        }
    }

    #[test]
    fn alfen_meters_in_both_containers() {
        let container = include_str!("../../tests/fixtures/alfen/ALFEN-Testdata-03_SAFEXMLContainer_withExtensions.xml");
        let data_sets = container.split('<').filter_map(|part| part.find("AP;").map(|at| part[at..].trim()));
        let values: Vec<Value> = data_sets.map(|data| json!({ "@context": "ALFEN", "payload": data })).collect();
        assert_eq!(values.len(), 2);
        let later = json!({ "@context": "https://www.chargeit-mobility.com/contexts/charging-station-json-v1", "@id": "1" });
        for mut document in [json(EMH).unwrap(), later] {
            document["signedMeterValues"] = values.clone().into();
            let Outcome::Record(record) = verify(&document) else { panic!("{document}") };
            assert_eq!(record.sessions().next().unwrap().status(), SessionVerificationResult::ValidSignature);

            let mut signature = values[1]["payload"].as_str().unwrap().rsplitn(3, ';').map(str::to_string).collect::<Vec<_>>();
            let first = if signature[1].starts_with('A') { "B" } else { "A" };
            signature[1].replace_range(..1, first);
            signature.reverse();
            document["signedMeterValues"][1]["payload"] = signature.join(";").into();
            let Outcome::Record(record) = verify(&document) else { panic!("{document}") };
            assert_eq!(record.sessions().next().unwrap().status(), SessionVerificationResult::InvalidSignature);
        }
    }

    #[test]
    fn one_scale_for_all_readings() {
        let mut document = json(EMH).unwrap();
        document["signedMeterValues"][1]["measuredValue"]["scale"] = 3.into();
        let result = failure(&document);
        assert_eq!(result.errors[0].code.as_deref(), Some("InconsistentSignedMeterValueUnits"));
    }

    #[test]
    fn errors_name_the_reading() {
        for (part, member, key) in [
            ("", "signature", "MissingOrInvalid_SignedMeterValue_SignatureP"),
            ("", "measurand", "MissingOrInvalid_SignedMeterValue_MeasurandP"),
            ("/measuredValue", "scale", "MissingOrInvalid_SignedMeterValue_MeasuredValue_ScaleP"),
            ("/measuredValue/timestampLocal", "seasonOffset", "MissingOrInvalidMeasuredValueTimestampSeasonOffsetP"),
            ("/additionalInfo/indexes", "logBook", "MissingOrInvalid_SignedMeterValue_AdditionalInformation_Indexes_LogBookP"),
        ] {
            let mut document = json(EMH).unwrap();
            let part = format!("/signedMeterValues/1{part}");
            document.pointer_mut(&part).unwrap().as_object_mut().unwrap().remove(member).unwrap();
            let i18n = I18n::new(["de", "en"]);
            let Parsed::Failed(result) = parse(&i18n, &document) else { panic!("{key}") };
            assert_eq!(result.errors.len(), 1, "{key}");
            let message = &result.errors[0].message;
            assert_eq!(message, &i18n.multilanguage_with(key, "2"));
            assert!(message["de"].as_str().unwrap().contains('2') && message["de"] != message["en"], "{message:?}");
        }
    }

    #[test]
    fn certainty_is_the_share_of_passed_checks() {
        let mut document = json(EMH).unwrap();
        document["placeInfo"]["address"].as_object_mut().unwrap().remove("street");
        let result = failure(&document);
        assert_eq!(result.errors.len(), 1);
        assert_eq!(result.certainty, 91.0 / 92.0);
        document.as_object_mut().unwrap().remove("signedMeterValues");
        let result = failure(&document);
        assert_eq!((result.errors.len(), result.certainty), (2, 12.0 / 92.0));
        assert_eq!(failure(&json("{\"@context\":\"https://example.com/contexts/charging-station-json-v1\"}").unwrap()).certainty, 0.0);
    }

    /// A copy with this value at the path, or without what is there.
    fn with(document: &Value, path: &str, value: Option<Value>) -> Value {
        let mut copy = document.clone();
        let (parent, member) = path.rsplit_once('/').unwrap();
        let parent = copy.pointer_mut(parent).unwrap();
        match (value, parent) {
            (Some(value), Value::Array(items)) => items[member.parse::<usize>().unwrap()] = value,
            (Some(value), parent) => parent[member] = value,
            (None, parent) => { parent.as_object_mut().unwrap().shift_remove(member); }
        }
        copy
    }

    /// The messages of a container that is refused.
    fn messages(document: &Value) -> Vec<Value> {
        let result = failure(document);
        assert_eq!(result.status, SessionVerificationResult::InvalidSessionFormat);
        assert!((0.0..=1.0).contains(&result.certainty), "{}", result.certainty);
        result.errors.iter().map(|error| error.message["en"].clone()).collect()
    }

    fn message(key: &str, number: &str) -> Value {
        let text = I18n::new(["en"]).multilanguage_with(key, number)["en"].clone();
        assert_ne!(text, key, "no text");
        text
    }

    #[test]
    fn every_member_of_a_reading_is_needed() {
        let valid = json(EMH).unwrap();
        for (path, wrong, key) in [
            ("measurementId", json!(1), "MeasurementId"),
            ("timestamp", json!("1"), "Timestamp"),
            ("transactionId", json!(1), "TransactionId"),
            ("signature", json!(1), "Signature"),
            ("meterInfo", json!("x"), "MeterInfo"),
            ("meterInfo/meterId", json!(1), "MeterInfo_MeterId"),
            ("meterInfo/type", json!(1), "MeterInfo_Type"),
            ("meterInfo/firmwareVersion", json!(1), "MeterInfo_FirmwareVersion"),
            ("meterInfo/publicKey", json!(1), "MeterInfo_PublicKey"),
            ("meterInfo/manufacturer", json!(1), "MeterInfo_Manufacturer"),
            ("contract", json!("x"), "Contract"),
            ("contract/id", json!(1), "Contract_Id"),
            ("contract/type", json!(1), "Contract_Type"),
            ("contract/timestamp", json!("1"), "Contract_Timestamp"),
            ("contract/timestampLocal", json!("x"), "Contract_TimestampLocal"),
            ("contract/timestampLocal/timestamp", json!("1"), "Contract_TimestampLocal_Timestamp"),
            ("contract/timestampLocal/localOffset", json!("1"), "Contract_TimestampLocal_LocalOffset"),
            ("contract/timestampLocal/seasonOffset", json!("1"), "Contract_TimestampLocal_SeasonOffset"),
            ("measuredValue", json!("x"), "MeasuredValue"),
            ("measuredValue/value", json!(1), "MeasuredValue_Value"),
            ("measuredValue/unit", json!(1), "MeasuredValue_Unit"),
            ("measuredValue/scale", json!("1"), "MeasuredValue_Scale"),
            ("measuredValue/valueType", json!(1), "MeasuredValue_ValueType"),
            ("measuredValue/unitEncoded", json!("1"), "MeasuredValue_UnitEncoded"),
            ("measuredValue/timestampLocal", json!("x"), "=MissingOrInvalidMeasuredValueTimestampLocalP"),
            ("measuredValue/timestampLocal/timestamp", json!("1"), "=MissingOrInvalidMeasuredValueTimestampLocalTimestampP"),
            ("measuredValue/timestampLocal/localOffset", json!("1"), "=MissingOrInvalidMeasuredValueTimestampLocalOffsetP"),
            ("measuredValue/timestampLocal/seasonOffset", json!("1"), "=MissingOrInvalidMeasuredValueTimestampSeasonOffsetP"),
            ("measurand", json!("x"), "Measurand"),
            ("measurand/id", json!(1), "Measurand_Id"),
            ("measurand/name", json!(1), "Measurand_Name"),
            ("additionalInfo", json!("x"), "AdditionalInformation"),
            ("additionalInfo/status", json!(1), "AdditionalInformation_Status"),
            ("additionalInfo/indexes", json!("x"), "AdditionalInformation_Indexes"),
            ("additionalInfo/indexes/timer", json!("1"), "AdditionalInformation_Indexes_Timer"),
            ("additionalInfo/indexes/logBook", json!(1), "AdditionalInformation_Indexes_LogBook"),
        ] {
            let key = key.strip_prefix('=').map_or_else(|| format!("MissingOrInvalid_SignedMeterValue_{key}P"), str::to_string);
            for value in [None, Some(Value::Null), Some(wrong)] {
                let document = with(&valid, &format!("/signedMeterValues/1/{path}"), value);
                assert_eq!(messages(&document), [message(&key, "2")], "{path}");
                // Still more likely this format than any other one without an identifier.
                let certainty = failure(&document).certainty;
                assert!(certainty > 0.8 && certainty < 1.0, "{path}: {certainty}");
            }
        }
        let mut three = valid.clone();
        let third = with(&valid["signedMeterValues"][1], "/signature", None);
        three["signedMeterValues"].as_array_mut().unwrap().push(third);
        assert_eq!(messages(&three), [message("MissingOrInvalid_SignedMeterValue_SignatureP", "3")]);
        assert_eq!(messages(&with(&valid, "/signedMeterValues/1", Some("text".into()))), [message("MissingOrInvalidSignedMeterValueP", "2")]);
    }

    #[test]
    fn the_place_and_the_kind_of_the_readings() {
        let valid = json(EMH).unwrap();
        for (path, wrong, key) in [
            ("", json!("x"), "PlaceInfo"), ("/evseId", json!(1), "EVSEId"), ("/address", json!("x"), "Address"),
            ("/address/street", json!(1), "AddressStreetName"), ("/address/zipCode", json!(1), "AddressZIPCode"),
            ("/address/town", json!(1), "AddressCityName"), ("/geoLocation", json!("x"), "GeoLocation"),
            ("/geoLocation/lat", json!("1"), "GeoLocationLatitude"), ("/geoLocation/lon", json!("1"), "GeoLocationLongitude"),
        ] {
            for value in [None, Some(wrong)] {
                let document = with(&valid, &format!("/placeInfo{path}"), value);
                assert_eq!(messages(&document), [message(&format!("MissingOrInvalid{key}"), "")], "{path}");
            }
        }
        for values in [None, Some(json!("text")), Some(json!([])), Some(json!([valid["signedMeterValues"][0]]))] {
            assert_eq!(messages(&with(&valid, "/signedMeterValues", values)), [message("MissingOrInvalidSignedMeterValues", "")]);
        }
        let other = |document: &Value, index: usize| with(document, &format!("/signedMeterValues/{index}/@context"), Some("https://example.org/other".into()));
        assert_eq!(messages(&other(&valid, 1)), [message("InconsistentJSONContextInformation", "")]);
        assert!(messages(&other(&other(&valid, 0), 1)).is_empty());
    }

    #[test]
    fn what_a_reading_may_have_in_addition() {
        let valid = json(EMH).unwrap();
        for (member, good, wrong, key) in [
            ("meterInfo/publicKeySignatures", json!([]), json!("x"), "Invalid_SignedMeterValue_MeterInfo_PublicKeySignaturesP"),
            ("chargePoint", json!({ "softwareVersion": "1.0" }), json!("x"), "MissingOrInvalid_SignedMeterValue_ChargePointInformationP"),
            ("chargePoint", json!({ "softwareVersion": "1.0" }), json!({}), "MissingOrInvalid_SignedMeterValue_ChargePointInformation_SoftwareVersionP"),
        ] {
            let path = format!("/signedMeterValues/1/{member}");
            assert!(matches!(parse(&I18n::new(["en"]), &with(&valid, &path, Some(good))), Parsed::Record(_)), "{member}");
            assert_eq!(messages(&with(&valid, &path, Some(wrong))), [message(key, "2")]);
        }
        // Reading a file does not verify it.
        let Parsed::Record(record) = parse(&I18n::new(["en"]), &valid) else { panic!("no record") };
        assert_eq!(record.json["status"], "Unvalidated");
        assert!(record.json["chargingSessions"][0].get("verificationResult").is_none());
    }

    const NEW: &str = include_str!("../../tests/fixtures/chargeIT/new_container_format/bsm-ws36a-good-new-style-header.json");

    #[test]
    fn contexts_of_all_operators() {
        let valid = json(NEW).unwrap();
        let parsed = |context: &str| parse(&I18n::new(["en"]), &with(&valid, "/@context", Some(context.into())));
        for operator in ["lichtblick.de", "eneco.com", "chargeit-mobility.com"] {
            for version in ["v0", "v1"] {
                let context = format!("https://www.{operator}/contexts/charging-station-json-{version}");
                assert!(matches!(parsed(&context), Parsed::Record(_)), "{context}");
            }
        }
        for context in ["https://www.example.org/contexts/charging-station-json-v1", "https://www.eneco.com/contexts/charging-station-json-v2"] {
            assert!(matches!(parsed(context), Parsed::Failed(result) if result.certainty == 0.0), "{context}");
        }
        for value in [Value::Null, json!("text"), json!([valid])] {
            assert_eq!(failure(&value).certainty, 0.0);
        }
    }

    #[test]
    fn every_member_of_the_new_container() {
        let mut complete = json(NEW).unwrap();
        // Readings of an unknown format, so that the errors of the container are the result.
        complete["signedMeterValues"] = json!([{ "format": "other" }, { "format": "other" }]);
        complete["chargePointInfo"]["placeInfo"]["address"]["country"] = "Deutschland".into();
        complete["chargingTariffs"] = json!([]);
        complete["totalCosts"] = json!({
            "total": 5, "currency": "EUR", "flat": { "cost": 1 }, "reservation": { "cost": 1, "unit": "min" },
            "energy": { "cost": 1, "unit": "kWh" }, "time": { "cost": 1, "unit": "min" }, "idle": { "cost": 1, "unit": "min" },
        });
        assert!(messages(&complete).is_empty());
        for (path, wrong, key) in [
            ("/chargePointInfo", json!("x"), "ChargePointInfo"), ("/chargePointInfo/evseId", json!(1), "EVSEIdentification"),
            ("/chargePointInfo/placeInfo", json!("x"), "PlaceInfo"), ("/chargePointInfo/placeInfo/geoLocation", json!("x"), "GeoLocation"),
            ("/chargePointInfo/placeInfo/geoLocation/lat", json!("1"), "GeoLocationLatitude"),
            ("/chargePointInfo/placeInfo/geoLocation/lon", json!("1"), "GeoLocationLongitude"),
            ("/chargePointInfo/placeInfo/address", json!("x"), "Address"),
            ("/chargePointInfo/placeInfo/address/street", json!(1), "AddressStreetName"),
            ("/chargePointInfo/placeInfo/address/zipCode", json!(1), "AddressZIPCode"),
            ("/chargePointInfo/placeInfo/address/town", json!(1), "AddressCityName"),
            ("/chargingStationInfo", json!("x"), "ChargingStationInfo"),
        ] {
            for value in [None, Some(wrong)] {
                assert_eq!(messages(&with(&complete, path, value)), [message(&format!("MissingOrInvalid{key}"), "")], "{path}");
            }
        }
        let country = with(&complete, "/chargePointInfo/placeInfo/address/country", Some(1.into()));
        assert_eq!(messages(&country), [message("MissingOrInvalidAddressCountryName", "")]);
        assert_eq!(messages(&with(&complete, "/@id", None)), ["Missing or invalid charge transparency record identification!"]);
        for member in [
            "manufacturer", "type", "serialNumber", "controllerSoftwareVersion", "compliance", "complianceURL", "conformity", "conformityURL",
            "conformityCertificateId", "calibration", "calibrationURL", "calibrationCertificateId",
        ] {
            let messages = messages(&with(&complete, &format!("/chargingStationInfo/{member}"), Some(1.into())));
            assert!(matches!(&messages[..], [Value::String(text)] if text.starts_with("Invalid charging station ")), "{member}: {messages:?}");
        }
        for (path, name) in [
            ("total", "total costs"), ("currency", "currency"), ("flat/cost", "flat cost"), ("reservation/cost", "reservation cost"),
            ("reservation/unit", "reservation unit"), ("energy/cost", "energy cost"), ("energy/unit", "energy unit"),
            ("time/cost", "time cost"), ("time/unit", "time unit"), ("idle/cost", "idle cost"), ("idle/unit", "idle unit"),
        ] {
            let messages = messages(&with(&complete, &format!("/totalCosts/{path}"), None));
            assert_eq!(messages, [format!("Missing or invalid {name} within the charging costs!")], "{path}");
        }
        for values in [None, Some(json!("text")), Some(json!([])), Some(json!([{ "format": "other" }]))] {
            assert_eq!(messages(&with(&complete, "/signedMeterValues", values)), [message("MissingOrInvalidSignedMeterValues", "")]);
        }
        let mixed = with(&complete, "/signedMeterValues/0/format", Some("ALFEN".into()));
        assert_eq!(failure(&mixed).message.unwrap()["en"], "Inconsistent signed meter value format!");
    }

    #[test]
    fn a_cut_data_set_of_alfen_is_unreadable() {
        let lines = include_str!("../../tests/fixtures/alfen/signed-negative-scale.alfen").trim();
        for document in [json(EMH).unwrap(), json(NEW).unwrap()] {
            for (length, readable) in [(usize::MAX, true), (20, false)] {
                let values: Vec<Value> = lines.lines().map(|line| line.trim())
                    .map(|line| json!({ "@context": "ALFEN", "format": "ALFEN", "payload": line.chars().take(length).collect::<String>() })).collect();
                let parsed = parse(&I18n::new(["en"]), &with(&document, "/signedMeterValues", Some(values.into())));
                assert_eq!(matches!(parsed, Parsed::Record(_)), readable, "{length}");
            }
        }
    }
}
