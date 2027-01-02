/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! ChargePoint. The charging station signs the whole session as one JSON file
//! `secrrct`, and nothing in it names the public key. The exact signed text
//! therefore travels along as `original`.

use num_bigint::BigUint;

use super::signed_readings::{is_signed_meter, replaces_signed_unit, shown_time};
use super::{contexts, ecdsa_profile, parsed, Details, ReadingContext, Rejection, Verifier};
use crate::bytes::{from_base64, from_hex, from_hex_prefix, sha256, sha384, sha512, to_base64, to_hex};
use crate::crypto::{Curve, PublicKey, Signature};
use crate::decimal::{same_decimal, Decimal};
use crate::display::groups;
use crate::error::{bail, Result};
use crate::i18n::I18n;
use crate::json::{json, number_to_string, JsonExt, ObjectBuilder, Value};
use crate::model::{
    algorithm_name, CryptoResult, Issue, Level, Parsed, SessionCryptoResult, SessionOrigin, SessionVerificationResult,
    SignatureMaterial, VerificationResult,
};
use crate::time::format_timestamp;

const WITH_COSTS: [&str; 6] = ["company_name", "display_unit", "minMaxAdj", "subtotal", "totalAmount", "additional_info"];
const ENERGY_ONLY: [&str; 11] = [
    "outlet", "session_id", "station_mac", "driver_info", "meter_serial", "meter_startreading", "meter_endreading",
    "total_energy", "energy_units", "start_time", "end_time",
];

const MISMATCH: &str = "Verification_SignatureMismatch";

type Period = (Option<f64>, Option<f64>);

/// The two layouts of `secrrct`: with all costs, or the energy only.
pub(crate) fn parse(i18n: &I18n, document: &Value) -> Parsed {
    let has_all = |names: &[&str]| names.iter().all(|name| document.get(name).is_some());
    let record = if has_all(&WITH_COSTS) {
        record_with_costs(document)
    } else if has_all(&ENERGY_ONLY) {
        let time = (document.num_at("start_time"), document.num_at("end_time"));
        record(document, document, time, time, false)
    } else {
        return Parsed::Failed(i18n.failure(SessionVerificationResult::InvalidSessionFormat, "UnknownOrInvalidChargingSessionFormat"));
    };
    match record {
        Ok(record) => parsed(i18n, record),
        Err(e) => Parsed::Failed(i18n.failure(SessionVerificationResult::InvalidSessionFormat, &format!("Exception occured: {e}"))),
    }
}

fn record_with_costs(document: &Value) -> Result<Value> {
    let Some(info) = document.get("additional_info").filter(|info| info.is_object()) else {
        bail!("Missing or invalid additional information!");
    };
    let parking = period(document.items("parking"));
    let energy = period(document.items("energy"));
    // Sometimes there is "parking" but no "energy".
    let energy = (energy.0.or(parking.0), energy.1.or(parking.1));
    let earlier = |a: Option<f64>, b: Option<f64>| a.zip(b).map(|(a, b)| a.min(b)).or(a).or(b);
    let session = (earlier(parking.0, energy.0), earlier(parking.1, energy.1));
    record(document, info, session, energy, true)
}

/// The first start and the end of the last of some items.
fn period(items: std::slice::Iter<'_, Value>) -> Period {
    let (mut begin, mut end) = (None, None);
    for item in items {
        let Some(start) = item.num_at("start_time_utc") else { continue };
        if begin.is_none_or(|begin| start < begin) {
            begin = Some(start);
        }
        if end.is_none_or(|end| start > end) {
            end = item.num_at("end_time_utc");
        }
    }
    (begin, end)
}

/// `info` is where the document describes the session.
fn record(document: &Value, info: &Value, session: Period, energy: Period, with_costs: bool) -> Result<Value> {
    let text = |name: &str| info.str_at(name).unwrap_or_default();
    let number = |name: &str| number_to_string(info.num_at(name).unwrap_or(f64::NAN));
    let time = |seconds| format_timestamp(seconds, 0.0);
    let reading = |name: &str, seconds| -> Result<Value> {
        let value = info.num_at(name).map_or(Ok(Value::from("NaN")), |value| Decimal::from_f64(value).map(Value::from))?;
        Ok(json!({ "timestamp": time(seconds), "value": value, "signatures": [] }))
    };
    let (station, driver, meter) = (text("station_mac"), text("driver_info"), text("meter_serial"));
    let id = format!("{station}-{}-{}", number("outlet"), number("session_id"));
    let evse = document.str_at("EVSEId").map_or_else(|| format!("{station}-{}", number("outlet")), str::to_string);
    let place = |name: &str| document.get(name).filter(|value| value.is_object()).cloned();

    let mut energy_meter = json!({
        "@id": meter,
        "manufacturer": { "name": "Carlo Gavazzi", "contact": { "web": "https://www.gavazziautomation.com" } },
        "model": {
            "name": "EM340-DIN.AV2.3.X.S1.X",
            "url": "https://www.gavazziautomation.com/fileadmin/images/PIM/DATASHEET/ENG/EM340_DS_ENG.pdf",
        },
    });
    if !with_costs {
        energy_meter["signatureFormat"] = "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/EMHCrypt01".into();
        energy_meter["signatureInfos"] =
            json!({ "hash": "SHA256", "hashTruncation": 24, "algorithm": "ECDSA", "curve": "secp224k1", "format": "rs" });
        energy_meter["publicKeys"] = json!([{ "algorithm": "secp224k1", "format": "DER", "encoding": "hex", "value": "..." }]);
    }
    let mut operator = json!({
        "@id": if with_costs { document.str_at("company_name").unwrap_or_default() } else { "chargepoint" },
        "description": { "de": "chargepoint - Charging Station Operator Services" },
        "contact": {
            "email": "sales@chargepoint.com",
            "web": "https://www.chargepoint.com",
            "logoUrl": "https://www.chargepoint.com/themes/chargepoint/logo.svg",
        },
        "support": {
            "hotline": "+49(69) 95307383",
            "email": "support.eu@chargepoint.com",
            "web": "https://chargepoint.charging.cloud/issues",
        },
        "privacy": {
            "contact": format!(
                "{}, Attn: Data Protection Officer, ChargePoint Network (Netherlands) B.V., Hoogoorddreef 56E, 1101BE Amsterdam",
                if with_costs { "ChargePoint" } else { "chargepoint" },
            ),
            "email": "privacy.eu@chargepoint.com ",
            "web": "https://de.chargepoint.com/privacy_policy",
        },
        "chargingStations": [ObjectBuilder::new().set("@id", station)
            .opt("geoLocation", place("geoLocation")).opt("address", place("address"))
            .set("EVSEs", json!([{ "@id": evse, "energyMeters": [energy_meter] }])).build()],
    });
    if with_costs {
        let tariffs = json!([{ "@id": "default", "currency": text("currency_code"), "taxes": [{ "@id": "MwSt", "percentage": 19 }] }]);
        operator["chargingTariffs"] = tariffs.clone();
        operator["parkingTariffs"] = tariffs;
    }

    let parking = document.arr_at("parking").filter(|items| with_costs && !items.is_empty()).map(|items| {
        items.iter().filter(|item| item.str_at("seq_num") != Some("SUBTOTAL")).map(|item| json!({
            "@id": "-",
            "begin": time(item.num_at("start_time_utc")),
            "end": time(item.num_at("end_time_utc")),
            "overstay": item.num_at("overstay") == Some(1.0),
        })).collect::<Value>()
    });
    let signature = document.get("signature").filter(|signature| signature.is_string() || signature.is_object());
    let session_record = ObjectBuilder::new()
        .opt("original", document.str_at("original"))
        .opt("signature", signature.cloned())
        .set("@id", id.as_str())
        .set("@context", contexts::CHARGE_POINT)
        .set("begin", time(session.0))
        .set("end", time(session.1))
        .set("EVSEId", evse)
        .set("authorizationStart", json!({ "@id": driver, "type": "userId" }))
        .set("chargingProductRelevance", json!({
            "time": "Informative", "energy": "Important", "parking": "Informative", "sessionFee": "Informative",
        }))
        .set("measurements", json!([{
            "energyMeterId": meter,
            "@context": "https://open.charging.cloud/contexts/EnergyMeterSignatureFormats/ChargePointCrypt01+json",
            "name": "Bezogene Energiemenge",
            "obis": "1-0:1.8.0",
            "unit": text("energy_units"),
            "scale": 0,
            "values": [reading("meter_startreading", energy.0)?, reading("meter_endreading", energy.1)?],
        }]))
        .opt("parking", parking).build();
    Ok(json!({
        "@id": format!("chargepoint-{id}"),
        "@context": contexts::RECORD,
        "begin": time(session.0),
        "end": time(session.1),
        "contract": { "@id": driver, "type": "userId" },
        "chargingStationOperators": [operator],
        "chargingSessions": [session_record],
        "certainty": 1,
        "status": Value::from(SessionVerificationResult::Unvalidated),
    }))
}

/// The signed text. Records of older versions store it as Latin-1, which is
/// no valid UTF-8 as soon as it matters.
pub(crate) fn signed_text(session: &Value) -> Result<String> {
    let base64: String = session.str_at("original").unwrap_or_default().split_ascii_whitespace().collect();
    let bytes = from_base64(&base64);
    // A damaged text must not count as the original one.
    let complete = to_base64(&bytes);
    if base64 != complete && base64 != complete.trim_end_matches('=') {
        bail!("The signed text is not correctly encoded.");
    }
    Ok(String::from_utf8(bytes).unwrap_or_else(|latin1| latin1.as_bytes().iter().copied().map(char::from).collect()))
}

/// A byte order mark is part of what was signed, but not of the JSON.
pub(crate) fn without_byte_order_mark(text: &str) -> &str {
    text.strip_prefix('\u{feff}').unwrap_or(text)
}

pub(crate) fn verify(verifier: &Verifier<'_>, session: &mut Value, origin: &mut SessionOrigin) -> SessionCryptoResult {
    check_session(verifier, session, origin).unwrap_or_else(|e| {
        verifier.i18n.failure(SessionVerificationResult::InvalidSignature, &format!("Exception occured: {e}"))
    })
}

fn check_session(verifier: &Verifier<'_>, session: &mut Value, origin: &mut SessionOrigin) -> Result<SessionCryptoResult> {
    let text = signed_text(session)?;
    if let Some(der) = session.str_at("signature").filter(|signature| !signature.is_empty()) {
        let Signature { r, s } = Signature::from_der(&from_hex_prefix(der))?;
        session["signature"] = json!({ "r": r.to_str_radix(16), "s": s.to_str_radix(16) });
    }
    if session.has("EVSEId") && session.str_at("EVSEId").is_none() {
        bail!("Invalid EVSE identification!");
    }
    let Keys { keys, any_separate } = match find_keys(verifier, session) {
        Ok(keys) => keys,
        Err(result) => return Ok(result),
    };
    let mut status = SessionVerificationResult::UnknownSessionFormat;
    let is_signed = |signature: &&Value| !text.is_empty() && !signature.is_null() && signature.as_str() != Some("");
    if let Some(signature) = session.get("signature").filter(is_signed).cloned() {
        for &key in &keys {
            let algorithm = algorithm_name(key.get("algorithm")).unwrap_or_default();
            let Some(curve) = curve_of(algorithm) else { continue };
            let hash = hash_for(curve, text.as_bytes());
            let value = key.str_at("value").unwrap_or_default();
            if !read_key(curve, value)?.verify(&hash, &Signature::from_json(curve, &signature)?) {
                status = SessionVerificationResult::InvalidSignature;
                continue;
            }
            status = SessionVerificationResult::ValidSignature;
            origin.signature = Some(SignatureMaterial::new("ChargePoint", ecdsa_profile(algorithm), &from_hex(value)?, text.as_bytes()));
            session["publicKey"] = key.clone();
            session["hashValue"] = match curve {
                // The hash is cut to the 225 bits of the order.
                Curve::Secp224k1 => (BigUint::from_bytes_be(&hash) >> 31u8).to_str_radix(16),
                _ => to_hex(&hash),
            }.into();
            break;
        }
    }
    for measurement in session.get_mut("measurements").and_then(Value::as_array_mut).into_iter().flatten() {
        let count = measurement.items("values").len();
        if count < 2 {
            if status != SessionVerificationResult::InvalidSignature {
                status = SessionVerificationResult::AtLeastTwoMeasurementsRequired;
            }
            continue;
        }
        // The readings have no signature of their own, so only their role is told.
        for index in 0..count {
            measurement["values"][index]["result"] = CryptoResult::new(match index {
                0 => VerificationResult::StartValue,
                _ if index == count - 1 => VerificationResult::StopValue,
                _ => VerificationResult::IntermediateValue,
            }).to_json();
        }
    }
    if status == SessionVerificationResult::ValidSignature && !mark_unsigned_readings(verifier.i18n, session, &text) {
        origin.signature = None;
        let mut result = SessionCryptoResult::new(SessionVerificationResult::InvalidMeasurement).with_certainty(0.0);
        result.errors.push(verifier.i18n.error(MISMATCH, None));
        return Ok(result);
    }
    let mut result = SessionCryptoResult::new(status).with_certainty(0.5);
    // With separate key files nobody can tell a missing key from changed data.
    if any_separate && status == SessionVerificationResult::InvalidSignature {
        result.errors.push(verifier.i18n.error("Verification_NoSuppliedKeyFits", Some(keys.len().to_string())));
    }
    Ok(result)
}

/// Compares the readings, which are what is shown, with those of the signed
/// text. The others become invalid. Returns whether all of them are signed.
fn mark_unsigned_readings(i18n: &I18n, session: &mut Value, text: &str) -> bool {
    // A signed text that is no session states no readings.
    let signed = match crate::json::parse(without_byte_order_mark(text)).map(|document| parse(i18n, &document)) {
        Ok(Parsed::Record(mut record)) => record.json["chargingSessions"][0]["measurements"][0].take(),
        _ => Value::Null,
    };
    let same_time = |shown: &Value, signed: &Value| {
        let (shown, signed) = (shown.get("timestamp"), signed.get("timestamp"));
        // Without a time both state `Invalid date`.
        shown == signed || shown_time(shown).is_some_and(|time| Some(time) == shown_time(signed))
    };
    let mut unsigned = Vec::new();
    for (measurement_index, measurement) in session.items("measurements").enumerate() {
        let readings = measurement.items("values");
        let is_signed = ["obis", "unit"].iter().all(|key| signed.has(key) && measurement.get(key) == signed.get(key))
            && measurement.num_at("scale").is_some_and(|scale| signed.num_at("scale") == Some(scale))
            && readings.len() == signed.items("values").len()
            && is_signed_meter(session, measurement, signed.str_at("energyMeterId").unwrap_or_default())
            && !replaces_signed_unit(measurement);
        for (index, reading) in readings.enumerate() {
            let same = |signed: &Value| same_decimal(reading.get("value"), signed.get("value")) && same_time(reading, signed);
            if !is_signed || !signed.items("values").nth(index).is_some_and(same) {
                unsigned.push((measurement_index, index));
            }
        }
    }
    for &(measurement, index) in &unsigned {
        let result = Rejection::new(VerificationResult::InvalidMeasurement, MISMATCH, None)
            .of(i18n, CryptoResult::new(VerificationResult::InvalidMeasurement)).result;
        session["measurements"][measurement]["values"][index]["result"] = result.to_json();
    }
    unsigned.is_empty()
}

/// The curves a charging station signs with.
fn curve_of(algorithm: &str) -> Option<Curve> {
    Some(match algorithm {
        "secp224k1" => Curve::Secp224k1,
        "secp256r1" => Curve::Secp256r1,
        "secp384r1" => Curve::Secp384r1,
        "secp521r1" => Curve::Secp521r1,
        _ => return None,
    })
}

fn hash_for(curve: Curve, text: &[u8]) -> Vec<u8> {
    match curve {
        Curve::Secp384r1 => sha384(text),
        Curve::Secp521r1 => sha512(text),
        _ => sha256(text),
    }
}

/// The keys to try on a session.
struct Keys<'v> {
    keys: Vec<&'v Value>,
    /// Whether some of them came as separate files.
    any_separate: bool,
}

/// The keys of the record for the EVSE of the session, or all of them when
/// there is none. Separate key files are tried as well, those for the EVSE
/// first, and the signature decides. A key that states another EVSE itself is
/// not used.
fn find_keys<'v>(verifier: &Verifier<'v>, session: &Value) -> std::result::Result<Keys<'v>, SessionCryptoResult> {
    let id = session.str_at("EVSEId").map(|id| id.replace(':', "").replace('-', "_"));
    let stated_evse = |key: &'v Value| key.get("subject").and_then(|subject| subject.get("EVSEId"));
    let is_for_evse = |key: &&'v Value| {
        let stated = stated_evse(key).filter(|evse| !evse.is_null()).or_else(|| key.get("@id"));
        id.is_some() && stated.and_then(Value::as_str) == id.as_deref()
    };
    let embedded = || verifier.record.items("publicKeys");
    let matches: Vec<&Value> = embedded().filter(is_for_evse).collect();
    // A record must not contradict itself.
    let value = |key: &Value| key.str_at("value").unwrap_or_default().to_lowercase();
    if matches.iter().any(|key| value(key) != value(matches[0])) {
        let mut result = SessionCryptoResult::new(SessionVerificationResult::InvalidPublicKey);
        let message = verifier.i18n.multilanguage("Conflicting ChargePoint keys");
        result.errors.push(Issue::new(message, Level::High).with_code("AMBIGUOUS_EXTERNAL_KEY"));
        return Err(result);
    }
    let (mut separate, others): (Vec<&Value>, Vec<&Value>) = verifier.detached.keys.iter()
        .filter(|key| algorithm_name(key.get("algorithm")).is_some_and(|name| curve_of(name).is_some()))
        .partition(is_for_evse);
    let mut keys = if matches.is_empty() && separate.is_empty() { embedded().collect() } else { matches };
    if verifier.detached.try_all {
        separate.extend(others.into_iter().filter(|key| stated_evse(key).is_none()));
    }
    let any_separate = !separate.is_empty();
    keys.extend(separate);
    if keys.is_empty() {
        return Err(verifier.i18n.failure(SessionVerificationResult::PublicKeyNotFound, "Public key notFound"));
    }
    // A broken key must not prevent the next one from being tried.
    if keys.iter().any(|key| is_readable(key)) {
        keys.retain(|key| is_readable(key));
    }
    Ok(Keys { keys, any_separate })
}

/// Whether the key can be read, which says nothing about a signature yet.
fn is_readable(key: &Value) -> bool {
    let curve = algorithm_name(key.get("algorithm")).and_then(curve_of);
    curve.zip(key.str_at("value")).is_some_and(|(curve, value)| read_key(curve, value).is_ok())
}

/// On secp224k1 only the form is checked. Other points fit no signature.
fn read_key(curve: Curve, value: &str) -> Result<PublicKey> {
    let key = PublicKey::from_hex(curve, value)?;
    if curve == Curve::Secp224k1 && key.as_bytes()[0] == 4 { Ok(key) } else { key.validated() }
}

pub(crate) fn details(d: &Details<'_>, context: ReadingContext<'_>) -> Result<Value> {
    let session = context.session;
    let key = session.get("publicKey").filter(|key| !key.is_null());
    let algorithm = key.and_then(|key| algorithm_name(key.get("algorithm"))).unwrap_or_default();
    let hash = match algorithm {
        "secp224k1" => "(SHA256, 225 Bits, hex)",
        "secp256r1" => "(SHA256, 256 Bits, hex)",
        "secp384r1" => "(SHA384, 384 Bits, hex)",
        "secp521r1" => "(SHA512, 512 Bits, hex)",
        _ => "",
    };
    let public_key = key.map(|key| {
        let kinds = [algorithm_name(key.get("type")).unwrap_or_default(), algorithm, "hex"];
        let kinds: Vec<_> = kinds.into_iter().filter(|kind| !kind.is_empty()).collect();
        json!({ "header": format!("Public Key ({})", kinds.join(", ")), "kind": "leadingFour", "value": key["value"], "fallback": "" })
    });
    let signature = session.get("signature").filter(|signature| !signature.is_null()).map(|signature| {
        let header = "Erwartete Signatur (secrrct.sign, rs, hex)";
        let part = |name| groups(&format!("{:0>56}", signature.str_at(name).unwrap_or_default().to_lowercase()));
        match signature.as_str() {
            Some(text) => json!({ "header": header, "kind": "plain", "value": groups(&text.to_lowercase()) }),
            None => json!({ "header": header, "kind": "rs", "r": part("r"), "s": part("s") }),
        }
    });
    let check = session.get("verificationResult").filter(|result| !result.is_null()).map(|result| {
        d.status_badge(result.str_at("status").and_then(|status| match status.parse().ok()? {
            VerificationResult::EnergyMeterNotFound | VerificationResult::UnknownCtrFormat => None,
            status => Some(status),
        }))
    });
    Ok(json!({
        "intro": d.intro("ChargePointCrypt01", algorithm),
        "plainText": { "kind": "preformatted", "header": "Plain text (secrrct)", "text": signed_text(session)? },
        "hashedPlainText": {
            "header": format!("Hashed plain text {hash}"),
            "value": session.str_at("hashValue").map_or("0x00000000000000000000000000000000000".into(), groups),
        },
        "publicKey": public_key,
        "expectedSignature": signature,
        "signatureCheck": check,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse as json;
    use crate::{Chargy, InputFile, Outcome};
    use vanaheimr_cose::{ecdsa as cose, CoseCurve};

    const ARCHIVE: &[u8] = include_bytes!("../../tests/fixtures/ChargePoint/0024b1000002e300_2_123017065_payload.tar.bz2");
    const KEY: &[u8] = include_bytes!("../../tests/fixtures/ChargePoint/0024b1000002e300_2.pem");
    const RECORD: &str = include_str!("../../tests/fixtures/ChargePoint/0024b1000002e300_2.chargy");

    fn status(files: &[InputFile]) -> SessionVerificationResult {
        match Chargy::new(["en"]).verify(files) {
            Outcome::Record(record) => record.sessions().next().unwrap().status(),
            other => panic!("{other:?}"),
        }
    }

    fn record_status(record: &Value) -> SessionVerificationResult {
        status(&[InputFile::new("record.chargy", record.to_string())])
    }

    #[test]
    fn archive_with_and_without_its_key() {
        let archive = InputFile::new("payload.tar.bz2", ARCHIVE);
        assert_eq!(status(std::slice::from_ref(&archive)), SessionVerificationResult::PublicKeyNotFound);
        assert_eq!(status(&[archive, InputFile::new("0024b1000002e300_2.pem", KEY)]), SessionVerificationResult::ValidSignature);
    }

    #[test]
    fn altered_records() {
        let original = json(RECORD).unwrap();
        assert_eq!(record_status(&original), SessionVerificationResult::ValidSignature);

        let mut altered = original.clone();
        let session = &mut altered["chargingSessions"][0];
        let text = signed_text(session).unwrap().replacen("86.6", "87.6", 1);
        session["original"] = to_base64(text.as_bytes()).into();
        assert_eq!(record_status(&altered), SessionVerificationResult::InvalidSignature);

        let mut damaged = original.clone();
        damaged["chargingSessions"][0]["original"] = format!("*{}", original["chargingSessions"][0]["original"].as_str().unwrap()).into();
        assert_eq!(record_status(&damaged), SessionVerificationResult::InvalidSignature);

        let mut conflicting = original.clone();
        let mut key = original["publicKeys"][0].clone();
        key["value"] = "04".into();
        conflicting["publicKeys"].as_array_mut().unwrap().push(key);
        assert_eq!(record_status(&conflicting), SessionVerificationResult::InvalidPublicKey);
    }

    #[test]
    fn signed_text_with_umlauts() {
        let text = signed_text(&json(RECORD).unwrap()["chargingSessions"][0]).unwrap()
            .replacen('{', "{ \"company_name\": \"Stadtwerke Köln\",", 1);
        let private = [7; 32];
        let public = cose::ec2_public_key_for(CoseCurve::P256, &private).unwrap();
        let signature = cose::ecdsa_sign(CoseCurve::P256, &sha256(text.as_bytes()), &private).unwrap();
        let latin1: Vec<u8> = text.chars().map(|c| c as u8).collect();
        let marked = format!("\u{feff}{text}");
        let marked_signature = cose::ecdsa_sign(CoseCurve::P256, &sha256(marked.as_bytes()), &private).unwrap();
        for (original, signature) in [(text.as_bytes(), &signature), (&latin1, &signature), (marked.as_bytes(), &marked_signature)] {
            let mut record = json(RECORD).unwrap();
            record["publicKeys"][0]["algorithm"] = "secp256r1".into();
            record["publicKeys"][0]["value"] = to_hex(&public).into();
            record["chargingSessions"][0]["original"] = to_base64(original).into();
            record["chargingSessions"][0]["signature"] = json!({ "r": to_hex(&signature[..32]), "s": to_hex(&signature[32..]) });
            assert_eq!(record_status(&record), SessionVerificationResult::ValidSignature);
        }
    }

    #[test]
    fn parking_without_energy() {
        let document = json!({
            "company_name": "", "display_unit": 0, "minMaxAdj": [], "subtotal": 0, "totalAmount": 0,
            "additional_info": { "station_mac": "00:11", "outlet": 2, "session_id": 3, "meter_startreading": 1.5 },
            "parking": [{ "seq_num": 1, "start_time_utc": 10, "end_time_utc": 20, "overstay": 1 }, { "seq_num": "SUBTOTAL" }],
        });
        let Parsed::Record(record) = parse(&I18n::new(["en"]), &document) else { panic!() };
        let session = &record.json["chargingSessions"][0];
        assert_eq!((&session["@id"], &session["end"]), (&json!("00:11-2-3"), &json!("1970-01-01T00:00:20Z")));
        assert_eq!(session["measurements"][0]["values"][0]["value"], "1.5");
        assert_eq!(session["measurements"][0]["values"][1]["value"], "NaN");
        assert_eq!(session["parking"], json!([{
            "@id": "-", "begin": "1970-01-01T00:00:10Z", "end": "1970-01-01T00:00:20Z", "overstay": true,
        }]));
    }

    fn dimensions(files: &[InputFile]) -> Value {
        match Chargy::new(["en"]).verify(files) {
            Outcome::Record(record) => record.json["chargingSessions"][0]["verificationResult"]["dimensions"].clone(),
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn one_signature_for_the_whole_session() {
        let forged = RECORD.replace("303c021c2340aa91", "303c021c2340aa92");
        assert_ne!(forged, RECORD);
        for (file, signature, public_key) in [
            (InputFile::new("a.chargy", RECORD), "valid", "used"), (InputFile::new("payload.tar.bz2", ARCHIVE), "not-evaluated", "missing"),
            (InputFile::new("a.chargy", forged), "invalid", "used"),
        ] {
            let found = dimensions(&[file]);
            assert_eq!((&found["signatureScope"], &found["signature"]), (&json!("session"), &json!(signature)));
            // No reading is said to have a signature of its own.
            assert_eq!((&found["readings"]["valid"], &found["readings"]["invalid"]), (&json!(0), &json!(0)), "{signature}");
            if signature != "invalid" {
                assert_eq!((&found["publicKey"], &found["readings"]["notEvaluated"]), (&json!(public_key), &json!(2)));
                assert_eq!(found["keyTrust"], "not-evaluated");
            }
        }
    }

    #[test]
    fn curves_of_the_station() {
        let text = signed_text(&json(RECORD).unwrap()["chargingSessions"][0]).unwrap();
        for (name, curve, hash, seed) in [
            ("secp256r1", CoseCurve::P256, sha256(text.as_bytes()), &[7; 32][..]),
            ("secp384r1", CoseCurve::P384, sha384(text.as_bytes()), &[7; 48]),
            ("secp521r1", CoseCurve::P521, sha512(text.as_bytes()), &[1; 66]),
        ] {
            let signature = cose::ecdsa_sign(curve, &hash, seed).unwrap();
            let mut record = json(RECORD).unwrap();
            record["publicKeys"][0]["algorithm"] = name.into();
            record["publicKeys"][0]["value"] = to_hex(&cose::ec2_public_key_for(curve, seed).unwrap()).into();
            let (r, s) = signature.split_at(signature.len() / 2);
            record["chargingSessions"][0]["signature"] = json!({ "r": to_hex(r), "s": to_hex(s) });
            assert_eq!(record_status(&record), SessionVerificationResult::ValidSignature, "{name}");
            let session = &mut record["chargingSessions"][0];
            session["original"] = to_base64(text.replacen("86.6", "87.6", 1).as_bytes()).into();
            assert_eq!(record_status(&record), SessionVerificationResult::InvalidSignature, "{name}");
            record["publicKeys"] = json!([]);
            assert_eq!(record_status(&record), SessionVerificationResult::PublicKeyNotFound, "{name}");
        }
    }

    #[test]
    fn energy_and_parking_of_different_length() {
        let mut document = json!({
            "company_name": "ChargePoint EU QA EUR", "display_unit": 3600, "minMaxAdj": [], "subtotal": 0.07, "totalAmount": 0.08,
            "energy": [
                { "seq_num": 2, "start_time_utc": 1543838000, "end_time_utc": 1543838329, "type": "ENERGY", "units": 0.05 },
                { "seq_num": 1, "start_time_utc": 1543837908, "end_time_utc": 1543838000, "type": "ENERGY", "units": 0.009 },
                { "duration": 421, "seq_num": "SUBTOTAL", "type": "ENERGY", "units": 0.059 },
            ],
            "parking": [{ "seq_num": 1, "start_time_utc": 1543837900, "end_time_utc": 1543838400, "overstay": 0, "type": "PARKING" }],
            "additional_info": {
                "outlet": 2, "session_id": 2, "station_mac": "0024:b100:0002:e300", "driver_info": "urn:nema:5evse", "meter_serial": "240008S",
                "currency_code": "EUR", "meter_startreading": 3078, "meter_endreading": 3137, "energy_units": "Wh",
            },
        });
        let Parsed::Record(record) = parse(&I18n::new(["en"]), &document) else { panic!() };
        let series = &record.json["chargingSessions"][0]["measurements"][0];
        assert_eq!(series["energyMeterId"], "240008S");
        // The readings belong to the energy, not to the longer time of parking.
        let readings: Vec<_> = series.items("values").map(|reading| (reading["timestamp"].as_str().unwrap(), reading["value"].as_str().unwrap())).collect();
        assert_eq!(readings, [("2018-12-03T11:51:48Z", "3078"), ("2018-12-03T11:58:49Z", "3137")]);
        document["additional_info"] = "bad".into();
        for document in [document, json!({}), Value::Null] {
            assert!(matches!(parse(&I18n::new(["en"]), &document), Parsed::Failed(_)));
        }
    }
}
