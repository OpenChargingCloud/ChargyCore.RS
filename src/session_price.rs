/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The signed facts of an OCMF session that a price refers to.
//!
//! An OCMF document can sign the text of a tariff. That allows to compare the
//! prices an operator published with what the meter signed at the start.

use std::collections::BTreeSet;

use crate::bytes::{sha256, to_hex};
use crate::decimal::Decimal;
use crate::error::{bail, Error, Result};
use crate::formats::ocmf::{self, ExternalKey};
use crate::i18n::I18n;
use crate::import::trim;
use crate::json::{json, JsonExt, Value};
use crate::meter_keys::{session_material, verify_session_with_meter_key, BoundResult, MeterKeyBinding};
use crate::model::{text_enum, Parsed};
use crate::time::parse_date;

pub use crate::formats::ocmf::parse_ocmf_tariff_texts;

/// What the documents of a session say about its start and its tariffs. The
/// signatures are not checked, see [`verify_price_start`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionPriceContext {
    pub evse_id: String,
    pub meter_serial_number: String,
    /// In Unix milliseconds.
    pub charging_started: i64,
    pub start_document_sha256: String,
    /// The tariff texts at the start.
    pub tariff_texts: Vec<String>,
    /// The tariff texts of all documents.
    pub all_tariff_texts: Vec<String>,
}

/// Reads the original documents of a session again. Neither the readings nor
/// the copies of the payloads in the record are used, because nobody signed
/// them.
pub fn read_price_context(i18n: &I18n, session: &Value) -> Result<SessionPriceContext> {
    let measurements = session.arr_at("measurements").map_or(&[][..], Vec::as_slice);
    let documents = session_material(measurements)?.documents;
    let meter = measurements.first().and_then(|first| first.str_at("energyMeterId"));
    let (Some(evse_id), Some(meter)) = (session.str_at("EVSEId"), meter) else { bail!("Missing original price subject") };
    if measurements.iter().any(|measurement| measurement.str_at("energyMeterId") != Some(meter)) {
        bail!("Exactly one meter and original signed OCMF data are required");
    }
    let Parsed::Record(record) = ocmf::parse_all(i18n, &documents, &[ExternalKey::default()], &Value::Null) else {
        bail!("Price binding needs one original OCMF session");
    };
    let Some([original]) = record.json.arr_at("chargingSessions").map(Vec::as_slice) else {
        bail!("Price binding needs one original OCMF session");
    };

    let (mut starts, mut tariff_texts, mut all_tariff_texts) = (BTreeSet::new(), Vec::new(), Vec::new());
    let add = |texts: &mut Vec<String>, text: &str| if !texts.iter().any(|known| known == text) { texts.push(text.into()) };
    for reading in original.items("measurements").flat_map(|measurement| measurement.items("values")) {
        let document = &reading["ocmfDocument"];
        let payload = |field| document["payload"].str_at(field);
        let is_same_place = payload("CT").is_some_and(|kind| kind.to_uppercase() == "EVSEID") && payload("CI").map(trim) == Some(evse_id);
        let Some(raw) = document.str_at("raw").filter(|_| is_same_place && payload("MS") == Some(meter)) else {
            bail!("Price context differs from original signed EVSE/meter identity");
        };
        let is_start = reading.str_at("transaction") == Some("B");
        if let Some(text) = payload("TT") {
            add(&mut all_tariff_texts, text);
            if is_start {
                add(&mut tariff_texts, text);
            }
        }
        if is_start {
            let at = reading.str_at("timestamp").and_then(parse_date).ok_or_else(|| Error::new("Invalid original start time"))?;
            starts.insert((to_hex(&sha256(raw.as_bytes())), at));
        }
    }
    let mut starts = starts.into_iter();
    let (Some((start_document_sha256, charging_started)), None) = (starts.next(), starts.next()) else {
        bail!("Price binding needs one unambiguous original start document/time");
    };
    Ok(SessionPriceContext {
        evse_id: evse_id.into(), meter_serial_number: meter.into(), charging_started, start_document_sha256, tariff_texts, all_tariff_texts,
    })
}

/// Prices including all taxes, as decimal numbers in the unit of the currency.
/// A missing one is zero.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GrossPriceRates {
    pub currency: String,
    pub energy_per_kwh: Option<String>,
    pub flat_fee: Option<String>,
    pub time_per_hour: Option<String>,
}

text_enum! {
    PriceRateStatus {
        RatesMatch = "rates-match",
        Conflict = "conflict",
        Unsupported = "unsupported",
        /// No tariff text is signed.
        Missing = "missing",
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PriceRateComparison {
    pub status: PriceRateStatus,
    pub detail: String,
}

/// Compares the signed tariff texts of the start with published prices. This
/// says nothing about taxes, rounding, quantities or the final invoice.
pub fn compare_price_rates(context: &SessionPriceContext, rates: Option<&GrossPriceRates>) -> PriceRateComparison {
    let (status, detail) = if context.tariff_texts.is_empty() {
        (PriceRateStatus::Missing, "No signed OCMF tariff text".into())
    } else if let Some(rates) = rates {
        context.tariff_texts.iter().flat_map(|text| text.split('|')).find_map(|tariff| difference(tariff, rates).transpose())
            .unwrap_or_else(|| Ok((PriceRateStatus::RatesMatch, "Declared gross currency and unconditional rates match the original start \
                tariff texts; billing quantities, rounding and customer consent are separate")))
            .map_or_else(|e| (PriceRateStatus::Unsupported, e.to_string()), |(status, detail)| (status, detail.into()))
    } else {
        (PriceRateStatus::Unsupported, "No supported declared gross-rate projection".into())
    };
    PriceRateComparison { status, detail }
}

/// Why a tariff has other prices. `None` when it has the same.
fn difference(tariff: &str, rates: &GrossPriceRates) -> Result<Option<(PriceRateStatus, &'static str)>> {
    use PriceRateStatus::{Conflict, Unsupported};
    if parse_ocmf_tariff_texts(tariff).is_none() {
        bail!("Invalid OCMF Bonn tariff text '{tariff}'");
    }
    let fields: Vec<&str> = tariff.split(';').collect();
    // Cents as exact numbers of the currency.
    let signed = |field: usize| Decimal::parse(fields.get(field).copied().unwrap_or_default()).map(|cents| cents.scale10(-2));
    let declared = |rate: &Option<String>| Decimal::parse(rate.as_deref().unwrap_or("0"));
    if rates.currency != "EUR" {
        return Ok(Some((Conflict, "Signed currency differs from the selected price")));
    }
    if signed(2)? != declared(&rates.flat_fee)? {
        return Ok(Some((Conflict, "Signed start fee differs from the selected price")));
    }
    if fields[0] == "003" {
        let per_hour = signed(3)?.times(&Decimal::from(60i64));
        let differs = per_hour != declared(&rates.time_per_hour)? || !declared(&rates.energy_per_kwh)?.is_zero();
        return Ok(differs.then_some((Conflict, "Signed time/energy rate differs from the selected price")));
    }
    if !signed(4)?.is_zero() {
        return Ok(Some((Unsupported, "Conditional parking/blocking fees need their own applicability profile")));
    }
    let differs = signed(3)? != declared(&rates.energy_per_kwh)? || !declared(&rates.time_per_hour)?.is_zero();
    Ok(differs.then_some((Conflict, "Signed energy/time rate differs from the selected price")))
}

/// Verifies the start document of a session with the key of the binding, also
/// when the session has no end yet. `now` in Unix milliseconds.
pub fn verify_price_start(i18n: &I18n, session: &Value, context: &SessionPriceContext, binding: &MeterKeyBinding, now: i64)
    -> Result<BoundResult>
{
    let is_start = |reading: &Value| reading.get("ocmfDocument").and_then(|document| document.str_at("raw"))
        .is_some_and(|raw| to_hex(&sha256(raw.as_bytes())) == context.start_document_sha256);
    let measurements: Vec<Value> = session.items("measurements").filter_map(|measurement| {
        let values: Vec<Value> = measurement.items("values").filter(|reading| is_start(reading)).cloned().collect();
        let mut series = measurement.as_object().filter(|_| !values.is_empty())?.clone();
        series.insert("values".into(), values.into());
        Some(series.into())
    }).collect();
    if measurements.is_empty() || session.str_at("EVSEId") != Some(&context.evse_id)
        || !binding.evidence.measurement_times.contains(&context.charging_started)
    {
        bail!("Price assignment needs the exact original start and authorized historical coverage");
    }
    let start = json!({ "EVSEId": context.evse_id, "measurements": measurements });
    Ok(verify_session_with_meter_key(i18n, &start, binding, now))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::parse;
    use crate::meter_keys::BoundStatus;
    use crate::{Chargy, InputFile, Outcome};

    const SESSION: &str = include_str!("../tests/fixtures/POISession/price-session.chargy");

    fn session(file: &str) -> Value {
        match Chargy::default().verify(&[InputFile::new("price-session.chargy", file)]) {
            Outcome::Record(record) => record.json["chargingSessions"][0].clone(),
            other => panic!("{other:?}"),
        }
    }

    fn context(session: &Value) -> Result<SessionPriceContext> {
        read_price_context(Chargy::default().i18n(), session)
    }

    #[test]
    fn the_signed_start_of_a_session() {
        let input = parse(SESSION).unwrap();
        let mut session = session(SESSION);
        let start = context(&session).unwrap();
        assert_eq!(start.start_document_sha256, to_hex(&sha256(input["ocmfBegin"].as_str().unwrap().as_bytes())));
        assert_eq!(Some(start.charging_started), parse_date("2026-06-01T10:00:00Z"));
        assert_eq!(start.tariff_texts, ["001;EUR;0;35;0;0"]);

        // What the record shows is not signed.
        let reading = &mut session["measurements"][0]["values"][0];
        reading["timestamp"] = "2030-01-01T00:00:00Z".into();
        reading["ocmfDocument"]["payload"]["TT"] = "001;EUR;0;99;0;0".into();
        assert_eq!(context(&session).unwrap(), start);
        session["EVSEId"] = "other".into();
        assert!(context(&session).is_err());
    }

    #[test]
    fn two_starts_are_ambiguous() {
        let mut input = parse(SESSION).unwrap();
        input["ocmfEnd"] = input["ocmfBegin"].as_str().unwrap().replace("1000", "1001").into();
        assert!(context(&session(&input.to_string())).is_err());
    }

    #[test]
    fn the_start_is_verified_without_an_end() {
        let mut session = session(SESSION);
        let start = context(&session).unwrap();
        let binding = |at: i64| MeterKeyBinding::from_json(&json!({
            "evseId": start.evse_id, "meterId": "DE*POI*M1", "meterSerialNumber": start.meter_serial_number, "chargingStationId": "DE*POI*S1",
            "key": {
                "id": "key", "canonicalId": "key", "idScheme": "sha256-spki", "value": parse(SESSION).unwrap()["publicKey"],
                "encodings": ["SubjectPublicKeyInfo", "DER", "base64"], "algorithm": "ECDSA-secp256r1",
            },
            "evidence": {
                "verifiedAt": 5, "validUntil": 10, "association": "historical-attestation", "measurementTimes": [at],
                "roamingNetworkId": "n", "roamingNetworkOperatorId": "o", "commitId": "c", "revision": 1, "treeRoot": "r", "keyStatementDigest": "d",
            },
        })).unwrap();
        let verify = |session: &Value, binding| verify_price_start(Chargy::default().i18n(), session, &start, &binding, 7);
        for only_start in [false, true] {
            if only_start {
                for series in session["measurements"].as_array_mut().unwrap() {
                    series["values"].as_array_mut().unwrap().retain(|reading| reading["transaction"] == "B");
                }
            }
            let result = verify(&session, binding(start.charging_started)).unwrap();
            assert_eq!((result.status, result.measurement_count), (BoundStatus::Verified, 1), "{}", result.detail);
        }
        assert!(verify(&session, binding(1)).is_err());
        session["measurements"][0]["values"][0]["value"] = "0".into();
        assert_eq!(verify(&session, binding(start.charging_started)).unwrap().status, BoundStatus::RecordConflict);
    }

    #[test]
    fn rates_are_compared_exactly() {
        use PriceRateStatus::*;
        let status = |texts: &[&str], currency: &str, energy: &str, flat: &str, time: &str| {
            let context = SessionPriceContext {
                evse_id: "e".into(), meter_serial_number: "m".into(), charging_started: 0, start_document_sha256: "".into(),
                tariff_texts: texts.iter().map(|text| text.to_string()).collect(), all_tariff_texts: vec![],
            };
            let [energy_per_kwh, flat_fee, time_per_hour] = [energy, flat, time].map(|rate| Some(rate.to_string()).filter(|rate| !rate.is_empty()));
            compare_price_rates(&context, Some(&GrossPriceRates { currency: currency.into(), energy_per_kwh, flat_fee, time_per_hour })).status
        };
        let tariff = ["001;EUR;0;35;0;0"];
        assert_eq!(status(&tariff, "EUR", "0.3500", "", ""), RatesMatch);
        assert_eq!(status(&tariff, "EUR", "0.350000000000000000001", "", ""), Conflict);
        assert_eq!(status(&tariff, "USD", "0.35", "", ""), Conflict);
        assert_eq!(status(&tariff, "EUR", "0.35", "1", ""), Conflict);
        assert_eq!(status(&tariff, "EUR", "0.35", "", "1"), Conflict);
        assert_eq!(status(&tariff, "EUR", "x", "", ""), Unsupported);
        assert_eq!(status(&["001;EUR;0;35;5;10"], "EUR", "0.35", "", ""), Unsupported);
        assert_eq!(status(&["003;EUR;50;5"], "EUR", "", "0.5", "3"), RatesMatch);
        assert_eq!(status(&["001;EUR;0;35;0;0|001;EUR;0;25;0;0"], "EUR", "0.35", "", ""), Conflict);
        assert_eq!(status(&["AC22"], "EUR", "0.35", "", ""), Unsupported);
        assert_eq!(status(&[], "EUR", "0.35", "", ""), Missing);
        let context = context(&session(SESSION)).unwrap();
        assert_eq!(compare_price_rates(&context, None).status, Unsupported);
    }
}
