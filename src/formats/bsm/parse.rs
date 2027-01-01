/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Builds the charge transparency record of the snapshots.

use super::{NUMBERS, WATT, WATT_HOUR};
use crate::bytes::from_hex_prefix;
use crate::crypto::Signature;
use crate::decimal::Decimal;
use crate::energy::{resolve_unit, EnergyUnit};
use crate::error::{bail, Error, Result};
use crate::formats::checks::{optional_text, text, Checks};
use crate::formats::{contexts, parsed};
use crate::i18n::{I18n, Text};
use crate::json::{json, number, number_to_string, text_of, JsonExt, ObjectBuilder, Value};
use crate::model::{push, Issue, Level, Parsed, SessionCryptoResult, SessionVerificationResult};
use crate::time::to_iso_string;
use std::cmp::Ordering;

/// Checks of two meter values.
const CHECKS: usize = 2 * 39;

fn unit_symbol(unit: &str) -> &'static str {
    match resolve_unit(Some(&unit.into()), None) {
        Ok(unit) => unit.as_str(),
        Err(_) if ["W", "WATT"].contains(&unit.to_uppercase().as_str()) => "W",
        Err(_) => "",
    }
}

/// The number user interfaces know a metric prefix by.
fn prefix_code(prefix: &str) -> u8 {
    match prefix.to_lowercase().as_str() {
        "kilo" => 1,
        "mega" => 2,
        "giga" => 3,
        _ => 0,
    }
}

pub(super) fn snapshot_type(code: f64) -> &'static str {
    if code.fract() != 0.0 {
        return "<unknown>";
    }
    match code as i64 {
        0 => "CURRENT",
        1 => "TURN ON",
        2 => "TURN OFF",
        3 => "START",
        4 => "END",
        _ => "<unknown>",
    }
}

/// A register: what it measures, its value and how to display it.
#[derive(Clone, Copy)]
struct Register<'a>(&'a Value);

impl<'a> Register<'a> {
    fn name(self) -> &'a str {
        self.0["measurand"].str_at("name").unwrap_or_default()
    }

    fn measured(self) -> &'a Value {
        &self.0["measuredValue"]
    }

    fn text(self) -> Option<&'a str> {
        self.measured().str_at("value")
    }

    fn number(self) -> f64 {
        self.measured().num_at("value").unwrap_or(f64::NAN)
    }

    fn unit(self) -> &'a str {
        self.measured().str_at("unit").unwrap_or_default()
    }

    fn prefix(self) -> u8 {
        prefix_code(self.0["displayedFormat"].str_at("prefix").unwrap_or_default())
    }

    fn member(self, part: &str, name: &str, is_valid: fn(&Value) -> bool) -> Option<&'a Value> {
        self.0[part].get(name).filter(|value| is_valid(value))
    }

    fn describe(self, name: &str, value: &str) -> Value {
        ObjectBuilder::new()
            .set("name", name)
            .opt("obis", self.member("measurand", "id", Value::is_string).cloned())
            .set("unit", unit_symbol(self.unit()))
            .opt("unitEncoded", self.member("measuredValue", "unitEncoded", Value::is_number).cloned())
            .opt("valueType", self.member("measuredValue", "valueType", Value::is_string).cloned())
            .set("value", value)
            .opt("scale", self.member("measuredValue", "scale", Value::is_number).cloned())
            .set("formatPrefix", self.prefix())
            .opt("formatPrecision", self.member("displayedFormat", "precision", Value::is_number).cloned())
            .build()
    }
}

/// The JSON documents of a BSM-WS36A meter. `record` is what the surrounding
/// container already stated.
pub(crate) fn parse(i18n: &I18n, record: Value, evse_id: &str, controller_software: Option<&str>, signed_meter_values: &[Value]) -> Parsed {
    let failure = |message| SessionCryptoResult::new(SessionVerificationResult::InvalidSessionFormat).with_message(message);
    let [first, _, ..] = signed_meter_values else {
        return Parsed::Failed(failure(i18n.multilanguage("AtLeastTwoSignedMeterValuesRequired")));
    };
    if !first.is_object() {
        return Parsed::Failed(failure(i18n.multilanguage_with("MissingOrInvalidSignedMeterValueP", "1")));
    }
    let mut checks = Checks::new(i18n);
    check_first(&mut checks, first);
    if !checks.errors.is_empty() {
        return Parsed::Failed(checks.failed(CHECKS));
    }
    let mut errors = Vec::new();
    match read_snapshots(i18n, evse_id, controller_software, signed_meter_values)
        .and_then(|snapshots| complete_record(i18n, record, signed_meter_values, snapshots, &mut errors))
    {
        Ok(record) => parsed(i18n, record),
        Err(e) => {
            let message = Text::from_iter([("en".to_string(), format!("Exception occured: {e}").into())]);
            errors.push(Issue::new(message, Level::High));
            let mut result = SessionCryptoResult::new(SessionVerificationResult::InvalidSessionFormat);
            result.errors = errors;
            Parsed::Failed(result)
        }
    }
}

fn check_first(checks: &mut Checks<'_>, value: &Value) {
    checks.fields(value, &[(text, "@context", "MissingOrInvalid_SignedMeterValue_JSONContextP")]);
    if let Some(meter) = checks.object(value, "meterInfo", 5, "MissingOrInvalid_SignedMeterValue_MeterInfoP") {
        checks.fields(meter, &[
            (text, "firmwareVersion", "MissingOrInvalid_SignedMeterValue_MeterInfo_FirmwareVersionP"),
            (text, "publicKey", "MissingOrInvalid_SignedMeterValue_MeterInfo_PublicKeyP"),
            (text, "meterId", "MissingOrInvalid_SignedMeterValue_MeterInfo_MeterIdP"),
            (text, "manufacturer", "MissingOrInvalid_SignedMeterValue_MeterInfo_ManufacturerP"),
            (text, "type", "MissingOrInvalid_SignedMeterValue_MeterInfo_TypeP"),
        ]);
    }
    if let Some(contract) = checks.object(value, "contract", 2, "MissingOrInvalid_SignedMeterValue_ContractP") {
        checks.fields(contract, &[
            (text, "id", "MissingOrInvalid_SignedMeterValue_Contract_IdP"),
            (optional_text, "type", "MissingOrInvalid_SignedMeterValue_Contract_TypeP"),
        ]);
    }
    if let Some(value) = checks.object(value, "value", 8, "MissingOrInvalid_SignedMeterValue_ValueP") {
        if let Some(measurand) = checks.object(value, "measurand", 2, "MissingOrInvalid_SignedMeterValue_MeasurandP") {
            checks.fields(measurand, &[
                (text, "id", "MissingOrInvalid_Measurand_IdentificationP"),
                (text, "name", "MissingOrInvalid_Measurand_NameP"),
            ]);
        }
        checks.object(value, "measuredValue", 4, "MissingOrInvalid_SignedMeterValue_MeasuredValueP");
    }
}

/// The readings of all snapshots, with their contradictions.
fn read_snapshots(i18n: &I18n, evse_id: &str, controller_software: Option<&str>, values: &[Value]) -> Result<Vec<Value>> {
    let mut snapshots: Vec<Value> = Vec::new();
    let (mut previous_software, mut previous_meter) = (None, None::<String>);
    for (index, value) in values.iter().enumerate() {
        let position = index + 1;
        if !value.is_object() {
            bail!("Invalid signed meter value #{position}!");
        }
        let mut checks = Checks::new(i18n);
        checks.number = position;
        checks.require(value.get("@context") == values[0].get("@context"), "Inconsistent_SignedMeterValue_JSONContextP");
        let previous = snapshots.last().zip(values[..index].last());
        if let Some((_, previous)) = previous {
            compare_order(&mut checks, previous, value)?;
        }
        let registers = read_registers(value, position)?;
        let register = |name: &str| registers.iter().rev().copied().find(|register| register.name() == name);
        // A text a snapshot does not repeat is the one of the snapshot before.
        let signed_text = |name: &str| match register(name) {
            Some(register) => register.text().unwrap_or_default().to_string(),
            None => previous.and_then(|(snapshot, _)| snapshot.str_at(name)).unwrap_or_default().to_string(),
        };
        let signed_number = |name: &str| register(name).map_or(f64::NAN, Register::number);

        compare_with_first(&mut checks, &values[0], value, &registers)?;
        let metadata = |prefix: &str| {
            let mut found = registers.iter().filter(|r| r.name().starts_with("Meta")).filter_map(|r| r.text()?.strip_prefix(prefix));
            found.next().filter(|_| found.next().is_none()).map(str::trim)
        };
        checks.require(metadata("evse-id:").is_none_or(|id| id == "unknown" || id == evse_id), "Inconsistent_EVSE_Identification");
        let mut warnings = Vec::new();
        if let Some(software) = metadata("csc-sw-version:") {
            const MESSAGE: &str = "Inconsistent_ChargingStation_FirmwareVersion";
            checks.require(previous_software.is_none_or(|previous| previous == software), MESSAGE);
            if controller_software.is_some_and(|expected| expected != software) {
                warnings.push(Issue::new(i18n.multilanguage(MESSAGE), Level::Medium).to_json());
            }
            previous_software = Some(software);
        }

        let before = |name: &str| previous.and_then(|(snapshot, _)| snapshot.num_at(name));
        let (count, epoch, zone) = (signed_number("RCnt"), signed_number("Epoch"), signed_number("TZO"));
        checks.require(before("RCR").is_none_or(|rcr| signed_number("RCR") >= rcr), "Inconsistent_Measurement_ValueP");
        checks.require(value.num_at("measurementId") == Some(count), "Inconsistent_SignedMeterValue_MeasurementIdP");
        checks.require(before("RCnt").is_none_or(|previous| count == previous + 1.0), "Inconsistent_SignedMeterValue_CounterP");
        checks.require(before("OS").is_none_or(|os| signed_number("OS") > os), "Inconsistent_SignedMeterValue_OperationSecondsCounterP");
        checks.require(before("Epoch").is_none_or(|previous| epoch > previous), "Inconsistent_SignedMeterValue_UNIXEpochP");
        checks.require(value.str_at("time") == Some(&local_time(epoch, zone)), "Inconsistent_SignedMeterValue_TimestampP");
        let meter = register("MA1").map_or(previous_meter.clone(), |register| register.text().map(str::to_string));
        checks.require(previous_meter.is_none() || previous_meter == meter, "Inconsistent_SignedMeterValue_MeterInfo_MeterIdP");
        let unchanged = |name: &str| before(name).is_none_or(|previous| previous == signed_number(name));
        checks.require(unchanged("EpochSetCnt"), "Inconsistent_SignedMeterValue_EpochSet_CounterP");
        checks.require(unchanged("EpochSetOS"), "Inconsistent_SignedMeterValue_EpochSet_OperationSecondsP");

        let stated = Register(&value["value"]);
        let display = &value["value"]["displayedFormat"];
        let mut snapshot = ObjectBuilder::new()
            .set("timestamp", value.str_at("time").unwrap_or_default())
            .set("Typ", number(signed_number("Typ")))
            .set("value", match stated.measured().get("value") {
                Some(value @ (Value::String(_) | Value::Number(_))) => Decimal::from_json(value)?.into(),
                _ => Value::from("NaN"),
            })
            .set("value_displayPrefix", prefix_code(display.str_at("prefix").unwrap_or("kilo")))
            .set("value_displayPrecision", number(display.num_at("precision").unwrap_or(2.0)));
        for name in ["RCR", "TotWhImp", "W"] {
            let Some(register) = register(name) else { continue };
            snapshot = snapshot
                .set(name, number(register.number()))
                .set(&format!("{name}_SF"), register.measured()["scale"].clone())
                .set(&format!("{name}_Unit"), unit_symbol(register.unit()))
                .set(&format!("{name}_Prefix"), register.prefix())
                .set(&format!("{name}_Precision"), number(register.0["displayedFormat"].num_at("precision").unwrap_or(f64::NAN)));
        }
        snapshot = snapshot.set("MA1", meter.as_deref().unwrap_or_default());
        previous_meter = meter;
        for name in ["RCnt", "OS", "Epoch", "TZO", "EpochSetCnt", "EpochSetOS", "DI", "DO"] {
            snapshot = snapshot.set(name, number(signed_number(name)));
        }
        for name in ["Meta1", "Meta2", "Meta3"] {
            snapshot = snapshot.set(name, signed_text(name));
        }
        let errors: Value = checks.errors.iter().map(Issue::to_json).collect();
        snapshots.push(snapshot.set("Evt", number(signed_number("Evt"))).set("errors", errors).set("warnings", warnings).build());
    }
    Ok(snapshots)
}

/// Identifications are `PREFIX-COUNTER`. Counter, time and value have to rise.
fn compare_order(checks: &mut Checks<'_>, previous: &Value, value: &Value) -> Result<()> {
    if let Some(id) = value.str_at("@id") {
        let Some(previous) = previous.str_at("@id") else {
            bail!("Invalid identification of signed meter value #{}!", checks.number - 1);
        };
        let parts = |id: &str| id.split_once('-').filter(|(_, counter)| !counter.contains('-')).map(|(prefix, counter)| {
            let digits = counter.trim_start();
            let end = digits.find(|c: char| !c.is_ascii_digit()).unwrap_or(digits.len());
            (prefix.to_string(), digits[..end].parse::<f64>().unwrap_or(f64::NAN))
        });
        // A counter without digits is not a number and has no order.
        let rises = |a: f64, b: f64| matches!(a.partial_cmp(&b), Some(Ordering::Less) | None);
        let follows = previous.is_empty() || matches!((parts(previous), parts(id)), (Some(a), Some(b)) if a.0 == b.0 && rises(a.1, b.1));
        checks.require(follows, "Inconsistent_SignedMeterValue_MeasurementIdP");
    }
    let time = |value: &Value| value.str_at("time").unwrap_or_default().to_string();
    let previous_time = time(previous);
    checks.require(previous_time.is_empty() || time(value) > previous_time, "Inconsistent_SignedMeterValue_TimestampP");
    let measured = |value: &Value| value["value"]["measuredValue"].num_at("value");
    let falls = measured(value).zip(measured(previous)).is_some_and(|(value, previous)| value < previous);
    checks.require(!falls, "Inconsistent_Measurement_ValueP");
    Ok(())
}

/// The registers of a snapshot. Every number has to be there exactly once,
/// with its unit and within the range the meter signs: a second one or a
/// value that wraps around could show something else than what was signed.
fn read_registers(value: &Value, position: usize) -> Result<Vec<Register<'_>>> {
    let Some(values) = value.arr_at("additionalValues") else {
        bail!("Missing or invalid additional values within signed meter value #{position}!");
    };
    if let Some(index) = values.iter().position(|value| !value["measurand"].is_object()) {
        bail!("Invalid additional value #{} within signed meter value #{position}!", index + 1);
    }
    let registers: Vec<_> = values.iter().map(Register).collect();
    for (name, unit) in NUMBERS {
        let field = format!("BSM field '{name}' in snapshot #{position}");
        let mut matches = registers.iter().filter(|register| register.name() == name);
        let (Some(register), None) = (matches.next(), matches.next()) else { bail!("Expected exactly one {field}!") };
        let text = register.unit().to_uppercase();
        let is_unit = match unit {
            WATT_HOUR => resolve_unit(Some(&register.unit().into()), None) == Ok(EnergyUnit::WattHour),
            WATT => ["WATT", "W"].contains(&text.as_str()),
            7 => ["SECOND", "S"].contains(&text.as_str()),
            6 => ["MIN", "MINUTE"].contains(&text.as_str()),
            _ => ["UNITLESS", ""].contains(&text.as_str()),
        };
        if !is_unit || register.measured().num_at("unitEncoded") != Some(f64::from(unit)) {
            bail!("Invalid unit for {field}!");
        }
        let scaled = matches!(name, "RCR" | "TotWhImp" | "W");
        let valid_scale = match register.measured().get("scale") {
            None => !scaled,
            Some(scale) => scale.as_f64().is_some_and(|scale| {
                scale.fract() == 0.0 && if scaled { (-128.0..=127.0).contains(&scale) } else { scale == 0.0 }
            }),
        };
        if !valid_scale {
            bail!("Invalid scale factor for {field}!");
        }
        let range = if matches!(name, "W" | "TZO") { f64::from(i32::MIN)..=f64::from(i32::MAX) } else { 0.0..=f64::from(u32::MAX) };
        let number = register.number();
        if number.fract() != 0.0 || !range.contains(&number) {
            bail!("Invalid numeric value for {field}!");
        }
    }
    Ok(registers)
}

/// All snapshots state the same meter, contract and unit as the first one, and
/// the same as the signed registers.
fn compare_with_first(checks: &mut Checks<'_>, first: &Value, value: &Value, registers: &[Register<'_>]) -> Result<()> {
    let is_same = |part: &str, name: &str| value[part].get(name) == first[part].get(name).filter(|v| v.is_string());
    let stated = |part: &str| value.get(part).is_some_and(|part| !part.is_null());
    if stated("meterInfo") {
        const METER: &str = "Inconsistent_SignedMeterValue_MeterInfo_MeterIdP";
        checks.require(is_same("meterInfo", "firmwareVersion"), "Inconsistent_SignedMeterValue_MeterInfo_FirmwareVersionP");
        checks.require(is_same("meterInfo", "publicKey"), "Inconsistent_SignedMeterValue_MeterInfo_PublicKeyP");
        checks.require(is_same("meterInfo", "meterId"), METER);
        let signed = registers.iter().find(|register| register.name() == "MA1").and_then(|register| register.measured().get("value"));
        checks.require(value["meterInfo"].get("meterId") == signed, METER);
        checks.require(is_same("meterInfo", "manufacturer"), "Inconsistent_SignedMeterValue_MeterInfo_ManufacturerP");
        checks.require(is_same("meterInfo", "type"), "Inconsistent_SignedMeterValue_MeterInfo_TypeP");
    }
    if stated("contract") {
        const CONTRACT: &str = "Inconsistent_SignedMeterValue_Contract_IdP";
        let mut metadata = registers.iter().filter(|register| register.name().starts_with("Meta")).filter_map(|register| register.text());
        let signed = metadata.find(|text| text.starts_with("contract-id:"));
        checks.require(signed.is_some(), CONTRACT);
        checks.require(is_same("contract", "id"), CONTRACT);
        checks.require(is_same("contract", "type"), "Inconsistent_SignedMeterValue_Contract_TypeP");
        let id = first["contract"].str_at("id").unwrap_or_default();
        let expected = if value["contract"].has("type") {
            format!("contract-id: {}:{id}", first["contract"].str_at("type").unwrap_or("-"))
        } else {
            format!("contract-id: {id}")
        };
        checks.require(signed.is_none_or(|signed| signed == expected), CONTRACT);
    }
    if !stated("value") {
        bail!("Missing value within signed meter value #{}!", checks.number);
    }
    let (shown, reference) = (Register(&value["value"]), Register(&first["value"]));
    let signed = registers.iter().copied().find(|register| register.name() == "RCR").unwrap_or(Register(&Value::Null));
    let agrees = |part: &str, name: &str, is_valid: fn(&Value) -> bool| {
        let shown = shown.0[part].get(name);
        shown == reference.member(part, name, is_valid) && shown == signed.member(part, name, is_valid)
    };
    if value["value"].has("measurand") {
        checks.require(agrees("measurand", "id", Value::is_string), "Inconsistent_Measurand_IdentificationP");
        checks.require(agrees("measurand", "name", Value::is_string), "Inconsistent_Measurand_NameP");
    }
    if value["value"].has("measuredValue") {
        checks.require(shown.measured().get("value") == signed.measured().get("value"), "Inconsistent_SignedMeterValueP");
        checks.require(agrees("measuredValue", "scale", Value::is_number), "Inconsistent_SignedMeterValue_ScaleP");
        let has_unit = shown.measured().get("unit").is_some();
        checks.require(has_unit && agrees("measuredValue", "unit", Value::is_string), "Inconsistent_SignedMeterValue_UnitP");
        checks.require(agrees("measuredValue", "unitEncoded", Value::is_number), "Inconsistent_SignedMeterValue_UnitEncodedP");
        checks.require(agrees("measuredValue", "valueType", Value::is_string), "Inconsistent_SignedMeterValue_TypeP");
    }
    if stated("chargePoint") {
        checks.require(is_same("chargePoint", "softwareVersion"), "Inconsistent_ChargingStation_FirmwareVersion");
    }
    Ok(())
}

/// The local time as the meter writes it, `-00:00` for UTC included.
fn local_time(epoch: f64, zone: f64) -> String {
    let text = to_iso_string((epoch * 1_000.0 + zone * 60_000.0) as i64);
    let sign = if zone > 0.0 { '+' } else { '-' };
    let part = |value: f64| format!("{:0>2}", number_to_string(value));
    format!("{}{sign}{}:{}", text.split('.').next().unwrap_or_default(), part(zone.abs() / 60.0), part(zone.abs() % 60.0))
}

fn complete_record(i18n: &I18n, mut record: Value, values: &[Value], mut snapshots: Vec<Value>, errors: &mut Vec<Issue>) -> Result<Value> {
    let types: Vec<_> = snapshots.iter().map(|snapshot| snapshot_type(snapshot.num_at("Typ").unwrap_or(f64::NAN))).collect();
    let [first_type, between @ .., last_type] = types.as_slice() else { bail!("Missing BSM data sets") };
    let unexpected = |position: usize| Error::new(i18n.localized_with("Inconsistent_EnergyMeterValueP", &position.to_string()));
    if !["START", "TURN ON"].contains(first_type) {
        return Err(unexpected(1));
    }
    for (at, _) in between.iter().enumerate().filter(|(_, kind)| **kind != "CURRENT") {
        let message = i18n.multilanguage_with("Inconsistent_EnergyMeterValueP", &(at + 2).to_string());
        errors.push(Issue::new(message, Level::High));
    }
    if !["END", "TURN OFF"].contains(last_type) {
        return Err(unexpected(types.len()));
    }
    for (snapshot, value) in snapshots.iter_mut().zip(values) {
        let (r, s) = match Signature::from_der(&from_hex_prefix(value.str_at("signature").unwrap_or_default())) {
            Ok(Signature { r, s }) => (r.to_str_radix(16), s.to_str_radix(16)),
            Err(e) => {
                let mut message = i18n.multilanguage_with("MissingOrInvalid_SignedMeterValue_SignatureP", "1");
                for text in message.values_mut() {
                    *text = format!("{}: {e}", text.as_str().unwrap_or_default()).into();
                }
                errors.push(Issue::new(message, Level::High));
                ("-".into(), "-".into())
            }
        };
        snapshot["signatures"] = json!([{ "r": r, "s": s }]);
    }

    let (first, last) = (&values[0], &values[values.len() - 1]);
    let (meter, contract) = (&first["meterInfo"], &first["contract"]);
    let registers = read_registers(last, values.len())?;
    let register = |name: &str| registers.iter().find(|register| register.name() == name).copied().unwrap_or(Register(&Value::Null));
    let id = format!("{}-{}", meter.str_at("meterId").unwrap_or_default(), text_of(snapshots[0].get("Epoch")).unwrap_or_default());
    let (begin, end) = (snapshots[0]["timestamp"].clone(), snapshots[snapshots.len() - 1]["timestamp"].clone());
    let contract = ObjectBuilder::new().set("@id", contract["id"].clone()).opt("@context", contract.str_at("type")).build();
    let evse = record.pointer_mut("/chargingStationOperators/0/chargingStations/0/EVSEs/0");
    let evse_id = evse.as_ref().and_then(|evse| evse.get("@id")).cloned();
    if let Some(meters) = evse.and_then(|evse| evse.get_mut("energyMeters")).and_then(Value::as_array_mut) {
        meters.push(json!({
            "@id": meter["meterId"],
            "model": { "name": meter["type"] },
            "manufacturer": { "name": meter["manufacturer"], "contact": { "web": "https://www.bzr-bauer.de" } },
            "firmware": { "version": meter["firmwareVersion"] },
            "signatureInfos": { "hash": "SHA256", "hashTruncation": 0, "algorithm": "ECC", "curve": "secp256r1", "format": "RS" },
            "signatureFormat": "BSMCrypt01",
            "publicKeys": [{ "algorithm": "secp256r1", "format": "DER", "encoding": "hex", "value": meter["publicKey"] }],
        }));
    }
    record["chargingSessions"] = json!([ObjectBuilder::new()
        .set("@id", id.as_str())
        .set("@context", contexts::BSM)
        .set("begin", begin.clone())
        .set("end", end.clone())
        .opt("EVSEId", evse_id)
        .set("authorizationStart", contract.clone())
        .set("measurements", json!([{
            "energyMeterId": meter["meterId"],
            "phenomena": [
                Register(&first["value"]).describe("Real Energy Imported", "value"),
                register("TotWhImp").describe("Total Watt-hours Imported", "TotWhImp"),
                register("W").describe("Total Real Power", "W"),
            ],
            "values": snapshots,
        }])).build()]);
    record["@id"] = id.into();
    record["begin"] = begin;
    record["end"] = end;
    record["contracts"] = json!([contract]);
    let status = if errors.is_empty() { SessionVerificationResult::Unvalidated } else { SessionVerificationResult::InvalidSessionFormat };
    record["status"] = status.into();
    record["certainty"] = number(1.0 - errors.len() as f64 / CHECKS as f64);
    // The record is still shown, so it has to say why it is not in order.
    for error in errors.iter() {
        push(&mut record, "errors", error.to_json());
    }
    Ok(record)
}
