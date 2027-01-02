/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The formats of charge transparency records.
//!
//! A format has up to two parts: a parser, which turns a document into a
//! record, and a verifier, which checks the signatures of a session. They are
//! independent, because a record in the format of this library names the
//! verifier of every session in its `@context`.

pub(crate) mod alfen;
pub(crate) mod bsm;
pub(crate) mod charge_it;
pub(crate) mod charge_point;
mod checks;
pub(crate) mod edl40;
pub(crate) mod emh;
pub(crate) mod gdf;
#[cfg(test)]
mod file_tests;
#[cfg(test)]
mod golden_tests;
pub(crate) mod mennekes;
#[cfg(test)]
mod mutation_tests;
pub(crate) mod ocmf;
pub(crate) mod ocpi;
pub(crate) mod pcdf;
pub(crate) mod ptb;
pub(crate) mod safe_xml;
mod signed_readings;
#[cfg(test)]
mod tampered_tests;
pub(crate) mod xml_container;

use std::fmt::Display;

use crate::bytes::{sha256, to_hex};
use crate::crypto::{Curve, PublicKey, Signature};
use crate::devices::Devices;
use crate::display::groups;
use crate::error::Result;
use crate::i18n::I18n;
use crate::json::{json, JsonExt, ObjectBuilder, Value};
use crate::verification::DetachedKeys;
use crate::model::{
    CryptoResult, Issue, Level, Parsed, Record, SessionCryptoResult, SessionOrigin, SessionVerificationResult,
    SignatureMaterial, SignedScope, VerificationResult,
};

/// The `@context` of a charging session.
pub mod contexts {
    macro_rules! context {
        ($name:literal) => {
            concat!("https://open.charging.cloud/contexts/SessionSignatureFormats/", $name, "+json")
        };
    }
    pub const ALFEN: &str = context!("AlfenCrypt01");
    pub const BSM: &str = context!("bsm-ws36a-v0");
    pub const CHARGE_POINT: &str = context!("ChargePointCrypt01");
    pub const EDL40: &str = context!("EDL40");
    pub const EDL_XML: &str = context!("EDL-XML");
    pub const EMH: &str = context!("EMHCrypt01");
    pub const GDF: &str = context!("GDFCrypt01");
    pub const MENNEKES: &str = context!("MennekesCrypt01");
    pub const OCMF: &str = context!("OCMFv1.0");
    pub const PCDF: &str = context!("PCDF");
    /// The context of a record.
    pub const RECORD: &str = "https://open.charging.cloud/contexts/CTR+json";
}

impl I18n {
    pub(crate) fn error(&self, code: &str, details: Option<String>) -> Issue {
        Issue::new(self.multilanguage(code), Level::High).with_code(code).with_details(details)
    }

    pub(crate) fn warning(&self, code: &str, level: Level, details: Option<String>) -> Issue {
        Issue::new(self.multilanguage(code), level).with_code(code).with_details(details)
    }

    pub(crate) fn failure(&self, status: SessionVerificationResult, message: &str) -> SessionCryptoResult {
        SessionCryptoResult::new(status).with_message(self.multilanguage(message))
    }

    /// A document that is not, or not correctly, in the format of a parser.
    pub(crate) fn invalid_format(&self, message: &str, reason: impl Display) -> SessionCryptoResult {
        self.failure(SessionVerificationResult::InvalidSessionFormat, message).with_exception(reason)
    }
}

/// Turns the document a parser built into its result.
pub(crate) fn parsed(i18n: &I18n, json: Value) -> Parsed {
    match Record::new(json) {
        Some(record) => Parsed::Record(record),
        None => Parsed::Failed(i18n.failure(SessionVerificationResult::InvalidSessionFormat, "UnknownOrInvalidChargingSessionFormat")),
    }
}

/// What a verifier needs besides the session.
pub(crate) struct Verifier<'a> {
    pub i18n: &'a I18n,
    pub devices: &'a Devices,
    /// The record of the session, as it was before the verification.
    pub record: &'a Value,
    /// Keys that arrived in the same container as the document.
    pub detached: &'a DetachedKeys,
}

/// A reading and where it is.
#[derive(Clone, Copy)]
pub(crate) struct ReadingContext<'a> {
    pub session: &'a Value,
    pub measurement: &'a Value,
    pub reading: &'a Value,
    pub measurement_index: usize,
    pub index: usize,
}

/// The outcome for a reading. The material proves which key was used.
pub(crate) struct Checked {
    pub result: CryptoResult,
    pub material: Option<SignatureMaterial>,
    pub scope: Option<SignedScope>,
}

impl From<CryptoResult> for Checked {
    fn from(result: CryptoResult) -> Self {
        Self { result, material: None, scope: None }
    }
}

impl Checked {
    /// The meter, and the time in Unix milliseconds, that a valid signature covers.
    pub fn signed_by(mut self, meter: Option<&str>, at: Option<i64>) -> Self {
        self.scope = self.material.is_some().then(|| SignedScope { subject: meter.unwrap_or_default().into(), at });
        self
    }
}

impl SignatureMaterial {
    pub(crate) fn new(profile: &str, algorithm: impl Into<String>, public_key: &[u8], message: &[u8]) -> Self {
        Self {
            profile: profile.into(),
            algorithm: algorithm.into(),
            key_id: to_hex(&sha256(public_key)),
            payload_sha256: to_hex(&sha256(message)),
        }
    }
}

/// `ECDSA-secp256r1-SHA256` and the like. The hash follows from the curve.
pub(crate) fn ecdsa_profile(curve: &str) -> String {
    let name = curve.strip_prefix("curve").map_or_else(|| curve.to_string(), |rest| format!("secp{rest}"));
    let hash = match name.as_str() {
        "secp384r1" => "SHA384",
        "secp521r1" => "SHA512",
        _ => "SHA256",
    };
    format!("ECDSA-{name}-{hash}")
}

/// The first status that is not a valid signature decides.
pub(crate) fn combine(current: Option<SessionVerificationResult>, next: SessionVerificationResult) -> Option<SessionVerificationResult> {
    match current {
        None | Some(SessionVerificationResult::ValidSignature) => Some(next),
        current => current,
    }
}

/// Checks every reading and stores its `result`.
pub(crate) fn verify_readings(session: &mut Value, origin: &mut SessionOrigin, verify: impl FnMut(ReadingContext<'_>) -> Checked) {
    verify_series(session, origin, |_| true, verify);
}

/// The same for formats with a start and a stop reading. A series with less
/// than two readings proves no energy, so its readings get no result.
pub(crate) fn verify_complete_series(session: &mut Value, origin: &mut SessionOrigin, verify: impl FnMut(ReadingContext<'_>) -> Checked) {
    verify_series(session, origin, |measurement| measurement.items("values").len() >= 2, verify);
}

/// As [`verify_readings`], but only for the series that are `relevant`.
pub(crate) fn verify_series(session: &mut Value, origin: &mut SessionOrigin, relevant: impl Fn(&Value) -> bool,
                            mut verify: impl FnMut(ReadingContext<'_>) -> Checked) {
    let mut results = Vec::new();
    for (measurement_index, measurement) in session.items("measurements").enumerate().filter(|(_, m)| relevant(m)) {
        for (index, reading) in measurement.items("values").enumerate().filter(|(_, r)| r.is_object()) {
            let checked = verify(ReadingContext { session, measurement, reading, measurement_index, index });
            results.push((measurement_index, index, checked));
        }
    }
    for (measurement, index, checked) in results {
        session["measurements"][measurement]["values"][index]["result"] = checked.result.to_json();
        if let Some(material) = checked.material {
            origin.reading_signatures.insert((measurement, index), material);
        }
        if let Some(scope) = checked.scope {
            origin.reading_scopes.insert((measurement, index), scope);
        }
    }
}

pub(crate) fn reading_status(reading: &Value) -> Option<VerificationResult> {
    reading.get("result")?.str_at("status")?.parse().ok()
}

/// Every series needs two readings, and all of them a valid signature.
/// `None` when the session has no series.
pub(crate) fn all_readings_valid(session: &Value) -> Option<SessionVerificationResult> {
    session.items("measurements").fold(None, |status, measurement| {
        let readings = measurement.items("values");
        combine(status, if readings.len() < 2 {
            SessionVerificationResult::AtLeastTwoMeasurementsRequired
        } else if readings.clone().all(|reading| reading_status(reading) == Some(VerificationResult::ValidSignature)) {
            SessionVerificationResult::ValidSignature
        } else {
            SessionVerificationResult::InvalidSignature
        })
    })
}

/// An ECDSA signature of a meter whose key the record states.
pub(crate) struct MeterSignature<'a> {
    pub curve: Curve,
    pub profile: &'static str,
    /// The signed bytes.
    pub message: &'a [u8],
    /// Their hash, truncated the way the meter does it.
    pub hash: Vec<u8>,
}

impl Verifier<'_> {
    /// Verifies the first signature `{ r, s }` of a reading with the first key
    /// of its meter, and adds the compared values to `result`.
    pub fn check_meter_signature(&self, context: ReadingContext<'_>, mut result: CryptoResult, signed: MeterSignature<'_>) -> Checked {
        let fail = |mut result: CryptoResult, status, code: &str, details: Option<String>| -> Checked {
            result.status = status;
            result.errors.push(self.i18n.error(code, details));
            result.into()
        };
        let Some(signature) = context.reading.items("signatures").next().filter(|s| !s.is_null()) else {
            return fail(result, VerificationResult::InvalidSignature, "Verification_SignatureMissing", None);
        };
        let info = context.measurement.get("signatureInfos");
        let info = |key: &str| info.and_then(|i| i.get(key)).cloned();
        result.details.insert("signature".into(), ObjectBuilder::new()
            .opt("algorithm", info("algorithm")).opt("format", info("format"))
            .opt("r", signature.get("r").cloned()).opt("s", signature.get("s").cloned()).build());
        result.details.insert("sha256value".into(), to_hex(&signed.hash).into());
        let Some(meter) = self.devices.meter(context.measurement.str_at("energyMeterId").unwrap_or_default()) else {
            result.status = VerificationResult::EnergyMeterNotFound;
            return result.into();
        };
        let Some(key) = meter.items("publicKeys").next() else {
            result.status = VerificationResult::PublicKeyNotFound;
            return result.into();
        };
        let hex = key.str_at("value").unwrap_or_default().to_lowercase();
        result.details.insert("publicKey".into(), hex.clone().into());
        for (from, to) in [("format", "publicKeyFormat"), ("signatures", "publicKeySignatures")] {
            if let Some(value) = key.get(from) {
                result.details.insert(to.into(), value.clone());
            }
        }
        match verify_ecdsa(PublicKey::from_hex(signed.curve, &hex), signature, &signed.hash) {
            Err(rejection) => rejection.of(self.i18n, result),
            Ok(_) => {
                result.status = VerificationResult::ValidSignature;
                let material = SignatureMaterial::new(signed.profile, ecdsa_profile(signed.curve.as_str()),
                                                      &crate::bytes::from_hex(&hex).unwrap_or_default(), signed.message);
                Checked { result, material: Some(material), scope: None }
            }
        }
    }
}

/// Why a reading is not valid.
pub(crate) struct Rejection {
    pub status: VerificationResult,
    pub code: &'static str,
    pub details: Option<String>,
}

impl Rejection {
    pub fn new(status: VerificationResult, code: &'static str, details: Option<String>) -> Self {
        Self { status, code, details }
    }

    /// Completes the result of the reading.
    pub fn of(self, i18n: &I18n, mut result: CryptoResult) -> Checked {
        result.status = self.status;
        result.errors.push(i18n.error(self.code, self.details));
        result.into()
    }
}

/// Verifies the signature of a hash and returns the key. A wrong key, a
/// damaged signature and changed data are different findings for a user.
pub(crate) fn verify_ecdsa(public_key: Result<PublicKey>, signature: &Value, hash: &[u8]) -> std::result::Result<PublicKey, Rejection> {
    let invalid_key = |code, reason: crate::Error| Rejection::new(VerificationResult::InvalidPublicKey, code, Some(reason.to_string()));
    let public_key = public_key.map_err(|e| invalid_key("Verification_PublicKeyDecodingFailed", e))?;
    let curve = public_key.curve();
    // Only the keys of secp192r1 meters are decoded without looking at the curve.
    let code = if curve == Curve::Secp192r1 { "Verification_PublicKeyNotOnCurve" } else { "Verification_PublicKeyDecodingFailed" };
    let public_key = public_key.validated().map_err(|e| invalid_key(code, e))?;
    let invalid = |code, details| Rejection::new(VerificationResult::InvalidSignature, code, details);
    let signature = Signature::from_json(curve, signature).map_err(|e| invalid("Verification_SignatureMalformed", Some(e.to_string())))?;
    if [&signature.r, &signature.s].iter().any(|part| part.bits() > 8 * curve.order_size() as u64) {
        return Err(invalid("Verification_SignatureMalformed", Some("Integer does not fit the selected curve.".into())));
    }
    if public_key.verify(hash, &signature) { Ok(public_key) } else { Err(invalid("Verification_SignatureMismatch", None)) }
}

/// Builds the description of how a reading was verified, in the JSON shape
/// all user interfaces of Chargy display.
pub(crate) struct Details<'a> {
    pub i18n: &'a I18n,
    pub language: &'a str,
}

impl Details<'_> {
    pub fn intro(&self, method: &str, algorithm: &str) -> Value {
        json!({
            "methodName": method,
            "cryptoAlgorithm": algorithm,
            "template": self.i18n.localized("The following data of the charging session is relevant for metrological and legal metrological purposes and therefore part of the digital signature"),
        })
    }

    /// A signed field: its name, its value and its bytes in the signed data.
    pub fn field(&self, label: &str, value: impl Display, hex: Option<&Value>) -> Value {
        json!({ "label": label, "value": value.to_string(), "hexSlice": hex.and_then(Value::as_str).unwrap_or_default() })
    }

    pub fn localized_field(&self, label: &str, value: impl Display, hex: Option<&Value>) -> Value {
        self.field(&self.i18n.localized(label), value, hex)
    }

    pub fn status_field(&self, label: &str, headline: impl Display, items: Vec<String>, hex: Option<&Value>) -> Value {
        let mut field = self.field(label, headline, hex);
        field["statusItems"] = items.into();
        field
    }

    pub fn lines_field(&self, label: &str, lines: Vec<String>, hex: Option<&Value>) -> Value {
        json!({ "label": label, "lines": lines, "hexSlice": hex.and_then(Value::as_str).unwrap_or_default() })
    }

    pub fn badge(&self, valid: bool, text: &str) -> Value {
        json!({ "valid": valid, "text": text })
    }

    /// The outcome of a reading as most formats show it.
    pub fn status_badge(&self, status: Option<VerificationResult>) -> Value {
        match status {
            Some(VerificationResult::UnknownCtrFormat) => self.badge(false, "Unbekanntes Transparenzdatenformat"),
            Some(VerificationResult::EnergyMeterNotFound) => self.badge(false, "Ungültiger Energiezähler"),
            Some(VerificationResult::PublicKeyNotFound | VerificationResult::InvalidPublicKey) => self.badge(false, "Ungültiger Public Key"),
            Some(VerificationResult::ValidSignature) => self.badge(true, "Gültige Signatur"),
            _ => self.badge(false, "Ungültige Signatur"),
        }
    }

    pub fn timestamp(&self, timestamp: Option<&str>) -> String {
        crate::display::utc_to_human(timestamp.unwrap_or_default(), self.language)
    }

    /// `Public Key (DER, hex)`
    pub fn public_key(&self, result: &Value) -> Option<Value> {
        let key = result.str_at("publicKey").filter(|key| !key.is_empty())?;
        let format = result.str_at("publicKeyFormat").filter(|f| !f.is_empty()).map(|f| format!("{f}, ")).unwrap_or_default();
        Some(json!({ "header": format!("Public Key ({format}hex)"), "kind": "leadingFour", "value": key, "fallback": "" }))
    }

    pub fn signature_rs(&self, result: &Value) -> Option<Value> {
        let signature = result.get("signature").filter(|s| s.is_object())?;
        let header = format!("Erwartete Signatur ({}, hex)", signature.str_at("format").unwrap_or_default());
        let text = |key: &str| signature.str_at(key).filter(|t| !t.is_empty()).map(|t| groups(&t.to_lowercase()));
        Some(match (text("r"), text("s")) {
            (Some(r), Some(s)) => json!({ "header": header, "kind": "rs", "r": r, "s": s }),
            _ => json!({ "header": header, "kind": "plain", "value": text("value").unwrap_or_default() }),
        })
    }
}

/// Removes members that are `null`, so that absent parts are really absent.
pub(crate) fn without_nulls(mut value: Value) -> Value {
    if let Some(members) = value.as_object_mut() {
        members.retain(|_, member| !member.is_null());
    }
    value
}

/// Checks the signatures of a session with the verifier its context names.
pub(crate) fn verify_session(verifier: &Verifier<'_>, session: &mut Value, origin: &mut SessionOrigin) -> SessionCryptoResult {
    let context = session.str_at("@context").unwrap_or_default().to_string();
    let (module, verify): (_, fn(&Verifier<'_>, &mut Value, &mut SessionOrigin) -> SessionCryptoResult) = match context.as_str() {
        contexts::ALFEN => ("alfen", alfen::verify),
        contexts::BSM => ("bsm", bsm::verify),
        contexts::CHARGE_POINT => ("charge_point", charge_point::verify),
        contexts::EDL40 => ("edl40", edl40::verify),
        contexts::EMH | contexts::EDL_XML => ("emh", emh::verify),
        contexts::GDF => ("gdf", gdf::verify),
        contexts::MENNEKES => ("mennekes", mennekes::verify),
        contexts::OCMF => ("ocmf", ocmf::verify),
        contexts::PCDF => ("pcdf", pcdf::verify),
        _ => return verifier.i18n.failure(SessionVerificationResult::UnknownSessionFormat, "UnknownOrInvalidChargingSessionFormat"),
    };
    origin.track(module);
    verify(verifier, session, origin)
}

/// How a reading of a verified session was checked.
pub(crate) fn reading_details(details: &Details<'_>, context: ReadingContext<'_>) -> Result<Value> {
    let build: fn(&Details<'_>, ReadingContext<'_>) -> Result<Value> = match context.session.str_at("@context").unwrap_or_default() {
        contexts::ALFEN => alfen::details,
        contexts::BSM => bsm::details,
        contexts::CHARGE_POINT => charge_point::details,
        contexts::EDL40 => edl40::details,
        contexts::EMH | contexts::EDL_XML => emh::details,
        contexts::GDF => gdf::details,
        contexts::MENNEKES => mennekes::details,
        contexts::OCMF => ocmf::details,
        contexts::PCDF => pcdf::details,
        _ => return Err(crate::Error::new("Invalid measurement!")),
    };
    build(details, context).map(without_nulls)
}

#[cfg(test)]
pub(crate) mod testing {
    use super::*;
    use crate::{Chargy, InputFile, Outcome};

    pub fn verify(text: &str) -> Outcome {
        Chargy::new(["en"]).verify(&[InputFile::new("test", text)])
    }

    pub fn record(text: &str) -> Record {
        match verify(text) {
            Outcome::Record(record) => record,
            other => panic!("{other:?}"),
        }
    }

    /// The status and the English reason of a file that is no record.
    pub fn failure(text: &str) -> (SessionVerificationResult, String) {
        match verify(text) {
            Outcome::Failed(result) => {
                (result.status, result.message.and_then(|m| Some(m.get("en")?.as_str()?.to_string())).unwrap_or_default())
            }
            other => panic!("{other:?}"),
        }
    }

    pub fn session(record: &Record) -> &Value {
        &record.json["chargingSessions"][0]
    }

    pub fn session_status(record: &Record) -> &str {
        session(record)["verificationResult"]["status"].as_str().unwrap_or_default()
    }

    /// The status of every reading of the first series.
    pub fn statuses(record: &Record) -> Vec<VerificationResult> {
        session(record)["measurements"][0].items("values").filter_map(reading_status).collect()
    }
}

#[cfg(test)]
mod scope_tests {
    use crate::time::parse_date;
    use crate::{Chargy, InputFile, Outcome};

    #[test]
    fn signatures_tell_which_meter_they_belong_to() {
        let signs_time = [
            (&include_bytes!("../../tests/fixtures/chargeIT/bsm/bsm-ws36a-good.json")[..], true),
            (include_bytes!("../../tests/fixtures/edl40/isa-edl-40p-ok.xml"), false),
            (include_bytes!("../../tests/fixtures/Mennekes/test1.xml"), false),
            (include_bytes!("../../tests/fixtures/pcdf/pcdf-valid-session-01.pcdf"), false),
        ];
        for (data, signs_time) in signs_time {
            let Outcome::Record(record) = Chargy::new(["en"]).verify(&[InputFile::new("file", data)]) else { panic!("no record") };
            let session = record.sessions().next().unwrap();
            assert!(!session.origin.reading_scopes.is_empty());
            for ((series, reading), scope) in &session.origin.reading_scopes {
                let series = &session.json["measurements"][series];
                assert_eq!(series["energyMeterId"], scope.subject.as_str());
                let time = parse_date(series["values"][reading]["timestamp"].as_str().unwrap());
                assert_eq!(scope.at, time.filter(|_| signs_time));
            }
        }
    }
}

#[cfg(test)]
mod status_tests {
    use super::*;
    use SessionVerificationResult::{AtLeastTwoMeasurementsRequired, InvalidSignature, ValidSignature};

    /// The status of a session with these series, given as the statuses of their readings.
    fn status(series: &[&[&str]]) -> Option<SessionVerificationResult> {
        let series = series.iter().map(|readings| {
            json!({ "values": readings.iter().map(|status| json!({ "result": { "status": status } })).collect::<Vec<_>>() })
        });
        all_readings_valid(&json!({ "measurements": series.collect::<Vec<_>>() }))
    }

    #[test]
    fn no_later_series_hides_a_failure() {
        const VALID: &[&str] = &["ValidSignature", "ValidSignature"];
        const INVALID: &[&str] = &["ValidSignature", "InvalidSignature"];
        const SHORT: &[&str] = &["ValidSignature"];
        for (series, expected) in [
            (&[][..], None),
            (&[VALID, VALID], Some(ValidSignature)),
            (&[INVALID, VALID], Some(InvalidSignature)),
            (&[VALID, INVALID], Some(InvalidSignature)),
            (&[SHORT, VALID], Some(AtLeastTwoMeasurementsRequired)),
            (&[VALID, SHORT], Some(AtLeastTwoMeasurementsRequired)),
            (&[&[], VALID], Some(AtLeastTwoMeasurementsRequired)),
            (&[SHORT, INVALID, VALID], Some(AtLeastTwoMeasurementsRequired)),
        ] {
            assert_eq!(status(series), expected, "{series:?}");
        }
        assert_eq!(all_readings_valid(&json!({ "measurements": [{ "values": [{}, {}] }] })), Some(InvalidSignature));
    }
}
