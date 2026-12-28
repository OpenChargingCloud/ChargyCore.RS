/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Verifies all sessions of a record.

use std::sync::Arc;

use crate::devices::Devices;
use crate::energy::{assess_import, delta_energy, direction, EnergyIssue};
use crate::error::{bail, Error, Result};
use crate::formats::{self, Verifier};
use crate::json::{json, JsonExt, Value};
use crate::model::{Issue, Level, Record, SessionCryptoResult, SessionOrigin, SessionVerificationResult, TotalEnergyPlausibility};
use crate::obis::EnergyDirection;
use crate::session_checks::{dimensions, outdated_algorithms, unfinished_transaction};
use crate::meter_keys::{self, MeterKeyPolicy};
use crate::{dcc, ev, Chargy};

/// Public keys from other files of the same import.
#[derive(Debug, Clone, Default)]
pub(crate) struct DetachedKeys {
    pub keys: Vec<Value>,
    /// Several different keys could belong to the document.
    pub ambiguous: bool,
}

/// Every series must be a list of readings, or nothing can be verified.
fn check_structure(record: &Value) -> Result<()> {
    for session in record.items("chargingSessions") {
        ev::check_structure(session)?;
        match session.get("measurements") {
            None | Some(Value::Null) => {}
            Some(Value::Array(series)) => {
                if let Some(broken) = series.iter().find(|m| m.arr_at("values").is_none_or(|values| values.iter().any(|v| !v.is_object()))) {
                    bail!("measurement '{}' has no list of values", broken.str_at("name").unwrap_or_default());
                }
            }
            Some(_) => bail!("chargingSession.measurements is not iterable"),
        }
    }
    Ok(())
}

/// What the application trusts besides the record. `None` leaves the question open.
#[derive(Clone, Copy, Default)]
pub(crate) struct Trust<'a> {
    pub certificates: Option<&'a dcc::TrustPolicy>,
    pub meter_keys: Option<&'a MeterKeyPolicy>,
}

pub(crate) fn verify(chargy: &Chargy, original: &Record, detached: &DetachedKeys,
                     trust: Trust<'_>) -> std::result::Result<Record, SessionCryptoResult> {
    try_verify(chargy, original, detached, trust).map_err(|e: Error| {
        chargy.i18n().failure(SessionVerificationResult::InvalidSessionFormat, &format!("Exception occured: {e}"))
    })
}

fn try_verify(chargy: &Chargy, original: &Record, detached: &DetachedKeys, trust: Trust<'_>) -> Result<Record> {
    let i18n = chargy.i18n();
    check_structure(&original.json)?;
    let mut record = original.verification_copy()?;
    let devices = Devices::index(&mut record.json);
    for id in devices.conflicting_meter_ids() {
        let text = format!("Conflicting public keys for energy meter '{id}' within the same charge transparency record!");
        record.push_issue("errors", Issue::new(i18n.multilanguage(&text), Level::High).to_json());
    }
    // Verifiers look at the record while they change the session.
    let context = Arc::new(record.json.clone());
    let verifier = Verifier { i18n, devices: &devices, record: &context, detached_keys: &detached.keys };
    for index in 0..record.origins.len() {
        let mut session = record.json["chargingSessions"][index].take();
        let origin = &mut record.origins[index];
        let implausible = verify_session(chargy, &verifier, &mut session, origin, detached.ambiguous, trust);
        record.json["chargingSessions"][index] = session;
        if implausible {
            let level = chargy.validation_rules().total_energy_level();
            record.push_issue("warnings", Issue::new(i18n.multilanguage("InplausibleTotalEnergyMeasurementWarning"), level).to_json());
        }
    }
    record.devices = devices;
    Ok(record)
}

/// Returns whether the energy of the session is implausible.
fn verify_session(chargy: &Chargy, verifier: &Verifier<'_>, session: &mut Value, origin: &mut SessionOrigin,
                  ambiguous_keys: bool, trust: Trust<'_>) -> bool {
    let i18n = chargy.i18n();
    origin.verified_by.clear();
    origin.signature = None;
    origin.reading_signatures.clear();
    origin.reading_scopes.clear();
    origin.receipt_scopes.clear();
    origin.checkpoints.clear();
    // Not every verifier states a result for the whole series, and the one the
    // record brought along is not its own.
    for measurement in session.get_mut("measurements").and_then(Value::as_array_mut).into_iter().flatten().filter_map(Value::as_object_mut) {
        measurement.shift_remove("verificationResult");
    }
    let mut station = formats::verify_session(verifier, session, origin);
    if ambiguous_keys {
        station.errors.push(Issue::new(i18n.multilanguage("Conflicting detached public keys"), Level::High).with_code("AMBIGUOUS_EXTERNAL_KEY"));
    }
    let outdated = outdated_algorithms(session, origin);
    if !outdated.is_empty() {
        station.warnings.push(i18n.warning("Verification_OutdatedCryptography", Level::Medium, Some(outdated.join(", "))));
    }
    if let Some(part) = unfinished_transaction(session) {
        station.warnings.push(i18n.warning("Verification_TransactionNotCompleted", Level::Medium, Some(part.into())));
    }
    let mut issues = Vec::new();
    let energy = if station.status == SessionVerificationResult::ValidSignature {
        assess_total_energy(chargy, session, &mut issues)
    } else {
        TotalEnergyPlausibility::NotEvaluated
    };
    let implausible = energy == TotalEnergyPlausibility::Implausible;
    let verifier_status = station.status;
    if implausible {
        station.status = SessionVerificationResult::InplausibleMeasurement;
    }
    let mut result = station.to_json();
    if !issues.is_empty() {
        result["energyIssues"] = issues.into_iter().map(Value::from).collect();
    }
    result["totalEnergyPlausibility"] = energy.into();
    session["verificationResult"] = result;

    let energy_balance = chargy.validation_rules().energy_balance();
    let certificates = trust.certificates.and_then(|trust| {
        origin.track("dcc");
        dcc::verify_session(session, verifier.record, trust, energy_balance)
    });
    origin.track("ev");
    let document = origin.document.clone();
    let ev_result = ev::verify_session(session, document.as_deref().unwrap_or(verifier.record), origin, &ev::Options {
        public_keys: chargy.ev_public_keys(), energy_balance, certificates,
    });
    session["verificationResult"]["dimensions"] =
        dimensions(session, verifier_status, energy, &verifier.devices.conflicts(), ev_result.as_ref());
    if let Some(policy) = trust.meter_keys {
        origin.track("meter-keys");
        meter_keys::judge(i18n, session, &origin.proofs, policy);
    }
    if let Some(members) = session.as_object_mut() {
        members.remove("evVerificationResult");
        if let Some(result) = ev_result {
            members.insert("evVerificationResult".into(), result);
        }
    }
    remove_stored_results(session);
    implausible
}

/// Results a document brought along are not results of this verification.
fn remove_stored_results(session: &mut Value) {
    let mut each = |list: &str, member: Option<&str>, reading_result: bool| {
        for entry in session.get_mut(list).and_then(Value::as_array_mut).into_iter().flatten() {
            if let (Some(member), Some(members)) = (member, entry.as_object_mut()) {
                members.remove(member);
            }
            if reading_result {
                for reading in entry.get_mut("values").and_then(Value::as_array_mut).into_iter().flatten().filter_map(Value::as_object_mut) {
                    reading.remove("result");
                }
            }
        }
    };
    each("evMeasurements", Some("verificationResult"), true);
    each("clockComparisons", None, true);
    each("evConfirmations", Some("verificationResult"), false);
}

fn assess_total_energy(chargy: &Chargy, session: &Value, issues: &mut Vec<EnergyIssue>) -> TotalEnergyPlausibility {
    let mut add = |issue| if !issues.contains(&issue) { issues.push(issue) };
    let (mut evaluated, mut incomplete) = (false, false);
    for measurement in session.items("measurements").filter(|m| direction(m) == Some(EnergyDirection::Charge)) {
        match delta_energy(session, measurement) {
            Err(issue) => {
                add(issue);
                incomplete = true;
            }
            // A meter that counts backwards is implausible under any rule.
            Ok(joules) => match assess_import(&joules, chargy.validation_rules().total_energy_rule()).result {
                TotalEnergyPlausibility::Implausible => return TotalEnergyPlausibility::Implausible,
                TotalEnergyPlausibility::Plausible => evaluated = true,
                TotalEnergyPlausibility::NotEvaluated => {
                    add(EnergyIssue::RuleUnavailable);
                    evaluated = true;
                    incomplete = true;
                }
            },
        }
    }
    if evaluated && !incomplete { TotalEnergyPlausibility::Plausible } else { TotalEnergyPlausibility::NotEvaluated }
}

/// The limits a session is compared with.
#[derive(Debug, Clone, PartialEq)]
pub struct ValidationRules(Value);

impl Default for ValidationRules {
    fn default() -> Self {
        Self(serde_json::from_str(include_str!("../data/validation-rules.json")).expect("data/validation-rules.json is JSON"))
    }
}

impl ValidationRules {
    /// Rules in the format of `data/validation-rules.json`.
    pub fn new(rules: Value) -> Self {
        Self(rules)
    }
    pub fn none() -> Self {
        Self(json!({}))
    }
    pub fn as_json(&self) -> &Value {
        &self.0
    }
    fn session(&self, key: &str) -> Option<&Value> {
        self.0.get("chargingSession")?.get(key)
    }
    pub fn total_energy_rule(&self) -> Option<&Value> {
        self.session("totalEnergy")?.get("rule")
    }
    pub fn total_energy_level(&self) -> Level {
        self.session("totalEnergy").and_then(|e| e.str_at("level")).and_then(|l| l.parse().ok()).unwrap_or(Level::Low)
    }
    /// How the energies of station and vehicle are compared.
    pub fn energy_balance(&self) -> Option<&Value> {
        self.session("energyBalance")
    }
}
