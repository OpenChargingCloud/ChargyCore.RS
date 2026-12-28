/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! What the members of a report must have in common. Whoever changes one of
//! them has to change others as well, and all that can be calculated from the
//! report itself is calculated again.

use std::collections::{HashMap, HashSet};

use super::{schema, COSTS};
use crate::bytes::{sha256, to_hex};
use crate::error::{bail, ensure, Result};
use crate::ev::quantities::{coverage_factor, joules, joules_text, joules_uncertainty};
use crate::ev::uncertainty::{energy_balance, BalancePolicy, EnergyTerm};
use crate::formats::contexts;
use crate::json::{canonical, compare_utf16, JsonExt, Value};
use crate::meter_keys::{association_failure, Association, MeterKeyEvidence, MeterKeyTrustStatus};
use crate::session_checks::ReadingOutcome;
use crate::time::{parse_date, to_iso_string};

const DIRECTIONS: [&str; 2] = ["charge", "discharge"];

pub(super) fn check(report: &Value) -> Result<()> {
    ensure!(schema::conforms(report), "Invalid Chargy verification report");
    let created_at = report.str_at("createdAt");
    ensure!(created_at.is_none_or(|text| parse_date(text).map(to_iso_string).as_deref() == Some(text)), "Invalid report timestamp");
    ensure!(report.str_at("importStatus") == Some("record") || report.items("sessions").len() == 0,
            "Unexpected sessions without a record");
    let policy = &report["policy"];
    ensure!(report.str_at("policySha256") == Some(&hash(policy)), "Verification policy digest mismatch");
    if let Some(components) = report["software"].get("components") {
        check_components(components, report.items("sessions").len())?;
    }
    if let Some(trust) = policy.get("trust") {
        let judges_keys = trust.has("association");
        let consistent = judges_keys == policy.has("meterKeyTrustSha256") && judges_keys == trust.has("evaluatedAt")
            && trust.items("anchors").all(|anchor| match anchor.str_at("kind") {
                Some("ev-key") => policy.has("evPublicKeysSha256"),
                Some("dcc-key") => true,
                _ => judges_keys,
            });
        ensure!(consistent, "Inconsistent trust profile");
    }
    let detailed = schema::version(report).is_some_and(|version| version >= 6);
    let balance_policy = policy.get("energyBalance").map(BalancePolicy::from_json);
    report.items("sessions").try_for_each(|session| check_session(session, balance_policy.as_ref(), detailed))
}

fn hash(value: &Value) -> String {
    to_hex(&sha256(canonical(value).as_bytes()))
}

fn check_session(session: &Value, policy: Option<&BalancePolicy>, detailed: bool) -> Result<()> {
    let dimensions = &session["dimensions"];
    check_costs(session)?;
    if let (Some(balances), Some(policy)) = (session.get("energyBalances"), policy) {
        for direction in DIRECTIONS {
            let balance = balances.get(direction).filter(|balance| !balance.is_null());
            let reconciled = dimensions["evReconciliation"].str_at(direction) != Some("not-evaluated");
            ensure!(balance.is_some() == reconciled, "Missing or unexpected energy balance");
            if let Some(balance) = balance {
                check_balance(balance, direction == "charge", policy)?;
            }
        }
    }
    if let Some(certificates) = session.get("dccVerification") {
        check_certificates(certificates, policy, detailed)?;
    }
    if let Some(evidence) = dimensions.get("keyEvidence") {
        check_key_evidence(session, &MeterKeyEvidence::from_json(evidence)?)?;
    }
    let mut actual = HashMap::new();
    for reading in readings(session) {
        let status = reading.str_at("status").and_then(|status| status.parse().ok());
        *actual.entry(ReadingOutcome::of(status)).or_insert(0.0) += 1.0;
        ensure!(!reading.has("ocmf") || is_ocmf(session) && reading.str_at("status") == Some("ValidSignature"), "Unexpected OCMF evidence");
    }
    let counts = &dimensions["readings"];
    let same = [("valid", ReadingOutcome::Valid), ("invalid", ReadingOutcome::Invalid), ("notEvaluated", ReadingOutcome::NotEvaluated)]
        .iter().all(|(name, outcome)| counts.num_at(name) == Some(actual.get(outcome).copied().unwrap_or_default()));
    ensure!(same, "Inconsistent report reading counts");
    Ok(())
}

fn readings(session: &Value) -> impl Iterator<Item = &Value> {
    session.items("measurements").flat_map(|series| series.items("readings"))
}

fn is_ocmf(session: &Value) -> bool {
    session.str_at("context") == Some(contexts::OCMF)
}

/// All billing data of a session comes from the same file, in a fixed order.
fn check_costs(session: &Value) -> Result<()> {
    let mut fields = COSTS.iter();
    let source = session.items("costEvidence").next().and_then(|cost| cost.str_at("sourceSha256"));
    let consistent = session.items("costEvidence")
        .all(|cost| fields.any(|field| cost.str_at("field") == Some(field)) && cost.str_at("sourceSha256") == source);
    ensure!(consistent, "Inconsistent billing evidence");
    Ok(())
}

fn check_components(components: &Value, sessions: usize) -> Result<()> {
    let sorted = |texts: Vec<&str>| texts.windows(2).all(|pair| compare_utf16(pair[0], pair[1]).is_lt());
    let member = |list: &str, name: &str| components.items(list).filter_map(|item| item.str_at(name)).collect::<Vec<_>>();
    let by_session: Vec<Vec<&str>> = components.items("bySession")
        .map(|paths| paths.as_array().into_iter().flatten().filter_map(Value::as_str).collect()).collect();
    let used: HashSet<&str> = by_session.iter().flatten().copied().collect();
    let modules = member("modules", "path");
    ensure!(by_session.len() == sessions && by_session.iter().all(|paths| !paths.is_empty() && sorted(paths.clone()))
            && used.len() == modules.len() && modules.iter().all(|path| used.contains(path)), "Inconsistent session component references");
    let mut inventory = components.clone();
    if let Some(inventory) = inventory.as_object_mut() {
        inventory.shift_remove("sha256");
    }
    let dependencies = member("dependencies", "purl");
    ensure!((sessions > 0) != modules.is_empty() && sorted(modules) && !dependencies.is_empty() && sorted(dependencies)
            && components.str_at("sha256") == Some(&hash(&inventory)), "Invalid component inventory");
    Ok(())
}

fn terms(budget: &Value) -> Vec<EnergyTerm> {
    let text = |term: &Value, name: &str| term.str_at(name).unwrap_or_default().to_string();
    budget.items("terms").map(|term| EnergyTerm {
        id: text(term, "id"),
        negative: term.str_at("sign") == Some("-"),
        energy: text(term, "energy"),
        uncertainty: term.str_at("uncertainty").map(Into::into),
        coverage_factor: text(term, "coverageFactor"),
        source: term.str_at("source").map(Into::into),
    }).collect()
}

/// Calculates a budget again from its terms.
fn is_correct(budget: &Value, terms: Vec<EnergyTerm>, policy: &BalancePolicy) -> bool {
    canonical(&energy_balance(terms, policy).to_json()) == canonical(budget)
}

/// The signs follow from the direction, and every value from its source text.
fn check_balance(balance: &Value, charge: bool, policy: &BalancePolicy) -> Result<()> {
    let budget = &balance["budget"];
    let terms = terms(budget);
    if !terms.is_empty() {
        let mut expected = vec![("station.begin", charge), ("station.end", !charge), ("vehicle.begin", !charge), ("vehicle.end", charge)];
        if terms.iter().any(|term| term.id == "alignment") {
            expected.push(("alignment", false));
        }
        let time = |name: &str| balance["interval"].str_at(name).and_then(parse_date);
        // A vehicle that is measured at its battery needs the loss of its
        // charger, which is only an estimate. It never has a budget.
        ensure!(!balance.has("auxiliaryMeterId") && time("begin").zip(time("end")).is_some_and(|(begin, end)| begin < end)
                && expected.len() == terms.len(), "Invalid balance interval or register count");
        for (term, (id, negative)) in terms.iter().zip(expected) {
            ensure!(term.id == id && term.negative == negative, "Invalid balance term");
            let plain = term.coverage_factor == "1" && term.source.is_none();
            let valid = if id == "alignment" {
                plain && term.energy == "0 J" && term.uncertainty == policy.alignment_uncertainty
            } else if id.starts_with("station.") {
                // No signature of a station meter covers an uncertainty.
                plain && term.uncertainty.is_none()
            } else {
                let source = term.source.as_deref().unwrap_or_default();
                joules(source).is_some_and(|value| joules_text(&value) == term.energy) && term.coverage_factor == coverage_factor(source)
                    && term.uncertainty == joules_uncertainty(source).map(|uncertainty| joules_text(&uncertainty))
            };
            ensure!(valid, "Invalid source of the balance term {id}");
        }
    }
    ensure!(is_correct(budget, terms, policy), "Inconsistent energy uncertainty budget");
    Ok(())
}

fn unique<'a>(meters: impl Iterator<Item = &'a Value>) -> bool {
    let mut seen = HashSet::new();
    meters.into_iter().all(|meter| seen.insert((meter.str_at("role"), meter.str_at("meterId"))))
}

fn check_certificates(certificates: &Value, policy: Option<&BalancePolicy>, detailed: bool) -> Result<()> {
    ensure!(unique(certificates.items("declaredMeters")) && unique(certificates.items("meters")), "Duplicate DCC meter entry");
    let is = |meter: &Value, name: &str, value: &str| meter.str_at(name) == Some(value);
    let trusted = |meter: &Value| meter.bool_at("trusted") == Some(true);
    for meter in certificates.items("meters") {
        let (verified, missing) = (is(meter, "status", "verified"), is(meter, "status", "missing-certificate"));
        if detailed {
            let authenticated = is(meter, "contentBasis", "authenticated");
            ensure!(!authenticated || !is(meter, "binding", "mismatch") && is(meter, "schema", "valid")
                    && is(meter, "signature", "intact") && is(meter, "signer", "trusted"), "Unproven authenticated DCC content");
            ensure!(trusted(meter) == (authenticated && verified), "Inconsistent DCC meter trust flag");
            ensure!(!missing || is(meter, "schema", "invalid") && !authenticated, "A missing DCC cannot be valid or authenticated");
        } else {
            ensure!(trusted(meter) == verified, "Inconsistent DCC meter trust flag");
        }
        ensure!(missing != meter.has("sha256"), "Inconsistent DCC certificate digest");
        ensure!(!trusted(meter) || meter.bool_at("uncertaintyConsistent") == Some(true) && meter.items("rangeViolations").len() == 0
                && meter.items("signatureAlgorithms").len() > 0, "Trusted DCC meter carries unresolved violations");
    }
    let balances = &certificates["balances"];
    ensure!(certificates.items("meters").len() > 0
            || is(certificates, "status", "not-evaluated") && !DIRECTIONS.iter().any(|direction| balances.has(direction)),
            "Unexpected DCC status or balance without evaluated meters");
    for direction in DIRECTIONS.into_iter().filter(|direction| balances.has(direction)) {
        let (balance, budget) = (&balances[direction], &balances[direction]["budget"]);
        let Some(policy) = policy else { bail!("DCC energy balance requires energyBalance policy") };
        ensure!(is(balance, "direction", direction), "Mismatched DCC balance direction");
        let terms = terms(budget);
        for (role, flag, id, term) in [
            ("station", "stationDCCTrusted", "stationMeterId", "station.delta"),
            ("vehicle", "vehicleDCCTrusted", "vehicleMeterId", "vehicle.delta"),
        ] {
            let proven = balance.has(id) && certificates.items("meters")
                .any(|meter| trusted(meter) && is(meter, "role", role) && meter.str_at("meterId") == balance.str_at(id));
            let claimed = balance.bool_at(flag) == Some(true);
            ensure!(!claimed || proven, "Unproven trusted {role} DCC in balance");
            ensure!(claimed || !terms.iter().any(|t| t.id == term && t.uncertainty.is_some()),
                    "DCC balance term carries the uncertainty of an untrusted {role} DCC");
        }
        ensure!(is_correct(budget, terms, policy), "Inconsistent DCC energy uncertainty budget");
    }
    Ok(())
}

/// What the embedded proofs mean for the session, and the statements they prove.
fn check_proofs(proofs: &[Value]) -> Result<(Option<MeterKeyTrustStatus>, HashSet<&str>)> {
    let mut commits = HashSet::new();
    for proof in proofs {
        let own: Vec<&str> = proof.items("commitIds").filter_map(Value::as_str).collect();
        let is_empty = |name: &str| proof.str_at(name).unwrap_or_default().is_empty();
        if proof.str_at("status") != Some("verified") {
            ensure!(!is_empty("reason") && own.is_empty() && proof.items("publications").len() == 0, "Unexpected proof result");
            continue;
        }
        ensure!(!is_empty("context") && proof.has("evidenceSha256") && proof.has("verifierPolicySha256") && !proof.has("reason")
                && !own.is_empty(), "Incomplete proof result");
        for publication in proof.items("publications") {
            let is = |status: &str| publication.str_at("publication") == Some(status);
            ensure!(publication.str_at("commitId").is_some_and(|commit| own.contains(&commit))
                    && is("missing") != publication.has("checkpointId")
                    && is("witnessed-checkpoint") == (publication.items("witnessedBy").len() > 0), "Unexpected proof publication");
        }
        commits.extend(own);
    }
    let any = |status: &str| proofs.iter().any(|proof| proof.str_at("status") == Some(status));
    let failure = if any("invalid") { Some(MeterKeyTrustStatus::InvalidEvidence) }
        else { any("unsupported").then_some(MeterKeyTrustStatus::Unsupported) };
    Ok((failure, commits))
}

fn check_key_evidence(session: &Value, evidence: &MeterKeyEvidence) -> Result<()> {
    let dimensions = &session["dimensions"];
    let mut summary = evidence.status();
    if let Some(proofs) = dimensions.arr_at("proofChecks") {
        let (failure, commits) = check_proofs(proofs)?;
        let proven = |commit: &str| failure.is_none() && commits.contains(commit);
        ensure!(evidence.documents.iter().flat_map(|document| &document.sources).all(|source| proven(&source.commit_id)),
                "Meter-key source without verified proof");
        summary = failure.unwrap_or(summary);
    }
    ensure!(dimensions.str_at("keyTrust") == Some(summary.as_str()) && session.str_at("evseId") == evidence.evse_id.as_deref(),
            "Inconsistent meter-key evidence");
    let success = match evidence.association {
        Association::CurrentSnapshot => MeterKeyTrustStatus::CurrentOnly,
        Association::HistoricalAttestation => MeterKeyTrustStatus::Verified,
    };
    let mut documents = HashMap::new();
    for document in &evidence.documents {
        let is_new = documents.insert(document.document_sha256.as_str(), document).is_none();
        ensure!(is_ocmf(session) && is_new, "Unexpected meter-key document");
        if matches!(document.status, MeterKeyTrustStatus::Verified | MeterKeyTrustStatus::CurrentOnly) {
            let failure = association_failure(evidence.association, evidence.evaluated_at, evidence.minimum_operators,
                                              &document.measurement_times, &document.sources);
            ensure!(document.status == success && document.signatures_valid == Some(true) && failure.is_none()
                    && dimensions.str_at("publicKey") != Some("conflict"), "Incomplete meter-key authorization");
        }
    }
    if summary != success {
        return Ok(());
    }
    let is_named = |text: Option<&str>| text.is_some_and(|text| !text.trim().is_empty());
    ensure!(is_named(session.str_at("evseId")) && is_named(evidence.meter_serial_number.as_deref())
            && dimensions["readings"].num_at("invalid") == Some(0.0) && readings(session).next().is_some(),
            "Missing authorized measurement");
    for series in session.items("measurements") {
        ensure!(series.str_at("meterId") == evidence.meter_serial_number.as_deref(), "Meter identity mismatch");
        for reading in series.items("readings") {
            let time = reading.str_at("timestamp").and_then(parse_date);
            let covers = |times: &[i64]| time.is_some_and(|time| times.contains(&time));
            let covered = match reading.get("ocmf").and_then(|ocmf| ocmf.str_at("documentSha256")) {
                Some(document) => documents.get(document).is_some_and(|document| covers(&document.measurement_times)),
                None => evidence.documents.iter().any(|document| covers(&document.measurement_times)),
            };
            ensure!(covered, "Missing meter-key coverage");
        }
    }
    Ok(())
}
