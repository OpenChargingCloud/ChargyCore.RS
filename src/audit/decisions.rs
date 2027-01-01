/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Every decision behind the outcome of a verification, one by one.
//!
//! The log follows from the report alone. Whoever has the report can write it
//! again and compare, so it needs no signature of its own.

use super::report::VerificationReport;
use crate::decimal::Decimal;
use crate::energy::assess_import;
use crate::ev::quantities::joules_text;
use crate::json::{canonical, json, JsonExt, Value};

const CONTEXT: &str = "https://open.charging.cloud/contexts/evqi/verificationDecisionLog/v";

/// The log of a report as canonical JSON.
pub fn decision_log(report: &VerificationReport) -> String {
    let version = match report.version() { 7 => 3, 6 => 2, _ => 1 };
    let json = report.as_json();
    let mut log = Log(Vec::new());
    log.add_record(json, version);
    for (index, session) in report.sessions().enumerate() {
        log.add_session(json, session, &format!("/sessions/{index}"), version);
    }
    canonical(&json!({ "@context": format!("{CONTEXT}{version}"), "reportSha256": report.sha256(), "policySha256": json["policySha256"],
                       "decisions": log.0 }))
}

/// Where the rule is implemented in the reference implementation. All
/// implementations write these names, so that their logs are equal.
fn implementation(rule: &str) -> &'static str {
    match rule {
        "Billing.Evidence" => "CTRSource.ts",
        "Software.Components" | "Trust.Configuration" => "VerificationProvenance.ts",
        "Record.Import" | "Record.RejectedInputs" | "Session.Status" | "Energy.TotalPlausibility" | "MeterKey.Trust" => "chargy.ts",
        "Session.Finding" | "Reading.Finding" | "EV.Finding" | "Reading.Verification" => "VerificationReport.ts",
        "Energy.ImportLimit" => "EnergyQuantities.ts",
        "Metrology.EnergyBalance" => "MeasurementUncertainty.ts",
        "MeterKey.InclusionProof" => "EmbeddedEvidence.ts",
        "MeterKey.Publication" => "WWCPPOIEvidence.ts",
        "OCMF.MeterKey.HistoricalBinding" | "OCMF.MeterKey.CurrentBinding" => "MeterKeyTrust.ts",
        "EV.Reconciliation.Charge" | "EV.Reconciliation.Discharge" => "EVReconciliation.ts",
        "DCC.Certificate" => "DCCVerification.ts",
        _ => "SessionVerification.ts",
    }
}

/// `InvalidSignature` and `not-evaluated` become `INVALID_SIGNATURE` and
/// `NOT_EVALUATED`.
fn code(status: &str) -> String {
    let mut code = String::new();
    let mut previous = '-';
    for c in status.chars() {
        if previous.is_ascii_lowercase() && c.is_ascii_uppercase() {
            code.push('_');
        }
        code.push(if c == '-' { '_' } else { c.to_ascii_uppercase() });
        previous = c;
    }
    code
}

struct Log(Vec<Value>);

impl Log {
    /// `evidence` are JSON pointers into the report.
    fn add_with_reason(&mut self, rule: &str, result: &str, evidence: &[&str], reason: &str) -> &mut Value {
        self.0.push(json!({ "ruleId": rule, "ruleVersion": 1, "implementation": implementation(rule), "result": result, "reason": reason,
                            "evidence": evidence }));
        let last = self.0.len() - 1;
        &mut self.0[last]
    }

    fn add(&mut self, rule: &str, result: &str, evidence: &[&str]) {
        self.add_with_reason(rule, result, evidence, &code(result));
    }

    /// The findings in a list of the report, each together with `more`.
    fn add_findings(&mut self, rule: &str, codes: &Value, path: &str, more: &str) {
        for (index, code) in codes.as_array().into_iter().flatten().enumerate() {
            let reason = code.as_str().filter(|code| !code.is_empty()).unwrap_or("UNSPECIFIED");
            self.add_with_reason(rule, "reported", &[&format!("{path}/{index}"), more], reason);
        }
    }

    fn add_record(&mut self, report: &Value, version: u8) {
        self.add("Record.Import", report.str_at("importStatus").unwrap_or_default(),
                 &["/importStatus", "/inputs", "/recordWarningCount", "/recordErrorCount"]);
        let rejected = report["invalidDataSetCount"].as_u64().unwrap_or_default();
        self.add_with_reason("Record.RejectedInputs", &rejected.to_string(), &["/invalidDataSetCount", "/inputs"],
                             if rejected == 0 { "NO_REJECTIONS_REPORTED" } else { "REJECTED_INPUTS" });
        if version == 3 {
            self.add_with_reason("Software.Components", "reported", &["/software/components"], "BUILD_INPUTS_RECORDED");
            self.add_with_reason("Trust.Configuration", "reported", &["/policy/trust", "/policySha256"], "LOCAL_POLICY_RECORDED");
        }
    }

    fn add_session(&mut self, report: &Value, session: &Value, s: &str, version: u8) {
        let dimensions = &session["dimensions"];
        let d = format!("{s}/dimensions");
        let [scope, verifier_status, codes, measurements] =
            [format!("{d}/signatureScope"), format!("{d}/verifierStatus"), format!("{s}/errorCodes"), format!("{s}/measurements")];
        let status = |name: &str| dimensions.str_at(name).unwrap_or_default();
        for (index, cost) in session.items("costEvidence").enumerate() {
            let outside = cost.str_at("meterSignature") == Some("not-covered");
            self.add_with_reason("Billing.Evidence", cost.str_at("verification").unwrap_or_default(),
                                 &[&format!("{s}/costEvidence/{index}"), "/inputs"],
                                 if outside { "OUTSIDE_METER_SIGNATURE" } else { "BILLING_NOT_EVALUATED" });
        }
        if version >= 2 {
            for (index, meter) in session["dccVerification"].items("meters").enumerate() {
                let parts = ["binding", "schema", "signature", "signer"].map(|part| format!("{s}/dccVerification/meters/{index}/{part}"));
                self.add("DCC.Certificate", meter.str_at("status").unwrap_or_default(),
                         &[&parts[0], &parts[1], &parts[2], &parts[3], "/policy/dccTrustSha256"]);
            }
        }
        self.add_balances(report, session, s);
        self.add_findings("Session.Finding", &session["errorCodes"], &codes, &format!("{s}/status"));
        self.add("Session.Format", status("format"), &[&format!("{d}/format"), &format!("{s}/context"), &verifier_status]);
        self.add("Session.Signature", status("signature"),
                 &[&format!("{d}/signature"), &scope, &format!("{d}/readings"), &verifier_status]);
        self.add("Session.PublicKey", status("publicKey"), &[&format!("{d}/publicKey"), &codes, &verifier_status]);
        self.add("Session.Completeness", status("completeness"), &[&format!("{d}/completeness"), &measurements]);
        self.add("Session.TimestampOrder", status("timestampOrder"), &[&format!("{d}/timestampOrder"), &measurements]);
        self.add_keys(dimensions, &d);

        let valid = status("verifierStatus") == "ValidSignature";
        let has_imports = self.add_measurements(report, session, s, valid);
        let plausibility = status("totalEnergyPlausibility");
        let plausibility_path = format!("{d}/totalEnergyPlausibility");
        let reason = match (valid, has_imports) {
            (false, _) => "VERIFIER_NOT_VALID".into(),
            (_, false) => "NO_IMPORT_REGISTER".into(),
            _ => code(plausibility),
        };
        self.add_with_reason("Energy.TotalPlausibility", plausibility,
                             &[&plausibility_path, &verifier_status, "/policy/totalEnergy", &measurements, &codes], &reason);
        let (ev, ev_codes) = (format!("{d}/ev"), format!("{s}/evFindingCodes"));
        self.add("EV.Verification", status("ev"), &[&ev, &ev_codes, "/policy/evPublicKeysSha256"]);
        self.add_findings("EV.Finding", &session["evFindingCodes"], &ev_codes, &ev);
        for (rule, direction) in [("EV.Reconciliation.Charge", "charge"), ("EV.Reconciliation.Discharge", "discharge")] {
            self.add(rule, dimensions["evReconciliation"].str_at(direction).unwrap_or_default(),
                     &[&format!("{d}/evReconciliation/{direction}"), &ev_codes]);
        }
        let outcome = session.str_at("status").unwrap_or_default();
        self.add_with_reason("Session.Status", outcome, &[&format!("{s}/status"), &verifier_status, &plausibility_path, &codes],
            if outcome == status("verifierStatus") {
                "VERIFIER_STATUS"
            } else if plausibility == "implausible" && outcome == "InplausibleMeasurement" {
                "PLAUSIBILITY_OVERRIDE"
            } else {
                "STATUS_DIFFERS"
            });
    }

    /// Calibration certificates give a better balance than the readings alone.
    fn add_balances(&mut self, report: &Value, session: &Value, s: &str) {
        let Some(rule) = report["policy"].get("energyBalance") else { return };
        for direction in ["charge", "discharge"] {
            let find = |balances: &Value| balances.has(direction).then(|| balances[direction]["budget"].clone());
            let verdict = format!("{s}/dimensions/evReconciliation/{direction}");
            let certified = find(&session["dccVerification"]["balances"]);
            let (path, trust) = match certified {
                Some(_) => (format!("{s}/dccVerification/balances/{direction}"), Some("/policy/dccTrustSha256")),
                None => (format!("{s}/energyBalances/{direction}"), None),
            };
            let Some(budget) = certified.or_else(|| find(&session["energyBalances"])) else { continue };
            let evidence: Vec<&str> = [&path, "/policy/energyBalance"].into_iter().chain(trust).chain([&verdict[..]]).collect();
            self.add_with_reason("Metrology.EnergyBalance", budget.str_at("decision").unwrap_or_default(), &evidence,
                                 budget.str_at("reason").unwrap_or_default())["guardBand"] = json!({
                "direction": direction, "residual": budget["residual"], "varianceJoulesSquared": budget["varianceJoulesSquared"],
                "expandedUncertainty": budget["expandedUncertainty"], "coverageFactor": rule["coverageFactor"],
                "tolerance": rule["tolerance"],
            });
        }
    }

    fn add_keys(&mut self, dimensions: &Value, d: &str) {
        for (index, check) in dimensions.items("proofChecks").enumerate() {
            let path = format!("{d}/proofChecks/{index}");
            let status = check.str_at("status").unwrap_or_default();
            let reason = check.str_at("reason").map_or_else(|| code(status), Into::into);
            self.add_with_reason("MeterKey.InclusionProof", status, &[&path, "/policy/meterKeyTrustSha256"], &reason);
            for (index, publication) in check.items("publications").enumerate() {
                self.add("MeterKey.Publication", publication.str_at("publication").unwrap_or_default(),
                         &[&format!("{path}/publications/{index}"), &format!("{path}/commitIds")]);
            }
        }
        let evidence = format!("{d}/keyEvidence");
        let historical = dimensions["keyEvidence"].str_at("association") == Some("historical-attestation");
        for (index, document) in dimensions["keyEvidence"].items("documents").enumerate() {
            self.add(if historical { "OCMF.MeterKey.HistoricalBinding" } else { "OCMF.MeterKey.CurrentBinding" },
                     document.str_at("status").unwrap_or_default(),
                     &[&format!("{evidence}/documents/{index}"), &format!("{evidence}/minimumOperators"),
                       &format!("{evidence}/evaluatedAt"), "/policy/meterKeyTrustSha256"]);
        }
        let paths = ["keyTrust", "keyEvidence", "proofChecks"].into_iter().filter(|part| dimensions.has(part));
        let paths: Vec<String> = paths.map(|part| format!("{d}/{part}")).collect();
        let paths: Vec<&str> = paths.iter().map(String::as_str).collect();
        self.add("MeterKey.Trust", dimensions.str_at("keyTrust").unwrap_or_default(), &paths);
    }

    /// Returns whether a register counts energy to the vehicle.
    fn add_measurements(&mut self, report: &Value, session: &Value, s: &str, valid: bool) -> bool {
        let limit = &report["policy"]["totalEnergy"];
        let rule = limit.is_object().then(|| json!([limit["operator"], limit["threshold"], limit["unit"]]));
        let (mut has_imports, mut stopped) = (false, false);
        for (index, measurement) in session.items("measurements").enumerate() {
            let m = format!("{s}/measurements/{index}");
            for (index, reading) in measurement.items("readings").enumerate() {
                let r = format!("{m}/readings/{index}");
                self.add("Reading.Verification", reading.str_at("status").unwrap_or("not-evaluated"),
                         &[&r, &format!("{m}/meterId"), &format!("{s}/dimensions/signatureScope")]);
                self.add_findings("Reading.Finding", &reading["errorCodes"], &format!("{r}/errorCodes"), &r);
            }
            if measurement.str_at("direction") != Some("charge") {
                continue;
            }
            has_imports = true;
            let paths = [format!("{m}/direction"), format!("{m}/energyDelta"), format!("{m}/readings")];
            let evidence = [&paths[0], &paths[1], &paths[2], "/policy/totalEnergy", &format!("{s}/dimensions/verifierStatus")];
            let delta = measurement.str_at("energyDelta");
            let joules = delta.and_then(|delta| Decimal::parse(delta.strip_suffix(" J")?).ok()).filter(|_| valid && !stopped);
            let Some(joules) = joules else {
                let reason = match (valid, stopped) {
                    (false, _) => "VERIFIER_NOT_VALID",
                    (_, true) => "PRIOR_IMPORT_IMPLAUSIBLE",
                    _ => "ENERGY_DELTA_UNAVAILABLE",
                };
                self.add_with_reason("Energy.ImportLimit", "not-evaluated", &evidence, reason);
                continue;
            };
            let checked = assess_import(&joules, rule.as_ref());
            stopped = checked.result.as_str() == "implausible";
            self.add_with_reason("Energy.ImportLimit", checked.result.as_str(), &evidence, checked.reason.as_str())["operands"] = json!({
                "delta": delta, "operator": limit["operator"], "threshold": checked.threshold.as_ref().map(joules_text),
            });
        }
        has_imports
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        for (status, expected) in [("InvalidSignature", "INVALID_SIGNATURE"), ("UnknownCTRFormat", "UNKNOWN_CTRFORMAT"),
                                   ("not-evaluated", "NOT_EVALUATED"), ("withinTolerance", "WITHIN_TOLERANCE")] {
            assert_eq!(code(status), expected);
        }
    }
}
