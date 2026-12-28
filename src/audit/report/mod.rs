/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Reports about a verification.
//!
//! A report states what was verified, by which rules, and what was found. It
//! contains hashes of the files instead of their content. Without a signature
//! it proves nothing: whoever wants to rely on it repeats the verification.

mod checks;
mod create;
mod inventory;
mod policy;
mod schema;

pub use create::{create_report, repeat_report, LocalReport, ReportOptions};
pub use inventory::component_inventory;
pub use policy::{MeterKeyTrust, VerificationPolicy};

use metrological_cbor::{DecodeLimits, ReadingPolicy, UnitRegistry};
use vanaheimr_cose::CoseKey;

use super::{cose, from_cbor};
use crate::bytes::{sha256, to_hex};
use crate::error::{ensure, Error, Result};
use crate::json::{self, canonical, JsonExt, Value};

pub const REPORT_CONTENT_TYPE: &str = "application/vnd.openchargingcloud.chargy-verification-report+cbor";

const CONTEXT_PREFIX: &str = "https://open.charging.cloud/contexts/ChargyVerificationReport/v";

/// Billing data of a session, in the order of a report.
const COSTS: [&str; 3] = ["chargingTariffs", "chargingPeriods", "totalCosts"];

/// SHA-256 in hexadecimal notation.
pub(super) fn digest(data: &[u8]) -> String {
    to_hex(&sha256(data))
}

fn hash(value: &Value) -> String {
    digest(canonical(value).as_bytes())
}

/// A report with a known shape and without contradictions. It may still come
/// from anybody.
#[derive(Debug, Clone, PartialEq)]
pub struct VerificationReport(Value);

impl VerificationReport {
    /// Accepts all versions and the reports of all implementations.
    pub fn parse(text: &str) -> Result<Self> {
        Self::from_json(json::parse_without_duplicate_keys(text)?)
    }

    pub(crate) fn from_json(report: Value) -> Result<Self> {
        checks::check(&report)?;
        json::parse(&canonical(&report)).map(Self)
    }

    pub fn as_json(&self) -> &Value {
        &self.0
    }

    /// From 1 to 7. A higher version has more parts, it is not better.
    pub fn version(&self) -> u8 {
        schema::version(&self.0).unwrap_or_default()
    }

    /// The name and the version of the software that wrote the report.
    pub fn software(&self) -> (&str, &str) {
        let software = &self.0["software"];
        (software.str_at("name").unwrap_or_default(), software.str_at("version").unwrap_or_default())
    }

    pub fn sessions(&self) -> impl Iterator<Item = &Value> {
        self.0.items("sessions")
    }

    /// The same text for all reports with the same content (RFC 8785).
    pub fn to_text(&self) -> String {
        canonical(&self.0)
    }

    pub fn sha256(&self) -> String {
        digest(self.to_text().as_bytes())
    }

    /// Whether the report names exactly the sources and packages of this
    /// inventory, see [`component_inventory`]. Where the inventory comes from
    /// has to be checked by other means.
    pub fn matches_inventory(&self, inventory: &Value) -> bool {
        self.0["software"].get("components").is_some_and(|components| inventory::matches(components, inventory))
    }

    /// Metrological CBOR, in which energies are numbers with a unit. Signatures
    /// cover this form.
    pub fn to_mcbor(&self) -> Result<Vec<u8>> {
        let is_energy = |_: &str, pointer: &str| is_energy(pointer);
        let text = self.to_text();
        let bytes = metrological_cbor::from_json_with_policy(
            &text, ReadingPolicy::Predicate(&is_energy), &DecodeLimits::DEFAULT, &UnitRegistry::new())?;
        ensure!(canonical(&from_cbor(&bytes)?) == text, "Metrological CBOR would change the report");
        Ok(bytes)
    }

    /// Accepts only what [`to_mcbor`](Self::to_mcbor) writes.
    pub fn from_mcbor(bytes: &[u8]) -> Result<Self> {
        let report = Self::from_json(from_cbor(bytes)?)?;
        ensure!(report.to_mcbor()? == bytes, "Non-canonical verification report or incorrect quantity tag");
        Ok(report)
    }

    /// Reads a signed report. The signature proves who claims all this, not
    /// that it is true.
    pub fn from_signed(bytes: &[u8], public_key: &CoseKey) -> Result<Self> {
        let verified = cose::verify(bytes, public_key, REPORT_CONTENT_TYPE).ok_or_else(|| Error::new("Invalid report signature"))?;
        Self::from_mcbor(&verified.payload)
    }
}

/// Whether the member at a JSON pointer is an energy the report calculated.
/// Texts from the files stay texts.
fn is_energy(pointer: &str) -> bool {
    let path: Vec<&str> = pointer.split('/').skip(1).collect();
    match path[..] {
        ["sessions", _, "measurements", _, "energyDelta"] | ["sessions", _, "measurements", _, "readings", _, "energy"] => true,
        ["sessions", _, "energyBalances", _, "budget", name] =>
            matches!(name, "residual" | "combinedStandardUncertainty" | "expandedUncertainty"),
        ["sessions", _, "energyBalances", _, "budget", "terms", _, name] => matches!(name, "energy" | "standardUncertainty"),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;

    const JSON: &str = include_str!("../../../tests/fixtures/report/ptb.json");
    const MCBOR: &[u8] = include_bytes!("../../../tests/fixtures/report/ptb.mcbor");
    const COSE: &[u8] = include_bytes!("../../../tests/fixtures/report/ptb.cose");

    #[test]
    fn all_forms_of_a_report_are_equal() {
        let report = VerificationReport::parse(JSON).unwrap();
        assert_eq!(report.to_text(), JSON);
        assert_eq!(report.to_mcbor().unwrap(), MCBOR);
        assert_eq!(VerificationReport::from_mcbor(MCBOR).unwrap(), report);
        let signer = CoseKey::parse_bytes(include_bytes!("../../../tests/fixtures/report/signer-public.cose")).unwrap();
        assert_eq!(VerificationReport::from_signed(COSE, &signer).unwrap(), report);
        let mut damaged = COSE.to_vec();
        *damaged.last_mut().unwrap() ^= 1;
        assert!(VerificationReport::from_signed(&damaged, &signer).is_err());
        // Without the tags the energies would be mere texts.
        assert!(VerificationReport::from_mcbor(&super::super::to_cbor(report.as_json()).unwrap()).is_err());
        assert!(VerificationReport::from_mcbor(COSE).is_err());
    }

    #[test]
    fn contradictions_are_found() {
        let report = json::parse(JSON).unwrap();
        for (key, value) in [
            ("@context", json!("unknown")), ("extra", json!(true)), ("policySha256", json!("0".repeat(64))),
            ("createdAt", json!("2026-02-30T00:00:00.000Z")), ("importStatus", json!("unsupported")), ("recordWarningCount", json!(-1)),
        ] {
            let mut changed = report.clone();
            changed[key] = value;
            assert!(VerificationReport::from_json(changed).is_err(), "{key}");
        }
        for (from, to) in [
            ("{", "{\"createdAt\":null,"), ("\"valid\":2", "\"valid\":1"),
            ("\"status\":\"ValidSignature\"", "\"status\":\"InvalidSignature\""),
        ] {
            assert!(VerificationReport::parse(&JSON.replacen(from, to, 1)).is_err(), "{to}");
        }
    }

    #[test]
    fn reports_with_evidence_for_the_key_of_the_meter() {
        for (text, version) in [
            (include_str!("../../../tests/fixtures/meter-keys/historical.report.json"), 2),
            (include_str!("../../../tests/fixtures/report/historical.embedded.report.json"), 3),
        ] {
            let report = VerificationReport::parse(text).unwrap();
            assert_eq!((report.version(), report.to_text().as_str()), (version, text));
            let changes: [fn(&mut Value); 5] = [
                |dimensions| dimensions["keyTrust"] = json!("current-only"),
                |dimensions| dimensions["keyEvidence"]["documents"][0]["signaturesValid"] = json!(false),
                |dimensions| dimensions["keyEvidence"]["documents"][0]["measurementTimes"] = json!([1]),
                |dimensions| dimensions["keyEvidence"]["documents"][0]["sources"][0]["revokedFrom"] = json!(1),
                |dimensions| dimensions["keyEvidence"]["meterSerialNumber"] = json!("another"),
            ];
            for (i, change) in changes.iter().enumerate() {
                let mut changed = report.as_json().clone();
                change(&mut changed["sessions"][0]["dimensions"]);
                assert!(VerificationReport::from_json(changed).is_err(), "{i}");
            }
            if version == 3 {
                let mut unproven = report.as_json().clone();
                unproven["sessions"][0]["dimensions"]["proofChecks"][0]["commitIds"] = json!(["another"]);
                assert!(VerificationReport::from_json(unproven).is_err());
            }
        }
    }
}
