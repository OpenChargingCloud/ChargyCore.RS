/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The uncertainty of an energy balance, as the GUM propagates it.
//!
//! The balance is a signed sum of register readings. Whether it is within the
//! tolerance is decided with exact fractions. Rounding and square roots only
//! occur in the numbers that are shown.

use std::collections::{HashMap, HashSet};

use num_bigint::BigInt;
use num_integer::Integer;
use num_traits::{One, Signed, Zero};

use super::quantities::{joules_text, Quantity};
use crate::decimal::{Context, Decimal, Rounding};
use crate::json::{json, JsonExt, ObjectBuilder, Value};
use crate::model::text_enum;

const MAX_TERMS: usize = 16;
const MAX_CORRELATIONS: usize = 120;

/// Digits of a square root and of a quotient before they are shown.
const WORKING: Context = Context { precision: 50, rounding: Rounding::HalfEven };
const DISPLAY: Context = Context { precision: 34, rounding: Rounding::HalfEven };

/// One reading of the sum.
#[derive(Debug, Clone, PartialEq)]
pub struct EnergyTerm {
    pub id: String,
    /// Whether the reading is subtracted.
    pub negative: bool,
    pub energy: String,
    /// An energy, or a percentage of the reading. A missing one is not zero.
    pub uncertainty: Option<String>,
    pub coverage_factor: String,
    /// The reading as its meter stated it.
    pub source: Option<String>,
}

impl EnergyTerm {
    pub fn new(id: impl Into<String>, negative: bool, energy: impl Into<String>, uncertainty: Option<String>) -> Self {
        Self { id: id.into(), negative, energy: energy.into(), uncertainty, coverage_factor: "1".into(), source: None }
    }
}

/// The correlation coefficient of the errors of two terms.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Correlation {
    pub a: String,
    pub b: String,
    pub rho: String,
}

/// The rounding of a display, an error that is evenly distributed over a step.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Quantization {
    pub id: String,
    pub step: String,
    /// Whether the stated uncertainty already contains it. `None` is invalid.
    pub included: Option<bool>,
}

/// The rules an energy balance is judged by. They come from the application,
/// never from the record.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct BalancePolicy {
    pub tolerance: String,
    pub coverage_factor: String,
    /// Whether pairs without a correlation are independent. `false` makes a
    /// balance with such pairs undecidable, `None` is invalid.
    pub unlisted_are_independent: Option<bool>,
    pub correlations: Vec<Correlation>,
    pub quantization: Vec<Quantization>,
    /// The standard uncertainty from aligning the clocks, for the whole interval.
    pub alignment_uncertainty: Option<String>,
}

impl BalancePolicy {
    /// Reads `energyBalance` of the validation rules.
    pub fn from_json(policy: &Value) -> Self {
        let text = |value: &Value, key: &str| value.str_at(key).unwrap_or_default().to_string();
        Self {
            tolerance: text(policy, "tolerance"),
            coverage_factor: text(policy, "coverageFactor"),
            unlisted_are_independent: match policy.str_at("unlistedCorrelations") {
                Some("independent") => Some(true),
                Some("unknown") => Some(false),
                _ => None,
            },
            correlations: policy.items("correlations")
                .map(|c| Correlation { a: text(c, "a"), b: text(c, "b"), rho: text(c, "rho") }).collect(),
            quantization: policy.items("quantization")
                .map(|q| Quantization { id: text(q, "id"), step: text(q, "step"), included: q.bool_at("included") }).collect(),
            alignment_uncertainty: policy.str_at("alignmentUncertainty").map(str::to_string),
        }
    }
}

text_enum! {
    BalanceDecision {
        /// Within the tolerance, even if the error is as large as expected.
        Conforming = "conforming",
        NonConforming = "nonConforming",
        /// The uncertainty reaches across the tolerance.
        Indeterminate = "indeterminate",
        NotEvaluated = "notEvaluated",
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct EnergyBudget {
    /// Each term with its standard uncertainty.
    pub terms: Vec<(EnergyTerm, Option<String>)>,
    pub residual: Option<String>,
    /// An integer or a fraction.
    pub variance: Option<String>,
    pub combined_standard_uncertainty: Option<String>,
    pub expanded_uncertainty: Option<String>,
    pub decision: BalanceDecision,
    pub reason: &'static str,
}

impl EnergyBudget {
    pub fn to_json(&self) -> Value {
        let terms: Value = self.terms.iter().map(|(term, standard)| json!({
            "id": term.id,
            "sign": if term.negative { "-" } else { "+" },
            "energy": term.energy,
            "uncertainty": term.uncertainty,
            "source": term.source,
            "coverageFactor": term.coverage_factor,
            "standardUncertainty": standard,
        })).collect();
        ObjectBuilder::new()
            .set("terms", terms)
            .set("residual", self.residual.clone())
            .set("varianceJoulesSquared", self.variance.clone())
            .set("combinedStandardUncertainty", self.combined_standard_uncertainty.clone())
            .set("expandedUncertainty", self.expanded_uncertainty.clone())
            .set("decision", self.decision)
            .set("reason", self.reason)
            .build()
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Fraction {
    numerator: BigInt,
    denominator: BigInt,
}

impl Fraction {
    /// The denominator must be positive.
    fn new(numerator: BigInt, denominator: BigInt) -> Self {
        let divisor = numerator.gcd(&denominator);
        Self { numerator: numerator / &divisor, denominator: denominator / divisor }
    }
    fn integer(value: i32) -> Self {
        Self { numerator: value.into(), denominator: BigInt::one() }
    }
    fn add(&self, other: &Self) -> Self {
        Self::new(&self.numerator * &other.denominator + &self.denominator * &other.numerator, &self.denominator * &other.denominator)
    }
    fn mul(&self, other: &Self) -> Self {
        Self::new(&self.numerator * &other.numerator, &self.denominator * &other.denominator)
    }
    fn neg(&self) -> Self {
        Self { numerator: -&self.numerator, denominator: self.denominator.clone() }
    }
    fn sub(&self, other: &Self) -> Self {
        self.add(&other.neg())
    }
    /// The divisor must be positive.
    fn div(&self, other: &Self) -> Self {
        Self::new(&self.numerator * &other.denominator, &self.denominator * &other.numerator)
    }
    fn square(&self) -> Self {
        self.mul(self)
    }
    fn decimal(&self) -> Decimal {
        Decimal::new(self.numerator.clone(), 0).div(&Decimal::new(self.denominator.clone(), 0), WORKING).unwrap_or_else(|_| Decimal::zero())
    }
    fn text(&self) -> String {
        if self.denominator.is_one() { self.numerator.to_string() } else { format!("{}/{}", self.numerator, self.denominator) }
    }
}

impl From<&Decimal> for Fraction {
    fn from(value: &Decimal) -> Self {
        let (coefficient, exponent) = value.parts();
        let power = BigInt::from(10).pow(exponent.unsigned_abs() as u32);
        if exponent < 0 { Self::new(coefficient.clone(), power) } else { Self::new(coefficient * power, BigInt::one()) }
    }
}

/// A plain number of the policy. Its length is limited, so that nobody can
/// make the exact arithmetic slow.
fn scalar(text: &str) -> Option<Fraction> {
    let unsigned = text.strip_prefix('-').unwrap_or(text);
    let (whole, fraction) = unsigned.split_once('.').unwrap_or((unsigned, "0"));
    let digits = |part: &str| (1..=64).contains(&part.len()) && part.bytes().all(|b| b.is_ascii_digit());
    if !digits(whole) || !digits(fraction) {
        return None;
    }
    Decimal::parse(text).ok().map(|value| (&value).into())
}

/// An energy in joules that states no uncertainty.
fn energy(text: &str) -> Option<Decimal> {
    Quantity::parse(text).filter(|quantity| quantity.measurement().uncertainty().is_none())?.joules()
}

/// The standard uncertainty of a term in joules.
fn standard_uncertainty(term: &EnergyTerm, value: &Decimal) -> Option<Fraction> {
    let factor = scalar(&term.coverage_factor).filter(|k| k.numerator.is_positive())?;
    let uncertainty = term.uncertainty.as_deref()?;
    let expanded = match uncertainty.strip_suffix(" %") {
        Some(percent) => {
            let percent = scalar(percent).filter(|percent| !percent.numerator.is_negative())?;
            Fraction::from(&value.abs()).mul(&percent).div(&Fraction::integer(100))
        }
        None => Fraction::from(&energy(uncertainty)?),
    };
    (!expanded.numerator.is_negative()).then(|| expanded.div(&factor))
}

/// Whether numbers can be correlated this way at all. Errors that are fully
/// correlated make a singular matrix, which is fine, so a pivot may be zero.
fn is_positive_semidefinite(mut matrix: Vec<Vec<Fraction>>) -> bool {
    for i in 0..matrix.len() {
        let row = matrix[i].clone();
        let pivot = &row[i];
        if pivot.numerator.is_negative() {
            return false;
        }
        if pivot.numerator.is_zero() {
            if row[i + 1..].iter().any(|x| !x.numerator.is_zero()) {
                return false;
            }
            continue;
        }
        for lower in &mut matrix[i + 1..] {
            let ratio = lower[i].div(pivot);
            for k in i + 1..row.len() {
                lower[k] = lower[k].sub(&row[k].mul(&ratio));
            }
        }
    }
    true
}

/// The correlation matrix, or why there is none.
fn correlations(ids: &HashMap<&str, usize>, policy: &BalancePolicy) -> Result<Vec<Vec<Fraction>>, &'static str> {
    let count = ids.len();
    let mut matrix: Vec<Vec<Fraction>> = (0..count).map(|i| (0..count).map(|j| Fraction::integer((i == j).into())).collect()).collect();
    let mut pairs = HashSet::new();
    for Correlation { a, b, rho } in &policy.correlations {
        let (Some(&i), Some(&j), Some(rho)) = (ids.get(a.as_str()), ids.get(b.as_str()), scalar(rho)) else {
            return Err("INVALID_CORRELATION");
        };
        if i == j || rho.numerator.abs() > rho.denominator || !pairs.insert((i.min(j), i.max(j))) {
            return Err("INVALID_CORRELATION");
        }
        matrix[i][j] = rho.clone();
        matrix[j][i] = rho;
    }
    if policy.unlisted_are_independent != Some(true) && pairs.len() != count * (count - 1) / 2 {
        return Err("CORRELATION_UNKNOWN");
    }
    if is_positive_semidefinite(matrix.clone()) { Ok(matrix) } else { Err("INVALID_CORRELATION_MATRIX") }
}

/// Adds up the terms, propagates their uncertainties and compares the residual
/// with the tolerance. Nothing that is missing is assumed to be zero.
pub fn energy_balance(terms: Vec<EnergyTerm>, policy: &BalancePolicy) -> EnergyBudget {
    let mut budget = EnergyBudget {
        terms: terms.iter().map(|term| (term.clone(), None)).collect(),
        residual: None,
        variance: None,
        combined_standard_uncertainty: None,
        expanded_uncertainty: None,
        decision: BalanceDecision::NotEvaluated,
        reason: "",
    };
    match evaluate(&terms, policy, &mut budget) {
        Ok(decision) => {
            budget.decision = decision;
            budget.reason = match decision {
                BalanceDecision::Conforming => "WITHIN_GUARD_BAND",
                BalanceDecision::NonConforming => "OUTSIDE_TOLERANCE",
                _ => "UNCERTAINTY_OVERLAPS_TOLERANCE",
            };
        }
        Err(reason) => budget.reason = reason,
    }
    budget
}

fn evaluate(terms: &[EnergyTerm], policy: &BalancePolicy, budget: &mut EnergyBudget) -> Result<BalanceDecision, &'static str> {
    if terms.is_empty() {
        return Err("BALANCE_UNAVAILABLE");
    }
    if terms.len() > MAX_TERMS || policy.correlations.len() > MAX_CORRELATIONS || policy.quantization.len() > MAX_TERMS {
        return Err("BUDGET_LIMIT_EXCEEDED");
    }
    let tolerance = energy(&policy.tolerance).filter(|t| !t.is_negative());
    let factor = scalar(&policy.coverage_factor).filter(|k| k.numerator.is_positive());
    let (Some(tolerance), Some(factor), Some(_)) = (tolerance, factor, policy.unlisted_are_independent) else {
        return Err("INVALID_BALANCE_POLICY");
    };

    let mut ids = HashMap::new();
    let mut sum = Decimal::zero();
    let mut uncertainties = Vec::new();
    for (index, term) in terms.iter().enumerate() {
        if term.id.is_empty() || ids.insert(term.id.as_str(), index).is_some() {
            return Err("INVALID_TERM");
        }
        let value = energy(&term.energy).ok_or("INVALID_ENERGY")?;
        sum = if term.negative { sum.sub(&value) } else { sum.add(&value) };
        if let Some(u) = standard_uncertainty(term, &value) {
            budget.terms[index].1 = Some(shown(&u.decimal()));
            uncertainties.push(if term.negative { u.neg() } else { u });
        }
    }
    budget.residual = Some(joules_text(&sum));
    if uncertainties.len() != terms.len() {
        let alignment = budget.terms.iter().any(|(term, standard)| term.id == "alignment" && standard.is_none());
        return Err(if alignment { "ALIGNMENT_UNCERTAINTY_UNAVAILABLE" } else { "UNCERTAINTY_UNAVAILABLE" });
    }

    let mut variance = Fraction::integer(0);
    for (row, a) in correlations(&ids, policy)?.iter().zip(&uncertainties) {
        for (rho, b) in row.iter().zip(&uncertainties).filter(|(rho, _)| !rho.numerator.is_zero()) {
            variance = variance.add(&a.mul(b).mul(rho));
        }
    }
    let mut rounded = HashSet::new();
    for Quantization { id, step, included } in &policy.quantization {
        let step = energy(step).filter(|step| !step.is_negative() && !step.is_zero());
        let (Some(step), Some(included), true, true) = (step, included, ids.contains_key(id.as_str()), rounded.insert(id)) else {
            return Err("INVALID_QUANTIZATION");
        };
        if !included {
            variance = variance.add(&Fraction::from(&step).square().div(&Fraction::integer(12)));
        }
    }

    let combined = variance.decimal().sqrt(WORKING);
    budget.variance = Some(variance.text());
    budget.combined_standard_uncertainty = Some(shown(&combined));
    budget.expanded_uncertainty = Some(shown(&combined.mul(&factor.decimal()).round(WORKING)));

    // |residual| ± k·u against the tolerance, squared to stay exact.
    let margin = Fraction::from(&tolerance.sub(&sum.abs()));
    let beyond = margin.square().sub(&variance.mul(&factor.square())).numerator;
    Ok(if !margin.numerator.is_negative() && !beyond.is_negative() {
        BalanceDecision::Conforming
    } else if margin.numerator.is_negative() && beyond.is_positive() {
        BalanceDecision::NonConforming
    } else {
        BalanceDecision::Indeterminate
    })
}

fn shown(joules: &Decimal) -> String {
    joules_text(&joules.round(DISPLAY))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn policy() -> BalancePolicy {
        BalancePolicy::from_json(&json!({ "tolerance": "120 Wh", "coverageFactor": "2", "unlistedCorrelations": "independent" }))
    }

    fn correlated(pairs: &[(&str, &str, &str)]) -> BalancePolicy {
        let correlations = pairs.iter()
            .map(|(a, b, rho)| Correlation { a: a.to_string(), b: b.to_string(), rho: rho.to_string() }).collect();
        BalancePolicy { correlations, ..policy() }
    }

    fn terms() -> Vec<EnergyTerm> {
        vec![
            EnergyTerm::new("begin", true, "1000 Wh", Some("10 Wh".into())),
            EnergyTerm::new("end", false, "1100 Wh", Some("10 Wh".into())),
        ]
    }

    fn with(change: impl Fn(&mut EnergyTerm)) -> Vec<EnergyTerm> {
        let mut terms = terms();
        terms.iter_mut().for_each(change);
        terms
    }

    #[test]
    fn correlation_changes_the_uncertainty_of_a_difference() {
        for (rho, expected) in [("1", "0 J"), ("0.5", "36000 J"), ("-1", "72000 J")] {
            let budget = energy_balance(terms(), &correlated(&[("begin", "end", rho)]));
            assert_eq!(budget.residual.as_deref(), Some("360000 J"));
            assert_eq!(budget.combined_standard_uncertainty.as_deref(), Some(expected));
        }
        // A common error of the gain does not cancel, unlike a common offset.
        let gain = with(|t| { t.uncertainty = Some("2 %".into()); t.coverage_factor = "2".into(); });
        let budget = energy_balance(gain, &correlated(&[("begin", "end", "1")]));
        assert_eq!(budget.combined_standard_uncertainty.as_deref(), Some("3600 J"));
    }

    #[test]
    fn the_guard_band_is_applied_before_rounding() {
        for (tolerance, decision) in [
            ("120 Wh", BalanceDecision::Conforming),
            ("119.9999999999999999999999999999999999999 Wh", BalanceDecision::Indeterminate),
            ("80 Wh", BalanceDecision::Indeterminate),
            ("79.9999999999999999999999999999999999999 Wh", BalanceDecision::NonConforming),
        ] {
            let policy = BalancePolicy { tolerance: tolerance.into(), ..correlated(&[("begin", "end", "0.5")]) };
            assert_eq!(energy_balance(terms(), &policy).decision, decision, "{tolerance}");
        }
        assert_eq!(energy_balance(terms(), &policy()).decision, BalanceDecision::Indeterminate);
        // A variance of 1/9 has no decimal notation.
        let term = EnergyTerm { coverage_factor: "3".into(), ..EnergyTerm::new("x", true, "1 J", Some("1 J".into())) };
        let budget = energy_balance(vec![term], &BalancePolicy { coverage_factor: "3".into(), tolerance: "2 J".into(), ..policy() });
        assert_eq!((budget.variance.as_deref(), budget.decision), (Some("1/9"), BalanceDecision::Conforming));
        assert_eq!(budget.residual.as_deref(), Some("-1 J"));
    }

    #[test]
    fn quantization_counts_once() {
        for (included, variance) in [(false, "2160000"), (true, "0")] {
            let quantization = ["begin", "end"].map(|id| Quantization { id: id.into(), step: "1 Wh".into(), included: Some(included) });
            let policy = BalancePolicy { quantization: quantization.into(), ..correlated(&[("begin", "end", "1")]) };
            assert_eq!(energy_balance(terms(), &policy).variance.as_deref(), Some(variance));
        }
    }

    #[test]
    fn incomplete_or_contradictory_assumptions_decide_nothing() {
        let reason = |terms, policy: &BalancePolicy| {
            let budget = energy_balance(terms, policy);
            assert_eq!(budget.decision, BalanceDecision::NotEvaluated);
            budget.reason
        };
        let three = || [terms(), vec![EnergyTerm::new("aux", true, "0 J", Some("1 J".into()))]].concat();
        assert_eq!(reason(terms(), &BalancePolicy { unlisted_are_independent: Some(false), ..policy() }), "CORRELATION_UNKNOWN");
        assert_eq!(reason(terms(), &BalancePolicy { unlisted_are_independent: None, ..policy() }), "INVALID_BALANCE_POLICY");
        assert_eq!(reason(terms(), &BalancePolicy { coverage_factor: "0".into(), ..policy() }), "INVALID_BALANCE_POLICY");
        assert_eq!(reason(terms(), &BalancePolicy { tolerance: "-1 J".into(), ..policy() }), "INVALID_BALANCE_POLICY");
        assert_eq!(reason(terms(), &correlated(&[("begin", "end", "1.1")])), "INVALID_CORRELATION");
        assert_eq!(reason(terms(), &correlated(&[("begin", "end", "0"), ("end", "begin", "0")])), "INVALID_CORRELATION");
        for rho in ["1", "0.9"] {
            assert_eq!(reason(three(), &correlated(&[("begin", "end", rho), ("end", "aux", rho)])), "INVALID_CORRELATION_MATRIX");
        }
        let step = Quantization { id: "aux".into(), step: "1 J".into(), included: Some(false) };
        assert_eq!(reason(terms(), &BalancePolicy { quantization: vec![step], ..policy() }), "INVALID_QUANTIZATION");
        assert_eq!(reason(Vec::new(), &policy()), "BALANCE_UNAVAILABLE");
        assert_eq!(reason([terms(), terms()].concat(), &policy()), "INVALID_TERM");
        assert_eq!(reason(vec![terms(); 10].concat(), &policy()), "BUDGET_LIMIT_EXCEEDED");
        assert_eq!(reason(with(|t| t.energy = "1 W".into()), &policy()), "INVALID_ENERGY");
        for uncertainty in [None, Some("-1 Wh"), Some("-1 %"), Some("NaN"), Some("1 W")] {
            assert_eq!(reason(with(|t| t.uncertainty = uncertainty.map(str::to_string)), &policy()), "UNCERTAINTY_UNAVAILABLE");
        }
        let alignment = [terms(), vec![EnergyTerm::new("alignment", false, "0 J", None)]].concat();
        assert_eq!(reason(alignment, &policy()), "ALIGNMENT_UNCERTAINTY_UNAVAILABLE");
    }

    /// INV-007: the variance and the decision are those of exact integers, in
    /// whatever order the terms come.
    #[test]
    fn a_budget_of_integers() {
        let mut random = crate::testing::Random::new(7);
        let mut seen = HashSet::new();
        for _ in 0..500 {
            let (delta, tolerance) = (random.between(-500, 500), random.between(1, 600));
            let (u, v) = (random.between(1, 100), random.between(1, 100));
            // In halves, so that everything stays an integer.
            let rho = random.between(-2, 2);
            let variance = u * u + v * v - rho * u * v;
            let margin = tolerance - delta.abs();
            let beyond = margin * margin - 4 * variance;
            let decision = if margin >= 0 && beyond >= 0 {
                BalanceDecision::Conforming
            } else if margin < 0 && beyond > 0 {
                BalanceDecision::NonConforming
            } else {
                BalanceDecision::Indeterminate
            };
            seen.insert(decision.as_str());
            let mut terms = vec![
                EnergyTerm::new("a", true, "1000 J", Some(format!("{u} J"))),
                EnergyTerm::new("b", false, format!("{} J", 1000 + delta), Some(format!("{v} J"))),
            ];
            let rho = Decimal::new(rho * 5, -1).to_fixed();
            let policy = BalancePolicy {
                tolerance: format!("{tolerance} J"), unlisted_are_independent: Some(false), ..correlated(&[("a", "b", &rho)])
            };
            for _ in 0..2 {
                let budget = energy_balance(terms.clone(), &policy);
                assert_eq!((budget.variance, budget.decision), (Some(variance.to_string()), decision), "{terms:?} {policy:?}");
                terms.reverse();
            }
        }
        assert_eq!(seen.len(), 3);
    }
}
