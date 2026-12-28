/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Decimal numbers with the notation and the rounding of decimal.js.
//!
//! A meter reading must not pass through a binary floating point number.
//! [`Decimal`] is exact. Operations that cannot be exact take a [`Context`].

use std::cmp::Ordering;
use std::fmt;

use num_bigint::{BigInt, BigUint};
use num_integer::Integer;
use num_traits::{One, Signed, ToPrimitive, Zero};

use crate::error::{bail, Result};
use crate::json::{notation, number_to_string, Value};

/// Exponents beyond this limit are rejected, so that no short text can make an
/// operation allocate gigabytes.
const MAX_EXPONENT: i64 = 100_000;

/// `coefficient × 10^exponent`, without trailing zeros in the coefficient.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Decimal {
    coefficient: BigInt,
    exponent: i64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rounding {
    HalfUp,
    HalfEven,
    Down,
}

/// Significant digits and rounding of an inexact operation.
#[derive(Debug, Clone, Copy)]
pub struct Context {
    pub precision: usize,
    pub rounding: Rounding,
}

/// The defaults of decimal.js, which most of the ChargyCore formats rely on.
pub const DEFAULT: Context = Context { precision: 20, rounding: Rounding::HalfUp };

fn pow10(n: u64) -> BigInt {
    BigInt::from(10u8).pow(n as u32)
}

impl Decimal {
    fn normalized(mut coefficient: BigInt, mut exponent: i64) -> Self {
        if coefficient.is_zero() {
            return Self { coefficient, exponent: 0 };
        }
        // Strip zeros in big steps first; long mantissas are common here.
        for step in [64u64, 16, 4, 1] {
            let divisor = pow10(step);
            loop {
                let (quotient, remainder) = coefficient.div_rem(&divisor);
                if !remainder.is_zero() {
                    break;
                }
                coefficient = quotient;
                exponent += step as i64;
            }
        }
        Self { coefficient, exponent }
    }

    pub fn new(coefficient: impl Into<BigInt>, exponent: i64) -> Self {
        Self::normalized(coefficient.into(), exponent)
    }

    pub fn zero() -> Self {
        Self::new(0, 0)
    }

    /// `new Decimal(text)`. White space is not allowed. `NaN` and `Infinity`
    /// are no meter readings and are rejected as well.
    pub fn parse(text: &str) -> Result<Self> {
        let error = || crate::Error::new(format!("[DecimalError] Invalid argument: {text}"));
        let (negative, unsigned) = match text.as_bytes().first() {
            Some(b'-') => (true, &text[1..]),
            Some(b'+') => (false, &text[1..]),
            _ => (false, text),
        };
        let (mantissa, exponent) = match unsigned.find(['e', 'E']) {
            Some(at) => (&unsigned[..at], unsigned[at + 1..].parse::<i64>().map_err(|_| error())?),
            None => (unsigned, 0),
        };
        let (whole, fraction) = mantissa.split_once('.').unwrap_or((mantissa, ""));
        let digits = format!("{whole}{fraction}");
        if digits.is_empty()
            || !digits.bytes().all(|b| b.is_ascii_digit())
            || exponent.abs() > MAX_EXPONENT
            || digits.len() as i64 > MAX_EXPONENT
        {
            return Err(error());
        }
        let coefficient: BigInt = digits.parse().map_err(|_| error())?;
        let exponent = exponent - fraction.len() as i64;
        Ok(Self::normalized(if negative { -coefficient } else { coefficient }, exponent))
    }

    pub fn from_f64(value: f64) -> Result<Self> {
        Self::parse(&number_to_string(value))
    }

    /// A number or a decimal text. Anything else is no decimal.
    pub fn from_json(value: &Value) -> Result<Self> {
        match value {
            Value::Number(n) => Self::from_f64(n.as_f64().unwrap_or(f64::NAN)),
            Value::String(s) => Self::parse(s),
            _ => bail!("[DecimalError] Invalid argument: {}", crate::json::stringify(value)),
        }
    }

    pub fn is_zero(&self) -> bool {
        self.coefficient.is_zero()
    }

    pub fn is_negative(&self) -> bool {
        self.coefficient.is_negative()
    }

    pub fn is_integer(&self) -> bool {
        self.exponent >= 0
    }

    /// The integer value, or `None` when there is a fraction.
    pub fn to_bigint(&self) -> Option<BigInt> {
        self.is_integer().then(|| &self.coefficient * pow10(self.exponent as u64))
    }

    pub fn to_f64(&self) -> f64 {
        self.to_string().parse().unwrap_or(f64::NAN)
    }

    /// Coefficient without trailing zeros, and its power of ten.
    pub fn parts(&self) -> (&BigInt, i64) {
        (&self.coefficient, self.exponent)
    }

    /// Number of significant digits (`sd()`).
    pub fn precision(&self) -> usize {
        self.coefficient.magnitude().to_string().len()
    }

    /// Number of decimal places (`dp()`).
    pub fn decimal_places(&self) -> usize {
        (-self.exponent).max(0) as usize
    }

    /// Exponent of the first significant digit (`e`).
    pub fn magnitude(&self) -> i64 {
        if self.is_zero() { 0 } else { self.precision() as i64 - 1 + self.exponent }
    }

    pub fn abs(&self) -> Self {
        Self { coefficient: self.coefficient.abs(), exponent: self.exponent }
    }

    pub fn neg(&self) -> Self {
        Self { coefficient: -&self.coefficient, exponent: self.exponent }
    }

    fn aligned(&self, other: &Self) -> (BigInt, BigInt, i64) {
        let exponent = self.exponent.min(other.exponent);
        (
            &self.coefficient * pow10((self.exponent - exponent) as u64),
            &other.coefficient * pow10((other.exponent - exponent) as u64),
            exponent,
        )
    }

    /// Exact sum.
    pub fn add(&self, other: &Self) -> Self {
        let (a, b, exponent) = self.aligned(other);
        Self::normalized(a + b, exponent)
    }

    /// Exact difference.
    pub fn sub(&self, other: &Self) -> Self {
        self.add(&other.neg())
    }

    /// Exact product.
    pub fn mul(&self, other: &Self) -> Self {
        Self::normalized(&self.coefficient * &other.coefficient, self.exponent + other.exponent)
    }

    /// Exact multiplication by a power of ten.
    pub fn scale10(&self, power: i64) -> Self {
        if self.is_zero() { self.clone() } else { Self { coefficient: self.coefficient.clone(), exponent: self.exponent + power } }
    }

    pub fn div(&self, other: &Self, context: Context) -> Result<Self> {
        if other.is_zero() {
            bail!("Division by zero");
        }
        // Enough digits for the precision plus one, and a sticky digit for the
        // remainder, so that rounding sees whether the quotient was exact.
        let shift = (context.precision as i64 + 2 + other.precision() as i64 - self.precision() as i64).max(0);
        let (quotient, remainder) = (&self.coefficient * pow10(shift as u64)).div_rem(&other.coefficient);
        let exponent = self.exponent - other.exponent - shift;
        if remainder.is_zero() {
            return Ok(Self::normalized(quotient, exponent).round(context));
        }
        let negative = self.is_negative() != other.is_negative();
        let sticky = quotient * 10 + if negative { -BigInt::one() } else { BigInt::one() };
        Ok(Self { coefficient: sticky, exponent: exponent - 1 }.round(context))
    }

    /// Zero for a negative number.
    pub fn sqrt(&self, context: Context) -> Self {
        if self.is_zero() || self.is_negative() {
            return Self::zero();
        }
        // An even exponent, and two digits per digit of the root.
        let mut shift = (2 * context.precision as i64 + 4 - self.precision() as i64).max(0);
        if (self.exponent - shift) % 2 != 0 {
            shift += 1;
        }
        let radicand = &self.coefficient * pow10(shift as u64);
        let root = radicand.sqrt();
        let exponent = (self.exponent - shift) / 2;
        if &root * &root == radicand {
            return Self::normalized(root, exponent).round(context);
        }
        Self { coefficient: root * 10 + 1, exponent: exponent - 1 }.round(context)
    }

    /// Rounds to the significant digits of the context.
    pub fn round(&self, context: Context) -> Self {
        let excess = self.precision() as i64 - context.precision as i64;
        if excess <= 0 { Self::normalized(self.coefficient.clone(), self.exponent) } else { self.drop_digits(excess as u64, context.rounding) }
    }

    /// `toDecimalPlaces(places, rounding)`.
    pub fn round_places(&self, places: usize, rounding: Rounding) -> Self {
        let excess = -self.exponent - places as i64;
        if excess <= 0 { self.clone() } else { self.drop_digits(excess as u64, rounding) }
    }

    fn drop_digits(&self, count: u64, rounding: Rounding) -> Self {
        let divisor = pow10(count);
        let (mut quotient, remainder) = self.coefficient.div_rem(&divisor);
        let up = match rounding {
            Rounding::Down => false,
            _ => match (remainder.abs() * 2u8).cmp(&divisor) {
                Ordering::Greater => true,
                Ordering::Less => false,
                Ordering::Equal => rounding == Rounding::HalfUp || quotient.is_odd(),
            },
        };
        if up {
            quotient += if self.is_negative() { -1 } else { 1 };
        }
        Self::normalized(quotient, self.exponent + count as i64)
    }

    /// `plus`, `minus`, `times` and `div` with the defaults of decimal.js.
    pub fn plus(&self, other: &Self) -> Self {
        self.add(other).round(DEFAULT)
    }
    pub fn minus(&self, other: &Self) -> Self {
        self.sub(other).round(DEFAULT)
    }
    pub fn times(&self, other: &Self) -> Self {
        self.mul(other).round(DEFAULT)
    }
    pub fn divided_by(&self, other: &Self) -> Result<Self> {
        self.div(other, DEFAULT)
    }

    /// `toFixed()`: never exponential.
    pub fn to_fixed(&self) -> String {
        let digits = self.coefficient.magnitude().to_string();
        let sign = if self.is_negative() { "-" } else { "" };
        if self.exponent >= 0 {
            return format!("{sign}{digits}{}", "0".repeat(self.exponent as usize));
        }
        let places = self.decimal_places();
        let padded = format!("{digits:0>width$}", width = places + 1);
        let (whole, fraction) = padded.split_at(padded.len() - places);
        format!("{sign}{whole}.{fraction}")
    }

    /// The value as unsigned integer of at most 64 bit.
    pub fn to_u64(&self) -> Option<u64> {
        self.to_bigint()?.to_u64()
    }

    pub fn to_i64(&self) -> Option<i64> {
        self.to_bigint()?.to_i64()
    }
}

impl fmt::Display for Decimal {
    /// `toString()`: exponential below 1e-6 and from 1e21 on.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let digits = self.coefficient.magnitude().to_string();
        let sign = if self.is_negative() { "-" } else { "" };
        write!(f, "{sign}{}", notation(&digits, self.magnitude() as i32, -7, 21))
    }
}

impl PartialOrd for Decimal {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

impl Ord for Decimal {
    fn cmp(&self, other: &Self) -> Ordering {
        let (a, b, _) = self.aligned(other);
        a.cmp(&b)
    }
}

impl From<i64> for Decimal {
    fn from(value: i64) -> Self {
        Self::new(value, 0)
    }
}

impl From<u64> for Decimal {
    fn from(value: u64) -> Self {
        Self::new(value, 0)
    }
}

impl From<BigUint> for Decimal {
    fn from(value: BigUint) -> Self {
        Self::new(BigInt::from(value), 0)
    }
}

/// decimal.js serializes a Decimal as its text.
impl From<&Decimal> for Value {
    fn from(value: &Decimal) -> Self {
        Value::String(value.to_string())
    }
}

impl From<Decimal> for Value {
    fn from(value: Decimal) -> Self {
        Value::from(&value)
    }
}

/// Whether two JSON numbers or decimal texts are equal. Anything else,
/// including a missing value, is never equal.
pub fn same_decimal(left: Option<&Value>, right: Option<&Value>) -> bool {
    match (left.map(Decimal::from_json), right.map(Decimal::from_json)) {
        (Some(Ok(left)), Some(Ok(right))) => left == right,
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(text: &str) -> Decimal {
        Decimal::parse(text).unwrap()
    }

    #[test]
    fn notation_matches_decimal_js() {
        for (input, text, fixed) in [
            ("1.500", "1.5", "1.5"), ("-0", "0", "0"), ("1e21", "1e+21", "1000000000000000000000"),
            ("123e-9", "1.23e-7", "0.000000123"), ("0.000001", "0.000001", "0.000001"),
            (".5", "0.5", "0.5"), ("5.", "5", "5"), ("-1200", "-1200", "-1200"),
        ] {
            assert_eq!(d(input).to_string(), text);
            assert_eq!(d(input).to_fixed(), fixed);
        }
        for bad in ["", " 1", "1 ", "1,5", "abc", "NaN", "Infinity", "1e999999999", "--1", "+-1"] {
            assert!(Decimal::parse(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn arithmetic_is_exact_until_asked_to_round() {
        assert_eq!(d("0.1").add(&d("0.2")), d("0.3"));
        assert_eq!(d("1").divided_by(&d("3")).unwrap().to_string(), "0.33333333333333333333");
        assert_eq!(d("2").divided_by(&d("3")).unwrap().to_string(), "0.66666666666666666667");
        assert_eq!(d("-2").divided_by(&d("3")).unwrap().to_string(), "-0.66666666666666666667");
        assert_eq!(d("116765").sub(&d("110281")).scale10(-1).mul(&d("3600")), d("2334240"));
        assert!(d("1").divided_by(&Decimal::zero()).is_err());
    }

    #[test]
    fn square_roots() {
        assert_eq!(d("2").sqrt(DEFAULT).to_string(), "1.4142135623730950488");
        assert_eq!(d("0.025").sqrt(DEFAULT).to_string(), "0.1581138830084189666");
        assert_eq!(d("1296e6").sqrt(DEFAULT), d("36000"));
        assert_eq!(d("0.0625").sqrt(DEFAULT), d("0.25"));
        assert_eq!(Decimal::zero().sqrt(DEFAULT), Decimal::zero());
    }

    #[test]
    fn rounding_modes() {
        let even = Context { precision: 2, rounding: Rounding::HalfEven };
        assert_eq!(d("1.25").round(even), d("1.2"));
        assert_eq!(d("1.35").round(even), d("1.4"));
        assert_eq!(d("1.25").round(Context { precision: 2, ..DEFAULT }), d("1.3"));
        assert_eq!(d("-1.25").round_places(1, Rounding::HalfUp), d("-1.3"));
        // 0.125 + a tiny remainder is above the tie.
        assert_eq!(d("1").div(&d("7.9999999999999999999"), even).unwrap(), d("0.13"));
    }

    #[test]
    fn ordering_ignores_the_spelling() {
        assert!(d("1e3") == d("1000") && d("-2") < d("-1") && d("0.5") > d("0.49999"));
    }
}
