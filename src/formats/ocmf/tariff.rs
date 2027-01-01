/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The tariff text of the Bonner Eichrechtstage in the field `TT`, for example
//! `001;EUR;0;35;0;0`.

use std::sync::LazyLock;

use regex::Regex;

use crate::decimal::Decimal;
use crate::json::{json, number, ObjectBuilder, Value};

/// What a tariff text says, field by field and as a charging tariff.
#[derive(Debug)]
pub(super) struct Tariff {
    pub interpretation: Value,
    pub charging_tariff: Value,
}

fn cents(text: &str) -> Option<f64> {
    static NUMBER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^(?:0|[1-9][0-9]*)(?:\.[0-9]+)?$").expect("valid pattern"));
    text.parse().ok().filter(|cents: &f64| cents.is_finite() && NUMBER.is_match(text))
}

fn price(kind: &str, cents: f64, factor: i64, step_size: i64) -> Option<Value> {
    let euros = Decimal::from_f64(cents).ok()?.divided_by(&Decimal::from(100i64)).ok()?;
    Some(json!({ "type": kind, "price": Value::from(euros.times(&Decimal::from(factor))), "step_size": step_size }))
}

/// `None` when the text is a tariff designation of another kind.
pub(super) fn parse(text: &str) -> Option<Tariff> {
    let fields: Vec<&str> = text.split(';').collect();
    let [code, "EUR", fees @ ..] = fields.as_slice() else { return None };
    let fees = fees.iter().map(|fee| cents(fee)).collect::<Option<Vec<_>>>()?;
    let fields = |start_fee: f64| ObjectBuilder::new()
        .set("raw", text).set("code", *code).set("currency", "EUR").set("startFeeCents", number(start_fee));
    let flat = |start_fee: f64| price("FLAT", start_fee, 1, 1);
    let (interpretation, elements) = match (*code, fees.as_slice()) {
        ("001", &[start, energy, blocking, minute]) => (
            fields(start).set("energyFeeCentsPerKWh", number(energy)).set("blockingFeeCentsPerMinute", number(blocking))
                .set("blockingFeeStartMinute", number(minute)),
            json!([
                { "price_components": [flat(start)?, price("ENERGY", energy, 1, 1)?] },
                {
                    "price_components": [price("PARKING_TIME", blocking, 60, 60)?],
                    "restrictions": { "min_duration": number(minute * 60.0) },
                },
            ]),
        ),
        ("002", &[start, energy, blocking]) => (
            fields(start).set("energyFeeCentsPerKWh", number(energy)).set("blockingFeeCentsPerMinute", number(blocking))
                .set("blockingFeeStartsAfterCharging", true),
            json!([
                { "price_components": [flat(start)?, price("ENERGY", energy, 1, 1)?] },
                { "price_components": [price("PARKING_TIME", blocking, 60, 60)?] },
            ]),
        ),
        ("003", &[start, time]) => (
            fields(start).set("timeFeeCentsPerMinute", number(time)),
            json!([{ "price_components": [flat(start)?, price("TIME", time, 60, 60)?] }]),
        ),
        _ => return None,
    };
    Some(Tariff {
        interpretation: interpretation.build(),
        charging_tariff: json!({ "@id": text, "currency": "EUR", "elements": elements }),
    })
}

/// The tariffs of a session whose tariff changed, in the order they took
/// effect: `001;EUR;0;35;0;0|001;EUR;0;25;0;0`. A tariff that comes back is
/// written again, because its position belongs to a reading with `TX` = `T`.
/// `None` when one of them cannot be read.
pub fn parse_ocmf_tariff_texts(text: &str) -> Option<Vec<Value>> {
    text.split('|').map(|text| parse(text).map(|tariff| tariff.interpretation)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::stringify;

    #[test]
    fn the_three_profiles() {
        let tariff = parse("001;EUR;50;35.5;10;240").unwrap();
        assert_eq!(stringify(&tariff.interpretation), concat!(r#"{"raw":"001;EUR;50;35.5;10;240","code":"001","currency":"EUR","startFeeCents":50,"#,
            r#""energyFeeCentsPerKWh":35.5,"blockingFeeCentsPerMinute":10,"blockingFeeStartMinute":240}"#));
        assert_eq!(tariff.charging_tariff["elements"], json!([
            { "price_components": [{ "type": "FLAT", "price": "0.5", "step_size": 1 }, { "type": "ENERGY", "price": "0.355", "step_size": 1 }] },
            { "price_components": [{ "type": "PARKING_TIME", "price": "6", "step_size": 60 }], "restrictions": { "min_duration": 14400 } },
        ]));
        let tariff = parse("002;EUR;0;35;10").unwrap();
        assert_eq!(tariff.interpretation["blockingFeeStartsAfterCharging"], true);
        assert!(tariff.charging_tariff["elements"][1].get("restrictions").is_none());
        let tariff = parse("003;EUR;100;5").unwrap();
        assert_eq!(tariff.charging_tariff["elements"][0]["price_components"][1], json!({ "type": "TIME", "price": "3", "step_size": 60 }));
    }

    #[test]
    fn other_texts_are_no_tariffs() {
        for text in ["", "001", "001;USD;0;35;0;0", "001;EUR;0;35;0", "002;EUR;0;35;0;0", "003;EUR;0;35;0", "004;EUR;0;0", "001;EUR;-1;35;0;0",
                     "001;EUR;+1;35;0;0", "001;EUR;01;35;0;0", "001;EUR;.5;35;0;0", "001;EUR;1e3;35;0;0", "001;EUR;1,5;35;0;0", "001;EUR; 1;35;0;0"] {
            assert!(parse(text).is_none(), "{text}");
        }
    }

    #[test]
    fn changed_tariffs() {
        let tariffs = parse_ocmf_tariff_texts("001;EUR;0;35;0;0|001;EUR;0;25;0;0|001;EUR;0;35;0;0").unwrap();
        assert_eq!(tariffs.iter().map(|tariff| tariff["energyFeeCentsPerKWh"].clone()).collect::<Vec<_>>(), [35, 25, 35]);
        assert_eq!(parse_ocmf_tariff_texts("002;EUR;0;35;10").unwrap().len(), 1);
        assert!(parse_ocmf_tariff_texts("001;EUR;0;35;0;0|").is_none());
    }
}
