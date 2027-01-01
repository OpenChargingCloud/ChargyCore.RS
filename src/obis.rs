/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! OBIS codes: which register of a meter a reading comes from.

use std::sync::LazyLock;

use regex::Regex;

use crate::error::{bail, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnergyDirection {
    /// From the grid into the vehicle.
    Charge,
    /// From the vehicle into the grid.
    Discharge,
}

/// `0100011100ff` → `1-0:1.17.0*255`.
pub fn parse_obis(hex: &str) -> Result<String> {
    let group = |i: usize| hex.get(i * 2..i * 2 + 2).and_then(|s| u8::from_str_radix(s, 16).ok())
        .map_or_else(|| "NaN".to_string(), |n| n.to_string());
    if hex.chars().count() != 12 {
        bail!("Invalid OBIS number '{hex}'!");
    }
    Ok(format!("{}-{}:{}.{}.{}*{}", group(0), group(1), group(2), group(3), group(4), group(5)))
}

static OBIS: LazyLock<Regex> = LazyLock::new(||
    Regex::new(r"(([0-9]+)-)?(([0-9]+):)?(([0-9]+)\.)([0-9]+)(\.([0-9]+))?(\*([0-9]+))?").expect("valid pattern"));
/// The groups of [`OBIS`] with the six numbers.
const NUMBERS: [usize; 6] = [2, 4, 6, 7, 9, 11];

/// Whether [`obis_to_hex`] encodes the complete text, without an ignored rest.
pub fn is_whole_obis(obis: &str) -> bool {
    OBIS.captures(obis).is_some_and(|groups| &groups[0] == obis
        && NUMBERS.iter().all(|&i| groups.get(i).is_none_or(|number| number.as_str().parse::<u8>().is_ok())))
}

/// `1-0:1.17.0*255` → `0100011100ff`. Missing groups are zero.
pub fn obis_to_hex(obis: &str) -> String {
    match OBIS.captures(obis) {
        None => "000000000000".into(),
        Some(groups) => NUMBERS.iter().map(|&i| {
            let number: u64 = groups.get(i).and_then(|m| m.as_str().parse().ok()).unwrap_or(0);
            format!("{number:02x}")
        }).collect(),
    }
}

/// The direction of a register for active energy, or `None` for any other one.
pub fn energy_direction(obis: &str) -> Option<EnergyDirection> {
    static TEXT: LazyLock<Regex> = LazyLock::new(||
        Regex::new(r"^(?:1-(?:[0-9]+|b):|0:)?([12])\.8\.0(?:\*[0-9]+)?$").expect("valid pattern"));
    static HEX: LazyLock<Regex> = LazyLock::new(||
        Regex::new(r"(?i)^01[0-9a-f]{2}0([12])0800[0-9a-f]{2}$").expect("valid pattern"));
    if let Some(groups) = TEXT.captures(obis).or_else(|| HEX.captures(obis)) {
        return Some(if &groups[1] == "1" { EnergyDirection::Charge } else { EnergyDirection::Discharge });
    }
    matches!(obis, "1-0:1.17.0*255" | "1-0:152.8.0*255" | "01-00:98.08.00.FF").then_some(EnergyDirection::Charge)
}

pub fn measurement_name(obis: &str) -> String {
    match energy_direction(obis) {
        Some(EnergyDirection::Charge) => "ENERGY_TOTAL".into(),
        Some(EnergyDirection::Discharge) => "ENERGY_DISCHARGED".into(),
        None if obis == "1-0:1.7.0*255" => "Total Real Power".into(),
        None => obis.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn codes() {
        assert_eq!(parse_obis("0100011100ff").unwrap(), "1-0:1.17.0*255");
        assert_eq!(obis_to_hex("1-0:1.17.0*255"), "0100011100ff");
        assert_eq!(obis_to_hex("1.8.0"), "000001080000");
        assert_eq!(energy_direction("1-0:2.8.0*255"), Some(EnergyDirection::Discharge));
        assert_eq!(energy_direction("1-b:1.8.0"), Some(EnergyDirection::Charge));
        assert_eq!(energy_direction("1-0:1.7.0*255"), None);
        assert_eq!(measurement_name("1-0:1.7.0*255"), "Total Real Power");
    }

    #[test]
    fn registers_for_active_energy() {
        for (name, codes) in [
            ("ENERGY_TOTAL", &["1.8.0", "0:1.8.0", "1-b:1.8.0", "1-0:1.8.0", "1-0:1.8.0*198", "0100010800ff", "01-00:98.08.00.FF",
                               "1-0:152.8.0*255", "1-0:1.17.0*255"][..]),
            ("ENERGY_DISCHARGED", &["2.8.0", "0:2.8.0", "1-b:2.8.0", "1-0:2.8.0*255", "0100020800FF"]),
        ] {
            codes.iter().for_each(|code| assert_eq!(measurement_name(code), name, "{code}"));
        }
        // Another tariff, another medium, or something around it.
        for code in ["1-b:1.8.1", "1-b:1.9.0", "1-b:1.8.0*", "7-0:1.8.0", "7:1.8.0", "prefix:1.8.0", "1-b:1.8.0*255suffix", "0700010800ff", ""] {
            assert_eq!((energy_direction(code), measurement_name(code).as_str()), (None, code), "{code}");
        }
        assert!(parse_obis("0100010800").is_err() && parse_obis("0100010800ff00").is_err());
    }
}
