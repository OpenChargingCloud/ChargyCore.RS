/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Texts for people.

use crate::bytes::to_int32;
use crate::time;

/// `Montag, 28. Dez 2026 02:17:00 Uhr` for German, English otherwise.
pub fn utc_to_human(timestamp: &str, language: &str) -> String {
    const DE: ([&str; 7], [&str; 12]) = (
        ["Donnerstag", "Freitag", "Samstag", "Sonntag", "Montag", "Dienstag", "Mittwoch"],
        ["Jan", "Feb", "März", "Apr", "Mai", "Juni", "Juli", "Aug", "Sept", "Okt", "Nov", "Dez"],
    );
    const EN: ([&str; 7], [&str; 12]) = (
        ["Thursday", "Friday", "Saturday", "Sunday", "Monday", "Tuesday", "Wednesday"],
        ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"],
    );
    let Some(milliseconds) = time::parse_date(&timestamp.replace(',', ".")) else {
        return "Invalid date".into();
    };
    let german = language.to_lowercase().starts_with("de");
    let (weekdays, months) = if german { DE } else { EN };
    let days = milliseconds.div_euclid(86_400_000);
    let (year, month, day) = time::civil_from_days(days);
    let clock = &time::to_iso_string(milliseconds)[11..19];
    let suffix = if german { " Uhr" } else { "" };
    format!("{}, {day}. {} {year} {clock}{suffix}", weekdays[days.rem_euclid(7) as usize], months[month as usize - 1])
}

/// Groups of eight characters: `01234567 89abcdef`.
pub fn groups(text: &str) -> String {
    let chars: Vec<char> = text.chars().collect();
    chars.chunks(8).map(String::from_iter).collect::<Vec<_>>().join(" ")
}

/// The lowest eight bits of a hexadecimal number.
pub fn hex_to_binary(hex: &str) -> String {
    match u64::from_str_radix(hex, 16) {
        Ok(value) => format!("{:08b}", value as u8),
        Err(_) => "00000NaN".into(),
    }
}

pub fn hex32(value: f64) -> String {
    format!("{:08X}", to_int32(value))
}

/// The name of a measurement in German, the language of the calibration law.
pub fn measurement_name(name: &str) -> &str {
    match name {
        "ENERGY_TOTAL" => "Bezogene Energiemenge",
        "ENERGY_DISCHARGED" => "Rückgespeiste Energiemenge",
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn human_dates() {
        assert_eq!(utc_to_human("2026-12-28T02:17:00+01:00", "de-DE"), "Montag, 28. Dez 2026 01:17:00 Uhr");
        assert_eq!(utc_to_human("2019-06-26T08:57:44,337+0000", "en"), "Wednesday, 26. Jun 2019 08:57:44");
        assert_eq!(utc_to_human("yesterday", "en"), "Invalid date");
        assert_eq!(groups("0123456789"), "01234567 89");
        assert_eq!(hex_to_binary("108"), "00001000");
    }
}
