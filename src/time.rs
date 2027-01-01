/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Points in time, read the way `Date.parse` reads them.

use crate::error::{Error, Result};

/// Time zone of the energy meters: German calibration law, so Europe/Berlin.
/// The rule below is the one of the European Union since 1996, which is older
/// than any signed charging session.
pub fn meter_offset_minutes(unix_seconds: i64) -> i64 {
    let (year, ..) = civil_from_days(unix_seconds.div_euclid(86_400));
    // Daylight saving time starts and ends on the last Sunday at 01:00 UTC.
    let last_sunday = |month: i64| {
        let last = days_from_civil(year, month, 31);
        // 1970-01-01 was a Thursday.
        (last - (last + 4).rem_euclid(7)) * 86_400 + 3_600
    };
    if (last_sunday(3)..last_sunday(10)).contains(&unix_seconds) { 120 } else { 60 }
}

pub fn days_from_civil(year: i64, month: i64, day: i64) -> i64 {
    let y = if month <= 2 { year - 1 } else { year };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let doy = (153 * ((month + 9) % 12) + 2) / 5 + day - 1;
    era * 146_097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719_468
}

pub fn civil_from_days(days: i64) -> (i64, i64, i64) {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    (yoe + era * 400 + i64::from(month <= 2), month, doy - (153 * mp + 2) / 5 + 1)
}

fn days_in_month(year: i64, month: i64) -> i64 {
    let (y, m) = if month == 12 { (year + 1, 1) } else { (year, month + 1) };
    days_from_civil(y, m, 1) - days_from_civil(year, month, 1)
}

/// What a timestamp says about its offset to UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Offset {
    Utc,
    Minutes(i64),
    /// No offset at all. Such a time is read as UTC on every host, so that the
    /// result does not depend on the computer that verifies.
    Missing,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Instant {
    pub unix_milliseconds: i64,
    pub offset: Offset,
}

impl Instant {
    pub fn unix_seconds(&self) -> i64 {
        self.unix_milliseconds.div_euclid(1_000)
    }
}

/// `Date.parse(text)` in milliseconds.
pub fn parse_date(text: &str) -> Option<i64> {
    parse_instant(text).map(|instant| instant.unix_milliseconds)
}

/// ISO 8601 with `T` or a space, an optional fraction and an optional offset
/// with or without a colon. A date alone is midnight UTC.
pub fn parse_instant(text: &str) -> Option<Instant> {
    let b = text.trim().as_bytes();
    let digits = |from: usize, len: usize| -> Option<i64> {
        let part = b.get(from..from + len)?;
        part.iter().all(u8::is_ascii_digit).then(|| part.iter().fold(0, |n, c| n * 10 + i64::from(c - b'0')))
    };
    let year = digits(0, 4)?;
    let (month, day, mut at) = match (b.get(4), b.get(7)) {
        (None, _) => (1, 1, 4),
        (Some(b'-'), None) => (digits(5, 2)?, 1, 7),
        (Some(b'-'), Some(b'-')) => (digits(5, 2)?, digits(8, 2)?, 10),
        _ => return None,
    };
    // V8 checks the day against 31 only and lets February 30 become March 1.
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let midnight = days_from_civil(year, month, 1) + day - 1;
    if at == b.len() {
        return Some(Instant { unix_milliseconds: midnight * 86_400_000, offset: Offset::Utc });
    }
    if at != 10 || !matches!(b[at], b'T' | b't' | b' ') || b.get(13) != Some(&b':') {
        return None;
    }
    let (hour, minute) = (digits(11, 2)?, digits(14, 2)?);
    at = 16;
    let (mut second, mut milliseconds) = (0, 0);
    if b.get(at) == Some(&b':') {
        second = digits(17, 2)?;
        at = 19;
        if b.get(at) == Some(&b'.') {
            let fraction = b[at + 1..].iter().take_while(|c| c.is_ascii_digit()).count();
            if fraction == 0 {
                return None;
            }
            milliseconds = (0..3).fold(0, |n, i| n * 10 + if i < fraction { i64::from(b[at + 1 + i] - b'0') } else { 0 });
            at += 1 + fraction;
        }
    }
    if hour > 24 || minute > 59 || second > 59 || (hour == 24 && (minute, second, milliseconds) != (0, 0, 0)) {
        return None;
    }
    let offset = match b.get(at) {
        None => Offset::Missing,
        Some(b'Z' | b'z') if at + 1 == b.len() => Offset::Utc,
        Some(sign @ (b'+' | b'-')) => {
            let hours = digits(at + 1, 2)?;
            let colon = usize::from(b.get(at + 3) == Some(&b':'));
            let minutes = digits(at + 3 + colon, 2)?;
            if at + 5 + colon != b.len() || hours > 23 || minutes > 59 {
                return None;
            }
            Offset::Minutes((hours * 60 + minutes) * if *sign == b'-' { -1 } else { 1 })
        }
        _ => return None,
    };
    let shift = if let Offset::Minutes(minutes) = offset { minutes } else { 0 };
    let seconds = midnight * 86_400 + hour * 3_600 + (minute - shift) * 60 + second;
    Some(Instant { unix_milliseconds: seconds * 1_000 + milliseconds, offset })
}

/// Whether the calendar has the day a timestamp starts with.
pub fn is_calendar_date(text: &str) -> bool {
    let part = |range: std::ops::Range<usize>| text.get(range).and_then(|s| s.parse::<i64>().ok());
    match (part(0..4), part(5..7), part(8..10)) {
        (Some(y), Some(m), Some(d)) => (1..=12).contains(&m) && (1..=days_in_month(y, m)).contains(&d),
        _ => false,
    }
}

/// Unix seconds and the offset a meter would have used for its local time: the
/// stated one, otherwise the one of [`meter_offset_minutes`].
pub fn meter_time(timestamp: &str) -> Result<(i64, i64)> {
    let instant = parse_instant(&timestamp.replace(',', "."))
        .ok_or_else(|| Error::new(format!("Invalid timestamp '{timestamp}'!")))?;
    let seconds = instant.unix_seconds();
    Ok((seconds, match instant.offset {
        Offset::Minutes(minutes) => minutes,
        _ => meter_offset_minutes(seconds),
    }))
}

/// `Date.prototype.toISOString()`.
pub fn to_iso_string(unix_milliseconds: i64) -> String {
    let seconds = unix_milliseconds.div_euclid(1_000);
    let (y, m, d) = civil_from_days(seconds.div_euclid(86_400));
    let s = seconds.rem_euclid(86_400);
    let ms = unix_milliseconds.rem_euclid(1_000);
    let year = if (0..=9999).contains(&y) { format!("{y:04}") } else { format!("{y:+07}") };
    format!("{year}-{m:02}-{d:02}T{:02}:{:02}:{:02}.{ms:03}Z", s / 3_600, s / 60 % 60, s % 60)
}

/// ISO 8601 without a fraction, in the given offset. `Z` for the offset zero.
pub fn format_unix_timestamp(unix_seconds: i64, offset_minutes: i64) -> String {
    let shifted = unix_seconds + offset_minutes * 60;
    let text = to_iso_string(shifted * 1_000);
    let text = text.trim_end_matches(".000Z");
    if offset_minutes == 0 {
        return format!("{text}Z");
    }
    let sign = if offset_minutes > 0 { '+' } else { '-' };
    format!("{text}{sign}{:02}:{:02}", offset_minutes.abs() / 60, offset_minutes.abs() % 60)
}

/// The same for a number from JSON. Without a usable number the text is
/// `Invalid date`.
pub fn format_timestamp(unix_seconds: Option<f64>, offset_minutes: f64) -> String {
    /// The range of a JavaScript `Date`.
    const MAX_SECONDS: f64 = 8.64e12;
    let offset = if offset_minutes.is_finite() { offset_minutes.trunc() } else { 0.0 };
    match unix_seconds {
        Some(seconds) if offset.abs() <= MAX_SECONDS && (seconds + offset * 60.0).abs() <= MAX_SECONDS => {
            format_unix_timestamp(seconds.floor() as i64, offset as i64)
        }
        _ => "Invalid date".into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_timestamps() {
        for (text, milliseconds) in [
            ("1970-01-01", 0), ("1970-01-01T00:00:01Z", 1_000), ("2019-06-26T08:57:44,337+00:00", -1),
            ("2019-06-26T08:57:44.337+00:00", 1_561_539_464_337), ("2019-06-26 10:57:44.3379+0200", 1_561_539_464_337),
            ("2018-07-24T11:27:04.135", 1_532_431_624_135), ("2020-02-29T24:00:00Z", 1_583_020_800_000),
        ] {
            assert_eq!(parse_date(text).unwrap_or(-1), milliseconds, "{text}");
        }
        for bad in ["", "abc", "2020-13-01", "2020-01-01T25:00:00Z", "2020-01-01T10:00:00+2", "2020-01-01T10:00:00Zx"] {
            assert_eq!(parse_date(bad), None, "{bad}");
        }
        assert_eq!(to_iso_string(1_561_539_464_337), "2019-06-26T08:57:44.337Z");
        assert!(is_calendar_date("2020-02-29") && !is_calendar_date("2021-02-29"));
    }

    #[test]
    fn meters_run_on_german_time() {
        let offset = |text| meter_time(text).unwrap().1;
        assert_eq!(offset("2021-03-28T00:59:59Z"), 60);
        assert_eq!(offset("2021-03-28T01:00:00Z"), 120);
        assert_eq!(offset("2021-10-31T00:59:59Z"), 120);
        assert_eq!(offset("2021-10-31T01:00:00Z"), 60);
        assert_eq!(offset("2021-10-31T01:00:00+05:30"), 330);
        assert_eq!(format_unix_timestamp(1_561_539_464, 120), "2019-06-26T10:57:44+02:00");
    }

    #[test]
    fn timestamps_with_an_offset() {
        for (seconds, offset, text) in [
            (1_561_563_200, 0, "2019-06-26T15:33:20Z"), (1_561_563_200, 120, "2019-06-26T17:33:20+02:00"),
            (1_561_563_200, -330, "2019-06-26T10:03:20-05:30"), (0, 60, "1970-01-01T01:00:00+01:00"), (-1, 0, "1969-12-31T23:59:59Z"),
        ] {
            assert_eq!(format_unix_timestamp(seconds, offset), text);
            assert_eq!(parse_date(text), Some(seconds * 1_000), "{text}");
        }
        assert_eq!(format_timestamp(Some(1.9), 0.0), "1970-01-01T00:00:01Z");
        for (seconds, offset) in [(None, 0.0), (Some(f64::NAN), 0.0), (Some(1e13), 0.0), (Some(0.0), 1e13)] {
            assert_eq!(format_timestamp(seconds, offset), "Invalid date", "{seconds:?} {offset}");
        }
    }

    /// Meters sign their local time. A record that does not state an offset
    /// comes from a German meter, wherever it is verified.
    #[test]
    fn local_time_of_meters() {
        let local = |text| meter_time(text).map(|(seconds, offset)| seconds + offset * 60).unwrap();
        assert_eq!(local("2019-02-19T08:47:50+01:00"), local("2019-02-19T08:47:50+05:00"));
        assert_ne!(local("2019-02-19T08:47:50+01:00"), local("2019-02-19T09:47:50+02:00"));
        assert_eq!(local("2019-02-19T07:47:50Z"), local("2019-02-19T08:47:50+01:00"));
        assert_eq!(local("2019-06-26T15:33:20Z"), local("2019-06-26T17:33:20+02:00"));
        assert_eq!(meter_time("2019-06-26T15:33:20Z").unwrap(), (1_561_563_200, 120));
        assert!(meter_time("yesterday").is_err());
    }
}
