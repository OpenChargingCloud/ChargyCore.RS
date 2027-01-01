/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! One changed character of a signed text is enough to lose the signature.

use std::ops::Range;

use super::ocmf::{parse_all, ExternalKey};
use super::testing;
use crate::i18n::I18n;
use crate::json::{JsonExt, Value};
use crate::model::{Parsed, Record};
use crate::Outcome;

const ALFEN: &str = include_str!("../../tests/fixtures/alfen/signed-negative-scale.alfen");
const OCMF: &str = include_str!("../../tests/fixtures/OCMF/OCMF-Testdata-01.ocmf");
const OCMF_KEY: &str = include_str!("../../tests/fixtures/OCMF/OCMF-Testdata-01_publicKey.txt");
const PCDF: &str = include_str!("../../tests/fixtures/pcdf/pcdf-valid-session-01.pcdf");

/// Always the same numbers (mulberry32), so that a failure can be repeated.
struct Random(u32);

impl Random {
    fn below(&mut self, limit: usize) -> usize {
        self.0 = self.0.wrapping_add(0x6d2b_79f5);
        let t = (self.0 ^ (self.0 >> 15)).wrapping_mul(1 | self.0);
        let t = t.wrapping_add((t ^ (t >> 7)).wrapping_mul(61 | t)) ^ t;
        ((u64::from(t ^ (t >> 14)) * limit as u64) >> 32) as usize
    }
}

fn mutated(text: &str, range: &Range<usize>, random: &mut Random) -> String {
    let at = range.start + random.below(range.len());
    let other = if text.as_bytes()[at] == b'0' { "1" } else { "0" };
    format!("{}{other}{}", &text[..at], &text[at + 1..])
}

fn ocmf(text: &str) -> Option<Record> {
    let key = ExternalKey { value: Some(OCMF_KEY.trim()), encoding: Some("hex") };
    match parse_all(&I18n::new(["en"]), &[text], &[key], &Value::Null) {
        Parsed::Record(record) => Some(record),
        Parsed::Failed(_) => None,
    }
}

fn file(text: &str) -> Option<Record> {
    match testing::verify(text) {
        Outcome::Record(record) => Some(record),
        _ => None,
    }
}

/// The status of the session, and whether any of its readings is signed.
fn claims(record: &Record) -> (bool, bool) {
    let session = testing::session(record);
    let is_valid = |result: &Value| result.str_at("status") == Some("ValidSignature");
    let readings = session.items("measurements").flat_map(|series| series.items("values"));
    (is_valid(&session["verificationResult"]), readings.into_iter().any(|reading| is_valid(&reading["result"])))
}

#[test]
fn changed_characters_never_verify() {
    let (ocmf_text, alfen, pcdf) = (OCMF.trim(), ALFEN.trim(), PCDF.trim());
    let payload = ocmf_text.find('|').unwrap() + 3..ocmf_text.rfind('|').unwrap() - 2;
    let signed = 10..pcdf.find("(SG:").unwrap() - 2;
    assert!(claims(&ocmf(ocmf_text).unwrap()).1);
    assert!(claims(&file(alfen).unwrap()).0);
    assert_eq!(claims(&file(pcdf).unwrap()), (true, true));
    let mut random = Random(0xc4a2_6102);
    let mut read = [0; 3];
    for _ in 0..60 {
        let text = mutated(ocmf_text, &payload, &mut random);
        if let Some(record) = ocmf(&text) {
            read[0] += 1;
            assert!(!claims(&record).1, "{text}");
        }
        // One of the two documents is still valid, but the session is not.
        let text = mutated(alfen, &(10..alfen.len() - 4), &mut random);
        if let Some(record) = file(&text) {
            read[1] += 1;
            assert!(!claims(&record).0, "{text}");
        }
        let text = mutated(pcdf, &signed, &mut random);
        if let Some(record) = file(&text) {
            read[2] += 1;
            assert_eq!(claims(&record), (false, false), "{text}");
        }
    }
    // Most of the changes can still be read, so that the signature decides.
    assert!(read[0] > 20 && read[2] > 10, "{read:?}");
}
