/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Splits the documents of a file into charging transactions.

use std::collections::HashSet;

use super::document::Document;
use crate::json::{JsonExt, Value};
use crate::session_checks::OCMF_STOP_CODES;
use crate::time::parse_date;

/// The time of a reading. A text that is no time still equals itself.
#[derive(Clone, PartialEq)]
enum Moment {
    At(i64),
    Text(String),
}

fn moment(timestamp: Option<&Value>) -> Option<Moment> {
    let text = timestamp?.as_str()?.split(' ').next().unwrap_or_default();
    Some(parse_date(&text.replacen(',', ".", 1)).map_or_else(|| Moment::Text(text.into()), Moment::At))
}

/// `T12` is number 12 of the transaction counter, `F12` of the fiscal one.
fn counter(document: &Document, context: char) -> Option<u64> {
    let paging = document.payload.str_at("PG")?;
    let digits = paging.strip_prefix([context, context.to_ascii_uppercase()])?;
    let counter = digits.parse().ok().filter(|_| digits.bytes().all(|b| b.is_ascii_digit()))?;
    (counter < 1 << 53).then_some(counter)
}

struct Facts {
    index: usize,
    counter: u64,
    first: i64,
    /// A reading states its place in the transaction.
    marked: bool,
    begin: Option<Moment>,
    stop: Option<Moment>,
}

impl Facts {
    fn of(index: usize, counter: u64, readings: &[Value]) -> Self {
        let mut facts = Self { index, counter, first: 0, marked: false, begin: None, stop: None };
        let mut first = None;
        for reading in effective_readings(readings) {
            let at = moment(reading.get("TM"));
            if let (None, Some(Moment::At(at))) = (first, &at) {
                first = Some(*at);
            }
            let Some(code) = reading.get("TX") else { continue };
            facts.marked = true;
            if code == "B" {
                facts.begin = facts.begin.or(at);
            } else if OCMF_STOP_CODES.iter().any(|stop| code == stop) {
                facts.stop = at;
            }
        }
        facts.first = first.unwrap_or(0);
        facts
    }
}

const FIELDS: [&str; 10] = ["TM", "TX", "RV", "RI", "RU", "RT", "CL", "EI", "EF", "ST"];

/// The fields of a reading.
#[derive(Clone, Copy, Default)]
pub(super) struct Reading<'a>([Option<&'a Value>; FIELDS.len()]);

impl<'a> Reading<'a> {
    pub fn get(&self, field: &str) -> Option<&'a Value> {
        self.0[FIELDS.iter().position(|known| *known == field)?]
    }

    pub fn str(&self, field: &str) -> Option<&'a str> {
        self.get(field)?.as_str()
    }
}

/// The readings of a document with all their fields. A field that equals the
/// one of the reading before may be omitted.
pub(super) fn effective_readings(readings: &[Value]) -> impl Iterator<Item = Reading<'_>> {
    readings.iter().scan(Reading::default(), |fields, reading| {
        for (field, name) in fields.0.iter_mut().zip(FIELDS) {
            *field = reading.get(name).or(*field);
        }
        Some(*fields)
    })
}

#[derive(Default)]
struct Transaction {
    documents: Vec<usize>,
    counters: HashSet<u64>,
    begin: Option<Moment>,
    stop: Option<Moment>,
    /// One document states both the begin and the end.
    whole: bool,
}

impl Transaction {
    fn includes(&self, document: &Facts) -> bool {
        if !document.marked {
            return true;
        }
        // Some vendors use the counter as the number of the transaction.
        if self.counters.contains(&document.counter) {
            return document.begin.is_none() || self.begin.is_none() || document.begin == self.begin;
        }
        // The start reading may be signed again together with the end. Two
        // documents that state a whole transaction each are two transactions,
        // even when a clock that was never set gives both the same times.
        if document.begin.is_some() {
            return self.begin == document.begin && (self.stop.is_none() || (!self.whole && self.stop == document.stop));
        }
        self.stop.is_none() || self.stop == document.stop
    }
}

/// Splits the documents of one gateway, meter and user into transactions.
///
/// The signed counter gives the order, since it rises with every document
/// while a clock may be unset. A transaction starts with its begin reading, or
/// with a document after the end of the previous one, whose begin is then
/// missing. The documents of a transaction keep their given order, and the
/// transactions follow their first document.
pub(super) fn split(documents: &[Document], group: Vec<usize>) -> Vec<Vec<usize>> {
    let (mut facts, mut fiscal) = (Vec::new(), Vec::new());
    for &index in &group {
        let document = &documents[index];
        match (counter(document, 't'), document.payload.arr_at("RD")) {
            (Some(counter), Some(readings)) => facts.push(Facts::of(index, counter, readings)),
            _ if counter(document, 'f').is_some() => fiscal.push(index),
            // Without a readable counter there is no order. The parser of the
            // session names the fault.
            _ => return vec![group],
        }
    }
    facts.sort_by_key(|facts| (facts.counter, facts.first, facts.index));

    let mut transactions: Vec<Transaction> = Vec::new();
    for document in facts {
        if !transactions.last().is_some_and(|transaction| transaction.includes(&document)) {
            transactions.push(Transaction::default());
        }
        let Some(transaction) = transactions.last_mut() else { continue };
        transaction.documents.push(document.index);
        transaction.counters.insert(document.counter);
        transaction.whole |= document.begin.is_some() && document.stop.is_some();
        transaction.begin = transaction.begin.take().or(document.begin);
        transaction.stop = document.stop.or(transaction.stop.take());
    }
    // Fiscal readings refer to no transaction. Next to several they stay on
    // their own.
    if transactions.len() < 2 {
        return vec![group];
    }
    let mut groups: Vec<Vec<usize>> = transactions.into_iter().map(|transaction| transaction.documents).collect();
    groups.iter_mut().for_each(|group| group.sort_unstable());
    groups.extend((!fiscal.is_empty()).then_some(fiscal));
    groups.sort_by_key(|group| group.first().copied());
    groups
}
