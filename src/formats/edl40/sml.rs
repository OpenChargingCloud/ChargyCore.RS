/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Smart Message Language (BSI TR-03109-1), as far as meters need it to answer
//! `GetList`.

use num_bigint::{BigInt, Sign};
use num_traits::ToPrimitive;

use crate::bytes::{from_base32, from_base64, from_hex};
use crate::error::{bail, Error, Result};

/// Real messages have less than ten levels.
const MAX_DEPTH: usize = 64;
const ESCAPE: [u8; 4] = [0x1b; 4];
const GET_LIST_RESPONSE: f64 = 1793.0;

#[derive(Debug, Clone, PartialEq)]
pub(super) enum Sml {
    Octets(Vec<u8>),
    Integer(BigInt),
    List(Vec<Sml>),
    /// An absent value, the end of a message or a boolean.
    Other,
}

impl Sml {
    pub fn octets(&self) -> Option<&[u8]> {
        if let Self::Octets(bytes) = self { Some(bytes) } else { None }
    }

    pub fn integer(&self) -> Option<&BigInt> {
        if let Self::Integer(value) = self { Some(value) } else { None }
    }

    pub fn number(&self) -> Option<f64> {
        self.integer()?.to_f64()
    }

    /// A member of a list.
    fn at(&self, index: usize) -> &Sml {
        self.items().get(index).unwrap_or(&Self::Other)
    }

    fn items(&self) -> &[Sml] {
        if let Self::List(items) = self { items } else { &[] }
    }

    /// The last integer, however deep it is nested.
    pub fn last_integer(&self) -> Option<&BigInt> {
        self.integer().or_else(|| self.items().iter().rev().find_map(Self::last_integer))
    }
}

pub(super) struct Time {
    /// Unix time.
    pub timestamp: f64,
    pub offset_minutes: f64,
}

pub(super) struct Entry {
    pub name: Option<Vec<u8>>,
    pub status: Option<BigInt>,
    pub time: Option<Time>,
    pub unit: f64,
    pub scaler: f64,
    pub value: Sml,
    pub signature: Vec<u8>,
}

/// The answer of a meter.
pub(super) struct GetListResponse {
    pub server_id: Vec<u8>,
    pub list_name: Option<Vec<u8>>,
    pub entries: Vec<Entry>,
    pub signature: Vec<u8>,
}

impl GetListResponse {
    pub fn entry(&self, obis: [u8; 6]) -> Option<&Entry> {
        self.entries.iter().find(|entry| entry.name.as_deref() == Some(&obis))
    }
}

/// Decodes a text whose encoding is unknown. The first encoding that leads to
/// an answer of a meter is the right one.
pub(super) fn decode(text: &str) -> Result<GetListResponse> {
    let compact: String = text.split_whitespace().collect();
    let base64 = || {
        let digits = compact.trim_end_matches('=');
        let valid = compact.len().is_multiple_of(4) && compact.len() - digits.len() <= 2
            && digits.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'+' || b == b'/');
        if valid { Ok(from_base64(&compact)) } else { Err(Error::new("Invalid base64 data")) }
    };
    [from_base32(&compact.to_uppercase()), base64(), from_hex(&compact)].into_iter().flatten()
        .find_map(|bytes| find_answer(&messages(&strip_transport(&bytes)).ok()?))
        .ok_or_else(|| Error::new("No verifiable SML data found"))
}

/// Removes the frame of the serial line, if there is one.
fn strip_transport(raw: &[u8]) -> Vec<u8> {
    const START: [u8; 8] = [0x1b, 0x1b, 0x1b, 0x1b, 1, 1, 1, 1];
    let Some(start) = raw.windows(START.len()).position(|window| window == START) else { return raw.to_vec() };
    let mut rest = &raw[start + START.len()..];
    let mut out = Vec::with_capacity(rest.len());
    while let [first, after @ ..] = rest {
        match rest.strip_prefix(&ESCAPE) {
            Some([0x1a, ..]) => break,
            Some(escaped) if escaped.starts_with(&ESCAPE) => {
                out.extend(ESCAPE);
                rest = &escaped[ESCAPE.len()..];
            }
            _ => {
                out.push(*first);
                rest = after;
            }
        }
    }
    out
}

/// One value and the bytes behind it.
fn read(bytes: &[u8], depth: usize) -> Result<(Sml, &[u8])> {
    let incomplete = || Error::new("Unexpected end of SML data");
    let (&first, mut rest) = bytes.split_first().ok_or_else(incomplete)?;
    if first <= 1 {
        return Ok((Sml::Other, rest));
    }
    let mut length = usize::from(first & 0x0f);
    let (mut header, mut more) = (1, first & 0x80 != 0);
    while more {
        let (&next, after) = rest.split_first().ok_or_else(incomplete)?;
        length = length << 4 | usize::from(next & 0x0f);
        // Every item of a list and every byte of a value takes at least one
        // byte, so no valid length exceeds the data.
        if length > bytes.len() {
            bail!("Invalid SML length");
        }
        header += 1;
        more = next & 0x80 != 0;
        rest = after;
    }
    let kind = first >> 4 & 7;
    if kind == 7 {
        if depth == 0 {
            bail!("The SML data is nested too deeply");
        }
        let mut items = Vec::new();
        for _ in 0..length {
            let (item, after) = read(rest, depth - 1)?;
            items.push(item);
            rest = after;
        }
        return Ok((Sml::List(items), rest));
    }
    // The length includes the bytes that state it.
    let length = length.checked_sub(header).ok_or_else(|| Error::new("Invalid SML length"))?;
    let (data, rest) = rest.split_at_checked(length).ok_or_else(incomplete)?;
    let value = match kind {
        0 => Sml::Octets(data.to_vec()),
        4 => Sml::Other,
        5 => Sml::Integer(BigInt::from_signed_bytes_be(data)),
        6 => Sml::Integer(BigInt::from_bytes_be(Sign::Plus, data)),
        _ => bail!("Unknown SML type {kind}"),
    };
    Ok((value, rest))
}

fn messages(mut bytes: &[u8]) -> Result<Vec<Sml>> {
    let mut messages = Vec::new();
    while !bytes.is_empty() {
        let (message, rest) = read(bytes, MAX_DEPTH)?;
        messages.push(message);
        bytes = rest;
    }
    Ok(messages)
}

fn find_answer(messages: &[Sml]) -> Option<GetListResponse> {
    messages.iter().map(|message| message.at(3)).filter(|body| body.at(0).number() == Some(GET_LIST_RESPONSE))
        .find_map(|body| answer(body.at(1)))
}

fn answer(body: &Sml) -> Option<GetListResponse> {
    let Sml::List(entries) = body.at(4) else { return None };
    Some(GetListResponse {
        server_id: body.at(1).octets()?.to_vec(),
        list_name: body.at(2).octets().map(<[u8]>::to_vec),
        entries: entries.iter().filter(|entry| matches!(entry, Sml::List(_))).map(|entry| Entry {
            name: entry.at(0).octets().map(<[u8]>::to_vec),
            status: entry.at(1).integer().cloned(),
            time: time(entry.at(2)),
            unit: entry.at(3).number().unwrap_or(0.0),
            scaler: entry.at(4).number().unwrap_or(0.0),
            value: entry.at(5).clone(),
            signature: entry.at(6).octets().unwrap_or_default().to_vec(),
        }).collect(),
        signature: body.at(5).octets()?.to_vec(),
    })
}

/// A seconds index, a timestamp, or a timestamp with the offsets of the time
/// zone and of the summer time.
fn time(value: &Sml) -> Option<Time> {
    let [kind, body, ..] = value.items() else { return None };
    let number = |value: &Sml| value.number().unwrap_or(0.0);
    match (number(kind) as i64, body) {
        (1 | 2, _) => Some(Time { timestamp: number(body), offset_minutes: 0.0 }),
        (3, Sml::List(parts)) if parts.len() >= 3 =>
            Some(Time { timestamp: number(&parts[0]), offset_minutes: number(&parts[1]) + number(&parts[2]) }),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn values() {
        assert_eq!(read(&[0x53, 0xff, 0xfe, 9], 1).unwrap(), (Sml::Integer((-2).into()), &[9][..]));
        assert_eq!(read(&[0x63, 0xff, 0xfe], 1).unwrap().0, Sml::Integer(65534.into()));
        // A length of two bytes: 0x12 bytes in total.
        let long = [&[0x81, 0x02][..], &[7; 16]].concat();
        assert_eq!(read(&long, 1).unwrap().0, Sml::Octets(vec![7; 16]));
        assert_eq!(read(&[0x72, 0x01, 0x42, 1], 1).unwrap().0, Sml::List(vec![Sml::Other, Sml::Other]));
    }

    #[test]
    fn malformed_values() {
        let huge = [0xf7, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x0f, 1];
        // Lengths of more than 32 bits, whose lower ones would fit.
        let long_list = [0xf1, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x00, 0x52, 0x42];
        let long_value = [0x81, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x0c, 0xaa, 0xbb];
        for bytes in [&[][..], &[0x05, 1], &[0x80], &[0x80, 0x00], &[0x22, 1], &[0x7f, 1], &huge, &long_list, &long_value] {
            assert!(read(bytes, 3).is_err(), "{bytes:?}");
        }
        assert!(messages(&[0x71; 100_000]).is_err());
        let nested = |depth| [vec![0x71; depth], vec![1]].concat();
        assert!(messages(&nested(64)).is_ok() && messages(&nested(65)).is_err());
    }

    #[test]
    fn transport_frame() {
        let frame = |inner: &[u8]| [&[9, 0x1b, 0x1b, 0x1b, 0x1b, 1, 1, 1, 1][..], inner, &[0x1b, 0x1b, 0x1b, 0x1b, 0x1a, 0, 1, 2]].concat();
        assert_eq!(strip_transport(&frame(&[1, 2, 3])), [1, 2, 3]);
        assert_eq!(strip_transport(&frame(&[&[5][..], &[0x1b; 8], &[6]].concat())), [5, 0x1b, 0x1b, 0x1b, 0x1b, 6]);
        assert_eq!(strip_transport(&[1, 2]), [1, 2]);
    }
}
