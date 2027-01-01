/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Hexadecimal, Base64 and the byte buffers of signed meter data sets.

use base64::alphabet;
use base64::engine::{general_purpose::STANDARD, DecodePaddingMode, GeneralPurpose, GeneralPurposeConfig};
use base64::Engine as _;
use sha2::{Digest, Sha256, Sha384, Sha512};

use crate::decimal::Decimal;
use crate::error::{bail, Result};
use crate::time;

pub fn to_hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::with_capacity(bytes.len() * 2), |mut hex, byte| {
        let _ = write!(hex, "{byte:02x}");
        hex
    })
}

/// Strict decoder. White space is ignored.
pub fn from_hex(hex: &str) -> Result<Vec<u8>> {
    let clean: Vec<u8> = hex.chars().filter(|c| !c.is_whitespace()).map(|c| u8::try_from(c).unwrap_or(0xff)).collect();
    if !clean.len().is_multiple_of(2) {
        bail!("Hex strings must have even length!");
    }
    let nibble = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    clean.chunks(2).map(|pair| Some(nibble(pair[0])? << 4 | nibble(pair[1])?)).collect::<Option<_>>()
        .ok_or_else(|| crate::Error::new("Invalid hexadecimal string!"))
}

pub fn is_hex(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|b| b.is_ascii_hexdigit())
}

/// `parseHexString` of the original implementation: two characters at a time,
/// characters that are no digits count as zero, an odd last one is dropped.
pub fn from_hex_lossy(hex: &str) -> Vec<u8> {
    let chars: Vec<char> = hex.chars().collect();
    chars.as_chunks::<2>().0.iter().map(|[high, low]| match (high.to_digit(16), low.to_digit(16)) {
        (Some(high), Some(low)) => (high << 4 | low) as u8,
        (Some(high), None) => high as u8,
        _ => 0,
    }).collect()
}

/// Hexadecimal text as `Buffer.from(text, "hex")` reads it: everything from the
/// first pair on that is no number is ignored.
pub fn from_hex_prefix(hex: &str) -> Vec<u8> {
    hex.as_bytes().as_chunks::<2>().0.iter().map_while(|&[high, low]| {
        let digit = |c: u8| (c as char).to_digit(16);
        Some((digit(high)? << 4 | digit(low)?) as u8)
    }).collect()
}

pub fn to_base64(bytes: &[u8]) -> String {
    STANDARD.encode(bytes)
}

/// Base64 as `Buffer.from(text, "base64")` reads it: both alphabets, padding
/// optional, other characters skipped, everything behind the padding ignored.
pub fn from_base64(text: &str) -> Vec<u8> {
    const LENIENT: GeneralPurpose = GeneralPurpose::new(
        &alphabet::STANDARD,
        GeneralPurposeConfig::new()
            .with_decode_padding_mode(DecodePaddingMode::Indifferent)
            .with_decode_allow_trailing_bits(true),
    );
    let mut clean: String = text.chars().take_while(|c| *c != '=').filter_map(|c| match c {
        '-' => Some('+'),
        '_' => Some('/'),
        c if c.is_ascii_alphanumeric() || c == '+' || c == '/' => Some(c),
        _ => None,
    }).collect();
    if clean.len() % 4 == 1 {
        clean.pop();
    }
    LENIENT.decode(clean).unwrap_or_default()
}

/// Base32 (RFC 4648) in capital letters. The padding is optional and bits that
/// do not fill a byte are ignored.
pub fn from_base32(text: &str) -> Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(text.len() * 5 / 8);
    let (mut buffer, mut bits) = (0u32, 0);
    for c in text.trim_end_matches('=').chars() {
        let digit = match c {
            'A'..='Z' => c as u32 - 'A' as u32,
            '2'..='7' => c as u32 - '2' as u32 + 26,
            _ => bail!("Invalid character found: {c}"),
        };
        buffer = buffer << 5 | digit;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            bytes.push((buffer >> bits) as u8);
        }
    }
    Ok(bytes)
}

pub fn sha256(data: &[u8]) -> Vec<u8> {
    Sha256::digest(data).to_vec()
}

pub fn sha384(data: &[u8]) -> Vec<u8> {
    Sha384::digest(data).to_vec()
}

pub fn sha512(data: &[u8]) -> Vec<u8> {
    Sha512::digest(data).to_vec()
}

/// A signed data set of fixed length, filled field by field. Every setter
/// returns the written bytes as hexadecimal text, which user interfaces show
/// next to the field.
#[derive(Debug, Clone)]
pub struct SignedBuffer(Vec<u8>);

impl SignedBuffer {
    pub fn new(length: usize) -> Self {
        Self(vec![0; length])
    }

    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }

    pub fn to_hex(&self) -> String {
        to_hex(&self.0)
    }

    pub fn set_bytes(&mut self, bytes: &[u8], offset: usize) -> Result<String> {
        match self.0.get_mut(offset..offset + bytes.len()) {
            Some(target) => target.copy_from_slice(bytes),
            None => bail!("Offset is outside the bounds of the DataView"),
        }
        Ok(to_hex(bytes))
    }

    pub fn set_hex(&mut self, hex: &str, offset: usize, reverse: bool) -> Result<String> {
        let mut bytes = from_hex_lossy(hex);
        if reverse {
            bytes.reverse();
        }
        self.set_bytes(&bytes, offset)
    }

    /// Unix time in 4 bytes, least significant byte first. Meters of EMH sign
    /// their local time, which `local` adds.
    pub fn set_timestamp32(&mut self, timestamp: Option<&str>, offset: usize, local: bool) -> Result<String> {
        let Some(timestamp) = timestamp else { bail!("Timestamp is missing!") };
        let (seconds, minutes) = time::meter_time(timestamp)?;
        let value = seconds + if local { 60 * minutes } else { 0 };
        self.set_bytes(&(value as u32).to_le_bytes(), offset)
    }

    /// As [`Self::set_timestamp32`], shown with the four unused bytes behind it.
    pub fn set_timestamp(&mut self, timestamp: Option<&str>, offset: usize, local: bool) -> Result<String> {
        Ok(self.set_timestamp32(timestamp, offset, local)? + "00000000")
    }

    pub fn set_i8(&mut self, value: f64, offset: usize) -> Result<String> {
        self.set_bytes(&[to_int32(value) as u8], offset)
    }

    pub fn set_u32(&mut self, value: f64, offset: usize, reverse: bool) -> Result<String> {
        let bytes = to_int32(value).to_be_bytes();
        self.set_ordered(bytes, offset, reverse)
    }

    /// The low 32 bits of the value, sign-extended to 8 bytes.
    pub fn set_u64(&mut self, value: f64, offset: usize, reverse: bool) -> Result<String> {
        self.set_ordered(i64::from(to_int32(value)).to_be_bytes(), offset, reverse)
    }

    pub fn set_u64_decimal(&mut self, value: &Decimal, offset: usize, reverse: bool) -> Result<String> {
        match value.to_u64() {
            Some(value) => self.set_ordered(value.to_be_bytes(), offset, reverse),
            None => bail!("Unsigned 64-bit meter reading must be an integer in [0, 2^64 - 1]"),
        }
    }

    pub fn set_i64_decimal(&mut self, value: &Decimal, offset: usize, reverse: bool) -> Result<String> {
        match value.to_i64() {
            Some(value) => self.set_ordered(value.to_be_bytes(), offset, reverse),
            None => bail!("Signed 64-bit meter reading must be an integer in [-2^63, 2^63 - 1]"),
        }
    }

    fn set_ordered<const N: usize>(&mut self, mut bytes: [u8; N], offset: usize, reverse: bool) -> Result<String> {
        if reverse {
            bytes.reverse();
        }
        self.set_bytes(&bytes, offset)
    }

    pub fn set_text(&mut self, text: &str, offset: usize) -> Result<String> {
        self.set_bytes(text.as_bytes(), offset)
    }

    /// Value, scale and OBIS code, as `vvvvvvvv·ss·oo`.
    pub fn set_u32_with_code(&mut self, value: f64, scale: f64, obis: f64, offset: usize, reverse: bool) -> Result<String> {
        let hex = self.set_u32(value, offset, reverse)?;
        let scale = self.set_i8(scale, offset + 4)?;
        let obis = self.set_i8(obis, offset + 5)?;
        Ok(format!("{hex}·{scale}·{obis}"))
    }

    /// Length in 4 bytes, most significant byte first, then the text.
    pub fn set_text_with_length(&mut self, text: &str, offset: usize) -> Result<String> {
        let length = self.set_bytes(&(text.len() as u32).to_be_bytes(), offset)?;
        let hex = self.set_text(text, offset + 4)?;
        Ok(if text.is_empty() { length } else { format!("{length}·{hex}") })
    }
}

/// The operator `| 0` of JavaScript.
pub fn to_int32(value: f64) -> i32 {
    if !value.is_finite() {
        return 0;
    }
    value.trunc().rem_euclid(4_294_967_296.0) as u32 as i32
}

/// Fills or cuts a hexadecimal text to `bytes` bytes.
pub fn pad_hex(text: &str, bytes: usize) -> String {
    format!("{text:0<width$}", width = 2 * bytes).chars().take(2 * bytes).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hex_and_base64() {
        assert_eq!(from_hex("0a FF\n").unwrap(), [10, 255]);
        assert!(from_hex("0").is_err() && from_hex("zz").is_err() && from_hex("ä0").is_err());
        assert_eq!(from_hex_lossy("0ag15"), [10, 0]);
        assert_eq!(from_hex_prefix("0aFFx011"), [10, 255]);
        assert_eq!(from_hex_prefix("0aä0"), [10]);
        for text in ["_-8=", "/+8", " / + 8 = garbage"] {
            assert_eq!(from_base64(text), [0xff, 0xef], "{text}");
        }
        assert_eq!(from_base32("MZXW6YQ=").unwrap(), b"foob");
        assert!(from_base32("mzxw").is_err() && from_base32("MZ XW").is_err() && from_base32("MZ=XW").is_err());
        assert_eq!(pad_hex("abc", 3), "abc000");
        assert_eq!(pad_hex("aabbccdd", 3), "aabbcc");
    }

    #[test]
    fn integers_wrap_like_javascript() {
        assert_eq!(to_int32(4_294_967_295.0), -1);
        assert_eq!(to_int32(-1.9), -1);
        assert_eq!(to_int32(f64::NAN), 0);
        let mut buffer = SignedBuffer::new(8);
        assert_eq!(buffer.set_u64(-2.0, 0, false).unwrap(), "fffffffffffffffe");
        assert_eq!(buffer.set_timestamp(Some("1970-01-01T00:00:01Z"), 0, true).unwrap(), "110e000000000000");
        assert!(buffer.set_u32(1.0, 5, false).is_err());
    }

    #[test]
    fn readings_outside_64_bits_are_no_readings() {
        let hex = |signed: bool, value: &str| {
            let (mut buffer, value) = (SignedBuffer::new(8), Decimal::parse(value).unwrap());
            if signed { buffer.set_i64_decimal(&value, 0, false) } else { buffer.set_u64_decimal(&value, 0, false) }.ok()
        };
        for (signed, value, bytes) in [
            (false, "0", Some("0000000000000000")), (false, "18446744073709551615", Some("ffffffffffffffff")),
            (false, "-1", None), (false, "18446744073709551616", None), (false, "1.5", None),
            (true, "-1", Some("ffffffffffffffff")), (true, "9223372036854775807", Some("7fffffffffffffff")),
            (true, "-9223372036854775808", Some("8000000000000000")),
            (true, "9223372036854775808", None), (true, "18446744073709551615", None), (true, "-9223372036854775809", None), (true, "0.5", None),
        ] {
            assert_eq!(hex(signed, value).as_deref(), bytes, "{signed} {value}");
        }
    }

    /// Only some meters sign their local time.
    #[test]
    fn timestamps_with_and_without_the_local_offset() {
        for (text, local, expected) in [
            ("2019-06-26T17:33:20+02:00", false, 1_561_563_200_u32), ("2019-06-26T17:33:20+02:00", true, 1_561_570_400),
            ("2019-06-26T15:33:20Z", false, 1_561_563_200), ("2019-02-19T07:47:50Z", true, 1_550_566_070),
        ] {
            let mut buffer = SignedBuffer::new(10);
            let shown = buffer.set_timestamp(Some(text), 1, local).unwrap();
            assert_eq!(buffer.as_bytes(), [&[0], &expected.to_le_bytes()[..], &[0; 5]].concat(), "{text} {local}");
            assert_eq!(shown, to_hex(&expected.to_le_bytes()) + "00000000");
        }
        let mut buffer = SignedBuffer::new(4);
        assert!(buffer.set_timestamp(None, 0, false).is_err() && buffer.set_timestamp(Some("yesterday"), 0, false).is_err());
    }
}
