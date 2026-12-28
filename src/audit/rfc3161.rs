/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Time stamps of RFC 3161 authorities, in one closed profile: a single signer,
//! whose certificate the reader selected beforehand. Certificates inside a time
//! stamp are never trusted, they only have to be the selected one.

use std::collections::HashSet;

use vanaheimr_cose::rsa::{rsa_verify, RsaPublicKey, RsaScheme};
use vanaheimr_cose::{CoseCurve, CoseKey, CoseKeyParts, DigestAlgorithm};

use crate::bytes::{sha256, to_hex};
use crate::crypto::der::{Reader, BIT_STRING, INTEGER, OCTET_STRING, SEQUENCE};
use crate::crypto::{Curve, PublicKey, Signature};
use crate::error::{bail, Error, Result};
use crate::time;

use super::fields::is_instant;
use super::timestamps::{check_hash, MAX_TOKEN_SIZE};
use super::{ConfirmedTime, Digest};

const BOOLEAN: u8 = 0x01;
const UTC_TIME: u8 = 0x17;
const GENERALIZED_TIME: u8 = 0x18;
const SET: u8 = 0x31;
/// Elements with the context-specific number 0, 1, 3 or 4.
const CONTEXT_0: u8 = 0xa0;
const CONTEXT_3: u8 = 0xa3;
const CONTEXT_4: u8 = 0xa4;
const PRIMITIVE_0: u8 = 0x80;
const PRIMITIVE_1: u8 = 0x81;

const SIGNED_DATA: &str = "1.2.840.113549.1.7.2";
const TIME_STAMP_INFO: &str = "1.2.840.113549.1.9.16.1.4";
const SHA256: &str = "2.16.840.1.101.3.4.2.1";
const SHA384: &str = "2.16.840.1.101.3.4.2.2";
const SHA512: &str = "2.16.840.1.101.3.4.2.3";
const RSA: &str = "1.2.840.113549.1.1.1";
const RSA_SHA256: &str = "1.2.840.113549.1.1.11";
const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
const P256: &str = "1.2.840.10045.3.1.7";
const ECDSA_SHA256: &str = "1.2.840.10045.4.3.2";

const CONTENT_TYPE: &str = "1.2.840.113549.1.9.3";
const MESSAGE_DIGEST: &str = "1.2.840.113549.1.9.4";
const SIGNING_TIME: &str = "1.2.840.113549.1.9.5";
const SIGNING_CERTIFICATE: &str = "1.2.840.113549.1.9.16.2.47";

const MAX_ACCURACY_MICROSECONDS: u64 = 86_400_000_000;

fn require(condition: bool) -> Result<()> {
    if condition { Ok(()) } else { bail!("Invalid or unsupported RFC 3161 evidence") }
}

/// The request for a time stamp over `data`. `hash` may be SHA-384 or SHA-512.
pub fn rfc3161_request(data: &[u8], hash: Digest) -> Result<Vec<u8>> {
    let last_arc = if check_hash(hash)? == Digest::Sha384 { 2 } else { 3 };
    let imprint = hash.hash(data);
    // All lengths of this fixed profile fit into one byte.
    let length = imprint.len() as u8;
    Ok([&[SEQUENCE, length + 25, INTEGER, 1, 1, SEQUENCE, length + 17, SEQUENCE, 13, 6, 9, 0x60, 0x86, 0x48, 1, 0x65, 3, 4, 2, last_arc, 5, 0,
          OCTET_STRING, length][..], &imprint, &[BOOLEAN, 1, 0xff]].concat())
}

/// Unix milliseconds and the nanoseconds of the millisecond that has begun.
fn read_time(reader: &mut Reader<'_>, allow_utc_time: bool) -> Result<(i64, u64)> {
    let is_utc_time = allow_utc_time && reader.tag() == Some(UTC_TIME);
    let text = String::from_utf8_lossy(reader.take(if is_utc_time { UTC_TIME } else { GENERALIZED_TIME })?);
    let century = match is_utc_time {
        false => "",
        true if text.as_ref() >= "5" => "19",
        true => "20",
    };
    let invalid = || Error::new("Invalid TSA time");
    let text = century.to_string() + text.strip_suffix('Z').ok_or_else(invalid)?;
    let (digits, fraction) = text.split_once('.').map_or((&text[..], None), |(digits, fraction)| (digits, Some(fraction)));
    let is_number = |text: &str| text.bytes().all(|b| b.is_ascii_digit());
    let fraction = match fraction {
        None => String::new(),
        // DER forbids trailing zeros.
        Some(f) if !is_utc_time && (1..=9).contains(&f.len()) && is_number(f) && !f.ends_with('0') => f.into(),
        _ => return Err(invalid()),
    };
    if digits.len() != 14 || !is_number(digits) {
        return Err(invalid());
    }
    let fraction = format!("{fraction:0<9}");
    let iso = format!("{}-{}-{}T{}:{}:{}.{}Z", &digits[..4], &digits[4..6], &digits[6..8], &digits[8..10], &digits[10..12], &digits[12..],
                      &fraction[..3]);
    let milliseconds = time::parse_date(&iso).filter(|ms| time::to_iso_string(*ms) == iso).ok_or_else(invalid)?;
    Ok((milliseconds, fraction[3..].parse().map_err(|_| invalid())?))
}

#[derive(Debug, Clone)]
enum TsaKey {
    Rsa(RsaPublicKey),
    /// Uncompressed, with the leading 4.
    P256(Vec<u8>),
}

/// The certificate of a time stamp authority that the reader has selected.
#[derive(Debug, Clone)]
pub struct TsaCertificate {
    der: Vec<u8>,
    issuer: Vec<u8>,
    serial: Vec<u8>,
    subject: Vec<u8>,
    key_info: Vec<u8>,
    key_bits: Vec<u8>,
    key: TsaKey,
    valid_from: i64,
    valid_until: i64,
}

impl TsaCertificate {
    /// Fails unless the certificate is for time stamps and nothing else, with a
    /// P-256 or RSA key.
    pub fn parse(der: &[u8]) -> Result<Self> {
        require(der.len() <= MAX_TOKEN_SIZE)?;
        let mut certificate = Reader::new(der).only_sequence()?;
        let mut body = certificate.sequence()?;
        certificate.take(SEQUENCE)?;
        certificate.take(BIT_STRING)?;
        certificate.done()?;
        let mut version = body.group(CONTEXT_0)?;
        require(version.integer(INTEGER)? == 2)?;
        version.done()?;
        let serial = body.take(INTEGER)?;
        body.take(SEQUENCE)?;
        let issuer = body.take(SEQUENCE)?;
        let mut validity = body.sequence()?;
        let (valid_from, valid_until) = (read_time(&mut validity, true)?.0, read_time(&mut validity, true)?.0);
        validity.done()?;
        let subject = body.take(SEQUENCE)?;
        let key_info = body.take_whole(SEQUENCE)?;
        check_extensions(body.only(CONTEXT_3)?.only_sequence()?)?;
        let (key, key_bits) = public_key(key_info)?;
        Ok(Self { der: der.to_vec(), issuer: issuer.to_vec(), serial: serial.to_vec(), subject: subject.to_vec(), key_info: key_info.to_vec(),
                  key_bits: key_bits.to_vec(), key, valid_from, valid_until })
    }

    /// SHA-256 of the public key with its algorithm, hexadecimal.
    pub fn key_id(&self) -> String {
        Digest::Sha256.hex(&self.key_info)
    }

    /// Of the certificate, hexadecimal.
    pub fn sha256(&self) -> String {
        Digest::Sha256.hex(&self.der)
    }

    /// The plain public key, to notice when the same key appears elsewhere.
    pub(crate) fn key_bytes(&self) -> &[u8] {
        &self.key_bits
    }

    /// Without an algorithm.
    pub(crate) fn cose_key(&self) -> Result<CoseKey> {
        Ok(match &self.key {
            TsaKey::Rsa(key) => CoseKey::from_rsa_public_key(&key.n, &key.e, CoseKeyParts::default())?,
            TsaKey::P256(point) => CoseKey::from_coordinates(CoseCurve::P256, &point[1..33], &point[33..], CoseKeyParts::default())?,
        })
    }

    /// Checks a time stamp over `data`, either alone or inside the response of
    /// the authority.
    pub fn verify(&self, token: &[u8], data: &[u8], policy_oid: &str) -> Result<Rfc3161Timestamp> {
        require(token.len() <= MAX_TOKEN_SIZE)?;
        let mut content = Reader::new(token).only_sequence()?;
        if content.tag() == Some(SEQUENCE) {
            let mut status = content.sequence()?;
            require(status.integer(INTEGER)? == 0)?;
            status.done()?;
            content = content.only_sequence()?;
        }
        require(content.oid()? == SIGNED_DATA)?;
        let mut signed = content.only(CONTEXT_0)?.only_sequence()?;
        require(signed.integer(INTEGER)? == 3)?;
        let mut digests = signed.group(SET)?;
        require(digests.algorithm()? == SHA256)?;
        digests.done()?;
        let mut encapsulated = signed.sequence()?;
        require(encapsulated.oid()? == TIME_STAMP_INFO)?;
        let mut wrapped = encapsulated.only(CONTEXT_0)?;
        let payload = wrapped.take(OCTET_STRING)?;
        wrapped.done()?;
        let mut timestamp = self.read_info(payload, data, policy_oid)?;
        if signed.tag() == Some(CONTEXT_0) {
            let mut certificates = signed.group(CONTEXT_0)?;
            require(certificates.take_whole(SEQUENCE)? == self.der)?;
            certificates.done()?;
        }
        let mut signer = signed.only(SET)?.only_sequence()?;
        require(signer.integer(INTEGER)? == 1)?;
        let mut id = signer.sequence()?;
        require(id.take(SEQUENCE)? == self.issuer && id.take(INTEGER)? == self.serial)?;
        id.done()?;
        require(signer.algorithm()? == SHA256)?;
        let attributes = signer.take_whole(CONTEXT_0)?;
        self.check_attributes(attributes, payload)?;
        let algorithm = signer.algorithm()?;
        let signature = signer.take(OCTET_STRING)?;
        signer.done()?;
        // The signature covers the attributes as an ordinary SET.
        let attributes = [&[SET], attributes.get(1..).unwrap_or_default()].concat();
        timestamp.time.algorithm = self.verify_signature(&attributes, signature, &algorithm)?;
        Ok(timestamp)
    }

    fn read_info(&self, payload: &[u8], data: &[u8], policy_oid: &str) -> Result<Rfc3161Timestamp> {
        let mut info = Reader::new(payload).only_sequence()?;
        require(info.integer(INTEGER)? == 1 && info.oid()? == policy_oid)?;
        let mut imprint = info.sequence()?;
        let hash = match imprint.algorithm()?.as_str() {
            SHA384 => Digest::Sha384,
            SHA512 => Digest::Sha512,
            _ => bail!("Unsupported digest in RFC 3161 evidence"),
        };
        require(imprint.take(OCTET_STRING)? == hash.hash(data))?;
        imprint.done()?;
        let serial = info.take(INTEGER)?;
        require(serial.len() <= 21 && matches!(serial, [1..=0x7f, ..] | [0, 0x80..=0xff, ..]))?;
        let (issued_at, nanoseconds) = read_time(&mut info, false)?;
        let microseconds = read_accuracy(info.sequence()?)?;
        let uncertainty_ms = (microseconds * 1000 + nanoseconds).div_ceil(1_000_000) as i64;
        let (earliest, latest) = (issued_at - uncertainty_ms, issued_at + uncertainty_ms);
        require(is_instant(earliest) && is_instant(latest) && earliest >= self.valid_from && latest <= self.valid_until)?;
        if info.tag() == Some(BOOLEAN) {
            require(info.take(BOOLEAN)? == [0xff])?;
        }
        if info.tag() == Some(CONTEXT_0) {
            let mut name = info.group(CONTEXT_0)?.only(CONTEXT_4)?;
            require(name.take(SEQUENCE)? == self.subject)?;
            name.done()?;
        }
        info.done()?;
        let time = ConfirmedTime { issued_at, uncertainty_ms, algorithm: "", serial: Some(to_hex(serial)) };
        Ok(Rfc3161Timestamp { time, hash, policy_oid: policy_oid.into() })
    }

    fn check_attributes(&self, attributes: &[u8], payload: &[u8]) -> Result<()> {
        let mut attributes = Reader::new(attributes).only(CONTEXT_0)?;
        let mut seen = HashSet::new();
        let mut previous: &[u8] = &[];
        while attributes.tag().is_some() {
            let encoded = attributes.take_whole(SEQUENCE)?;
            require(previous < encoded)?;
            previous = encoded;
            let mut attribute = Reader::new(encoded).only_sequence()?;
            let name = attribute.oid()?;
            let mut value = attribute.only(SET)?;
            match name.as_str() {
                CONTENT_TYPE => require(value.oid()? == TIME_STAMP_INFO)?,
                MESSAGE_DIGEST => require(value.take(OCTET_STRING)? == sha256(payload))?,
                SIGNING_TIME => _ = read_time(&mut value, true)?,
                SIGNING_CERTIFICATE => {
                    let mut id = value.only_sequence()?.only_sequence()?.only_sequence()?;
                    require(id.take(OCTET_STRING)? == sha256(&self.der))?;
                    id.done()?;
                }
                _ => bail!("Unsupported TSA signed attribute"),
            }
            value.done()?;
            require(seen.insert(name))?;
        }
        require([CONTENT_TYPE, MESSAGE_DIGEST, SIGNING_CERTIFICATE].iter().all(|name| seen.contains(*name)))
    }

    fn verify_signature(&self, message: &[u8], signature: &[u8], algorithm: &str) -> Result<&'static str> {
        match (&self.key, algorithm) {
            (TsaKey::Rsa(key), RSA | RSA_SHA256) => {
                // Rejects keys below 2048 bits.
                require(rsa_verify(DigestAlgorithm::Sha256, RsaScheme::Pkcs1, key, message, signature)?)?;
                Ok("RSASSA-PKCS1-v1_5-SHA256")
            }
            (TsaKey::P256(point), ECDSA_SHA256) => {
                let key = PublicKey::from_bytes(Curve::Secp256r1, point)?;
                require(key.verify(&sha256(message), &Signature::from_der(signature)?))?;
                Ok("ECDSA-secp256r1-SHA256")
            }
            _ => bail!("Unsupported signature algorithm in RFC 3161 evidence"),
        }
    }
}

/// A checked RFC 3161 time stamp.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rfc3161Timestamp {
    pub time: ConfirmedTime,
    /// The algorithm of the digest the authority received.
    pub hash: Digest,
    pub policy_oid: String,
}

fn check_extensions(mut extensions: Reader<'_>) -> Result<()> {
    let mut seen = HashSet::new();
    while extensions.tag().is_some() {
        let mut extension = extensions.sequence()?;
        let oid = extension.oid()?;
        let critical = extension.tag() == Some(BOOLEAN);
        if critical {
            require(extension.take(BOOLEAN)? == [0xff])?;
        }
        let mut content = Reader::new(extension.take(OCTET_STRING)?);
        extension.done()?;
        match oid.as_str() {
            // Extended key usage: time stamping only.
            "2.5.29.37" => {
                let mut usage = content.only_sequence()?;
                require(critical && usage.oid()? == "1.3.6.1.5.5.7.3.8")?;
                usage.done()?;
            }
            // Key usage: digital signature or non-repudiation.
            "2.5.29.15" => require(content.take(BIT_STRING)?.get(1).is_some_and(|bits| bits & 0xc0 != 0))?,
            // Basic constraints: no certification authority.
            "2.5.29.19" => content.only_sequence()?.done()?,
            _ => require(!critical)?,
        }
        require(seen.insert(oid))?;
    }
    require(seen.contains("2.5.29.37"))
}

fn public_key(key_info: &[u8]) -> Result<(TsaKey, &[u8])> {
    let mut info = Reader::new(key_info).only_sequence()?;
    let mut algorithm = info.sequence()?;
    let oid = algorithm.oid()?;
    let bits = info.take(BIT_STRING)?;
    info.done()?;
    let Some((0, key)) = bits.split_first() else { bail!("Invalid public key in TSA certificate") };
    if oid == RSA {
        require(algorithm.take(0x05)?.is_empty())?;
        algorithm.done()?;
        let mut numbers = Reader::new(key).only_sequence()?;
        let mut number = || -> Result<Vec<u8>> {
            let bytes = numbers.take(INTEGER)?;
            Ok(bytes.iter().copied().skip_while(|b| *b == 0).collect())
        };
        let (n, e) = (number()?, number()?);
        numbers.done()?;
        Ok((TsaKey::Rsa(RsaPublicKey { n, e }), key))
    } else {
        require(oid == EC_PUBLIC_KEY && algorithm.oid()? == P256 && key.len() == 65 && key.first() == Some(&4))?;
        algorithm.done()?;
        Ok((TsaKey::P256(key.to_vec()), key))
    }
}

/// In microseconds. An authority that does not state its accuracy is useless.
fn read_accuracy(mut accuracy: Reader<'_>) -> Result<u64> {
    require(accuracy.tag().is_some())?;
    let mut microseconds = 0;
    if accuracy.tag() == Some(INTEGER) {
        microseconds = accuracy.integer(INTEGER)?.saturating_mul(1_000_000);
    }
    for (tag, unit) in [(PRIMITIVE_0, 1000), (PRIMITIVE_1, 1)] {
        if accuracy.tag() == Some(tag) {
            let part = accuracy.integer(tag)?;
            require((1..1000).contains(&part))?;
            microseconds = microseconds.saturating_add(part * unit);
        }
    }
    accuracy.done()?;
    require(microseconds <= MAX_ACCURACY_MICROSECONDS)?;
    Ok(microseconds)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) const POLICY: &str = "1.2.3.4.1";
    pub(crate) const RSA_TSA: &[u8] = include_bytes!("../../tests/fixtures/time/tsa.der");
    const RSA_DATA: &[u8] = include_bytes!("../../tests/fixtures/time/request.json");
    const RSA_TOKEN: &[u8] = include_bytes!("../../tests/fixtures/time/response.tsr");
    const EC_TSA: &[u8] = include_bytes!("../../tests/fixtures/time/ec-tsa.der");
    const EC_DATA: &[u8] = include_bytes!("../../tests/fixtures/time/ec-request.json");
    const EC_TOKEN: &[u8] = include_bytes!("../../tests/fixtures/time/ec-response.tsr");

    #[test]
    fn requests_equal_those_of_openssl() {
        assert_eq!(rfc3161_request(RSA_DATA, Digest::Sha384).unwrap(), include_bytes!("../../tests/fixtures/time/request.tsq"));
        assert!(rfc3161_request(RSA_DATA, Digest::Sha256).is_err());
    }

    #[test]
    fn real_time_stamps_are_verified() {
        for (certificate, token, data, hash, uncertainty, algorithm) in [
            (RSA_TSA, RSA_TOKEN, RSA_DATA, Digest::Sha384, 501, "RSASSA-PKCS1-v1_5-SHA256"),
            (EC_TSA, EC_TOKEN, EC_DATA, Digest::Sha512, 1020, "ECDSA-secp256r1-SHA256"),
        ] {
            let certificate = TsaCertificate::parse(certificate).unwrap();
            let stamp = certificate.verify(token, data, POLICY).unwrap();
            assert_eq!((stamp.hash, stamp.time.uncertainty_ms, stamp.time.algorithm), (hash, uncertainty, algorithm));
            assert!(certificate.verify(token, b"other", POLICY).is_err());
            assert!(certificate.verify(token, data, "1.2.3.4.2").is_err());
            assert!(certificate.cose_key().is_ok());
        }
        assert!(TsaCertificate::parse(EC_TSA).unwrap().verify(RSA_TOKEN, RSA_DATA, POLICY).is_err());
    }

    #[test]
    fn every_changed_byte_is_found() {
        let certificate = TsaCertificate::parse(EC_TSA).unwrap();
        for index in 0..EC_TOKEN.len() {
            let mut token = EC_TOKEN.to_vec();
            token[index] ^= 1;
            assert!(certificate.verify(&token, EC_DATA, POLICY).is_err(), "{index}");
            assert!(certificate.verify(&EC_TOKEN[..index], EC_DATA, POLICY).is_err(), "{index}");
        }
        for length in 0..EC_TSA.len() {
            assert!(TsaCertificate::parse(&EC_TSA[..length]).is_err());
        }
    }

    #[test]
    fn times_must_be_exact() {
        let read = |tag: u8, text: &str| read_time(&mut Reader::new(&[&[tag, text.len() as u8], text.as_bytes()].concat()), true).ok();
        assert_eq!(read(GENERALIZED_TIME, "20240229120000.1234567Z"), Some((1_709_208_000_123, 456_700)));
        assert_eq!(read(UTC_TIME, "500101000000Z"), Some((-631_152_000_000, 0)));
        assert_eq!(read(UTC_TIME, "490101000000Z"), Some((2_493_072_000_000, 0)));
        for bad in ["20230229120000Z", "20240229240000Z", "20240229120000.10Z", "20240229120000.Z", "20240229120000", "202402291200Z",
                    "20240229120000+0100", "2024é229120000Z", "", "Z"] {
            assert_eq!(read(GENERALIZED_TIME, bad), None, "{bad}");
        }
        assert_eq!(read(UTC_TIME, "500101000000.5Z"), None);
    }
}
