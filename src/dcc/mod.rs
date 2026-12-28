/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Digital calibration certificates (DCC) of the energy meters.

mod document;
mod keys;
mod schema;
mod signature;
mod validation;

use crate::json::Value;

/// A certificate, as XML or as metrological CBOR.
#[derive(Debug, Clone, Default, PartialEq)]
pub struct Certificate {
    pub name: Option<String>,
    pub data: Vec<u8>,
}

/// Which certificates are known and whose signatures are accepted.
#[derive(Debug, Clone, Default)]
pub struct TrustPolicy {
    pub certificates: Vec<Certificate>,
}

pub(crate) fn is_certificate_xml(_text: &str) -> bool {
    false
}

pub(crate) fn is_certificate_mcbor(_data: &[u8]) -> bool {
    false
}

pub(crate) fn verify_session(_session: &Value, _record: &Value, _trust: &TrustPolicy, _energy_balance: Option<&Value>) -> Option<Value> {
    None
}
