/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use super::{Details, ReadingContext, Verifier};
use crate::error::Result;
use crate::i18n::I18n;
use crate::json::Value;
use crate::model::{Parsed, SessionCryptoResult, SessionOrigin, SessionVerificationResult};

/// `container` holds what a surrounding format knows.
pub(crate) fn parse(i18n: &I18n, _data_sets: &[String], _public_key: Option<&str>, _container: &Value) -> Parsed {
    Parsed::Failed(i18n.invalid_format("UnknownOrInvalidChargingSessionFormat", "PORT-ME"))
}

pub(crate) fn verify(verifier: &Verifier<'_>, _session: &mut Value, _origin: &mut SessionOrigin) -> SessionCryptoResult {
    verifier.i18n.failure(SessionVerificationResult::UnknownSessionFormat, "PORT-ME")
}

pub(crate) fn details(_d: &Details<'_>, _context: ReadingContext<'_>) -> Result<Value> {
    Err(crate::Error::new("PORT-ME"))
}

pub(crate) const OBIS: &str = "1-0:1.8.0*255";

/// The decoded fields of a single EDL40 data set, in the shape of
/// `ParsedEDL40Document`. The confirmations of vehicles refer to them.
pub(crate) fn parse_data_set(_data: &str) -> Result<Value> {
    Err(crate::Error::new("PORT-ME"))
}
