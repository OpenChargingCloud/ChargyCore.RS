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

/// The JSON documents of a BSM-WS36A meter. `record` is what the surrounding
/// container already stated.
pub(crate) fn parse(i18n: &I18n, _record: Value, _evse_id: &str, _controller_software: Option<&str>, _signed_meter_values: &[Value]) -> Parsed {
    Parsed::Failed(i18n.invalid_format("UnknownOrInvalidChargingSessionFormat", "PORT-ME"))
}

pub(crate) fn verify(verifier: &Verifier<'_>, _session: &mut Value, _origin: &mut SessionOrigin) -> SessionCryptoResult {
    verifier.i18n.failure(SessionVerificationResult::UnknownSessionFormat, "PORT-ME")
}

pub(crate) fn details(_d: &Details<'_>, _context: ReadingContext<'_>) -> Result<Value> {
    Err(crate::Error::new("PORT-ME"))
}
