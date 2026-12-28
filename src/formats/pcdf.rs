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

pub(crate) fn is_pcdf(text: &str) -> bool {
    text.starts_with("(ST:")
}

pub(crate) fn parse(i18n: &I18n, _document: &str, _public_key: Option<&str>) -> Parsed {
    Parsed::Failed(i18n.invalid_format("UnknownOrInvalidChargingSessionFormat", "PORT-ME"))
}

pub(crate) fn verify(verifier: &Verifier<'_>, _session: &mut Value, _origin: &mut SessionOrigin) -> SessionCryptoResult {
    verifier.i18n.failure(SessionVerificationResult::UnknownSessionFormat, "PORT-ME")
}

pub(crate) fn details(_d: &Details<'_>, _context: ReadingContext<'_>) -> Result<Value> {
    Err(crate::Error::new("PORT-ME"))
}

pub(crate) const PREFIX: &str = "128.8.0";

/// The `signedPayload` of a document and its `data`, which is `null` when a
/// field is invalid. The confirmations of vehicles refer to them.
pub(crate) fn parse_data_set(_text: &str) -> Result<Value> {
    Err(crate::Error::new("PORT-ME"))
}
