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

/// A public key and how it is encoded, for example `hex`.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ExternalKey<'a> {
    pub value: Option<&'a str>,
    pub encoding: Option<&'a str>,
}

/// One file, which can contain several OCMF documents.
pub(crate) fn parse(i18n: &I18n, document: &str, key: ExternalKey<'_>) -> Parsed {
    parse_all(i18n, &[document], key, &Value::Null)
}

/// The documents of a session. `container` holds what a surrounding format
/// knows.
pub(crate) fn parse_all(i18n: &I18n, _documents: &[&str], _key: ExternalKey<'_>, _container: &Value) -> Parsed {
    Parsed::Failed(i18n.invalid_format("UnknownOrInvalidChargingSessionFormat", "PORT-ME"))
}

pub(crate) fn verify(verifier: &Verifier<'_>, _session: &mut Value, _origin: &mut SessionOrigin) -> SessionCryptoResult {
    verifier.i18n.failure(SessionVerificationResult::UnknownSessionFormat, "PORT-ME")
}

pub(crate) fn details(_d: &Details<'_>, _context: ReadingContext<'_>) -> Result<Value> {
    Err(crate::Error::new("PORT-ME"))
}
