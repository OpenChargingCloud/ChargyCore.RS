/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use crate::i18n::I18n;
use crate::json::Value;
use crate::model::Parsed;

/// The container of the Physikalisch-Technische Bundesanstalt.
pub(crate) fn parse(i18n: &I18n, _document: &Value) -> Parsed {
    Parsed::Failed(i18n.invalid_format("UnknownOrInvalidChargingSessionFormat", "PORT-ME"))
}
