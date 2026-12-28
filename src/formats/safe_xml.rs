/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use crate::i18n::I18n;
use crate::model::Parsed;
use crate::xml::Document;

/// The container of the S.A.F.E. transparency software.
pub(crate) fn parse(i18n: &I18n, _document: &Document<'_>) -> Parsed {
    Parsed::Failed(i18n.invalid_format("UnknownOrInvalidChargingSessionFormat", "PORT-ME"))
}
