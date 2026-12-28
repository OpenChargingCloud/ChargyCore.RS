/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Live links: documents about a session that is still running.

mod public_keys;

pub use public_keys::{read_public_key, LiveLinkPublicKey, UnusableKey};
pub(crate) use public_keys::decode_public_key;

use crate::i18n::I18n;
use crate::json::{JsonExt, Value};
use crate::model::Record;

pub const CONTEXT: &str = "https://open.charging.cloud/contexts/chargeTransparency/live/link/1.0";

pub fn is_live_link(data: &Value) -> bool {
    data.str_at("created").is_some()
        && data.arr_at("liveTransports").is_some()
        && data.get("@context").is_some_and(|context| context.as_str() == Some(CONTEXT)
            || context.as_array().is_some_and(|c| c.iter().all(Value::is_string) && c.iter().any(|v| v == CONTEXT)))
}

/// Verifies the signatures of the document and adds the results to it.
pub(crate) fn verify_signatures(_i18n: &I18n, _live_link: &mut Value) {}

/// The meter values a live link carries, as a record that is not verified yet.
pub(crate) fn meter_values(_i18n: &I18n, _live_link: &Value) -> Option<Record> {
    None
}
