/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! How a live link is updated. An entry that is not well-formed costs only
//! this transport, not the whole document.

use crate::json::{JsonExt, Value};

/// How often to ask an `https` transport that does not say it.
pub const DEFAULT_REFRESH_SECONDS: u32 = 10;

fn optional(data: &Value, key: &str, check: impl Fn(&Value) -> bool) -> bool {
    data.get(key).is_none_or(check)
}

fn is_url(data: &Value) -> bool {
    match data {
        Value::String(url) => !url.trim().is_empty(),
        _ => data.str_at("url").is_some() && ["priority", "weight"].iter().all(|key| optional(data, key, Value::is_number)),
    }
}

fn is_totp_config(data: &Value) -> bool {
    data.str_at("sharedSecret").is_some()
        && ["timeStep", "validityTime", "totpLength"].iter().all(|key| optional(data, key, Value::is_number))
        && ["alphabet", "timestamp", "hashAlgorithm"].iter().all(|key| optional(data, key, Value::is_string))
}

/// The text to send, or `{ valueProvider, parameters }` for a value that is
/// computed per request, for example a one-time password.
pub fn is_custom_header_value(data: &Value) -> bool {
    data.is_string() || (data.str_at("valueProvider").is_some() && optional(data, "parameters", Value::is_object))
}

pub fn is_live_transport(data: &Value) -> bool {
    let known = match data.str_at("type") {
        // The other two deliver updates on their own.
        Some("https") => optional(data, "refresh", Value::is_number),
        Some("httpSSE" | "websocket") => true,
        _ => false,
    };
    known
        && optional(data, "urls", |urls| urls.as_array().is_some_and(|urls| urls.iter().all(is_url)))
        && optional(data, "totp", is_totp_config)
        && optional(data, "customHeaders", |headers| headers.as_object().is_some_and(|headers| headers.values().all(is_custom_header_value)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::json::json;

    #[test]
    fn transports() {
        for (valid, transport) in [
            (true, json!({ "type": "https", "urls": ["https://example.com", { "url": "https://example.com", "priority": 1 }], "refresh": 10 })),
            (true, json!({ "type": "httpSSE", "customHeaders": { "X-Key": "v", "X-TOTP": { "valueProvider": "TOTP", "parameters": {} } } })),
            (true, json!({ "type": "websocket", "refresh": "10", "totp": { "sharedSecret": "s", "timeStep": 30 } })),
            (false, json!({ "type": "https", "refresh": "10" })),
            (false, json!({ "type": "ftp" })),
            (false, json!({ "type": "https", "urls": [" "] })),
            (false, json!({ "type": "https", "urls": [{ "url": "u", "weight": "1" }] })),
            (false, json!({ "type": "https", "totp": { "timeStep": 30 } })),
            (false, json!({ "type": "websocket", "customHeaders": { "X-Key": 42 } })),
            (false, json!({ "type": "websocket", "customHeaders": ["X-Key"] })),
            (false, json!({ "type": "websocket", "customHeaders": { "X-Key": { "parameters": {} } } })),
        ] {
            assert_eq!(is_live_transport(&transport), valid, "{transport}");
        }
    }
}
