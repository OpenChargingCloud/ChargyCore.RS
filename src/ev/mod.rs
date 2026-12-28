/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Measurements, clocks and confirmations of the electric vehicle.

pub mod quantities;
pub mod uncertainty;

use crate::document_signatures::DocumentPublicKey;
use crate::json::Value;
use crate::model::SessionOrigin;

pub(crate) struct Options<'a> {
    /// Keys of vehicles and other signers the application trusts.
    pub public_keys: &'a [DocumentPublicKey],
    pub energy_balance: Option<&'a Value>,
    /// The result about the calibration certificates.
    pub certificates: Option<Value>,
}

/// `None` when the session has no data of a vehicle. `document` declares the
/// keys and the vehicles.
pub(crate) fn verify_session(_session: &Value, _document: &Value, _origin: &SessionOrigin, _options: &Options<'_>) -> Option<Value> {
    None
}
