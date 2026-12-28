/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Whether the public key of a meter really belongs to this meter. A record
//! can bring any key along, so this needs a source outside of it.

mod signed_key;

pub use signed_key::{check_meter_key_signature, MeterKeySignature};
