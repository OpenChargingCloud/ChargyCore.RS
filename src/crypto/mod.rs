/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Verification of the signatures found in charge transparency records.
//!
//! COSE.RS verifies the current curves. The 192 and 224 bit curves of old
//! meters are not part of COSE, so `weierstrass` verifies those.

pub(crate) mod composite;
pub mod der;
mod ecdsa;
mod edwards;
mod raw;
mod weierstrass;

pub(crate) use composite::{composite_name, Composite};
pub use ecdsa::{Curve, PublicKey, Signature};
pub use raw::RawAlgorithm;
#[cfg(test)]
pub(crate) use weierstrass::tests::sign_outdated;
