/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Verifies charge transparency records of electric vehicle charging.
//!
//! ```
//! use chargy_core::{Chargy, InputFile, Outcome};
//!
//! let chargy = Chargy::new(["en"]);
//! match chargy.verify(&[InputFile::new("record.xml", *b"<values/>")]) {
//!     Outcome::Record(record) => {
//!         for session in record.sessions() {
//!             println!("{}: {}", session.id(), session.status());
//!         }
//!     }
//!     Outcome::Failed(reason) => println!("{}", reason.status),
//!     _ => println!("no charge transparency record"),
//! }
//! ```

pub mod audit;
pub mod bytes;
mod chargy;
pub mod crypto;
#[cfg(test)]
mod cryptography_tests;
pub mod dcc;
pub mod decimal;
mod detection;
pub mod devices;
pub mod display;
pub mod document_signatures;
pub mod energy;
mod error;
pub mod ev;
pub mod formats;
pub mod i18n;
pub mod import;
pub mod json;
pub mod live_link;
mod merge;
pub mod meter_keys;
pub mod model;
pub mod obis;
pub mod session_checks;
pub mod session_price;
#[cfg(test)]
mod testing;
pub mod time;
mod verification;
pub mod xml;

pub use chargy::{Chargy, Outcome};
pub use detection::URL_CONTEXT;
pub use error::{Error, Result};
pub use merge::merge_records;
pub use model::{InputFile, Record};
pub use verification::ValidationRules;
/// The keys and messages of signatures in COSE form.
pub use vanaheimr_cose as cose;

/// The version of this library.
pub const VERSION: &str = env!("CARGO_PKG_VERSION");
