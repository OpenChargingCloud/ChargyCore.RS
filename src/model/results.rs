/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use std::fmt;

use crate::i18n::Text;
use crate::json::{ObjectBuilder, Value};

macro_rules! text_enum {
    ($(#[$meta:meta])* $name:ident { $($(#[$vmeta:meta])* $variant:ident = $text:literal),+ $(,)? }) => {
        $(#[$meta])*
        #[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
        pub enum $name { $($(#[$vmeta])* $variant),+ }

        impl $name {
            pub const fn as_str(self) -> &'static str {
                match self { $(Self::$variant => $text),+ }
            }
        }

        impl std::fmt::Display for $name {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(self.as_str())
            }
        }

        impl std::str::FromStr for $name {
            type Err = crate::Error;
            fn from_str(text: &str) -> crate::Result<Self> {
                match text {
                    $($text => Ok(Self::$variant),)+
                    _ => Err(crate::Error::new(format!(concat!("Unknown ", stringify!($name), " '{}'"), text))),
                }
            }
        }

        impl From<$name> for $crate::json::Value {
            fn from(value: $name) -> Self {
                Self::from(value.as_str())
            }
        }
    };
}
pub(crate) use text_enum;

text_enum! {
    /// What verifying a charging session found.
    SessionVerificationResult {
        Unvalidated = "Unvalidated",
        UnknownCtrFormat = "UnknownCTRFormat",
        NoChargeTransparencyRecordsFound = "NoChargeTransparencyRecordsFound",
        UnknownSessionFormat = "UnknownSessionFormat",
        InvalidSessionFormat = "InvalidSessionFormat",
        AtLeastTwoMeasurementsRequired = "AtLeastTwoMeasurementsRequired",
        InconsistentTimestamps = "InconsistentTimestamps",
        MissingStartValue = "MissingStartValue",
        InvalidStartValue = "InvalidStartValue",
        InvalidIntermediateValue = "InvalidIntermediateValue",
        MissingStopValue = "MissingStopValue",
        InvalidStopValue = "InvalidStopValue",
        EnergyMeterNotFound = "EnergyMeterNotFound",
        InvalidMeasurement = "InvalidMeasurement",
        /// The spelling is part of the public data format.
        InplausibleMeasurement = "InplausibleMeasurement",
        PublicKeyNotFound = "PublicKeyNotFound",
        UnknownPublicKeyFormat = "UnknownPublicKeyFormat",
        InvalidPublicKey = "InvalidPublicKey",
        UnknownSignatureFormat = "UnknownSignatureFormat",
        InvalidSignature = "InvalidSignature",
        ValidSignature = "ValidSignature",
    }
}

text_enum! {
    /// What verifying a single meter reading found.
    VerificationResult {
        Unvalidated = "Unvalidated",
        NoOperation = "NoOperation",
        UnknownCtrFormat = "UnknownCTRFormat",
        EnergyMeterNotFound = "EnergyMeterNotFound",
        InvalidMeasurement = "InvalidMeasurement",
        InvalidStartValue = "InvalidStartValue",
        StartValue = "StartValue",
        ValidStartValue = "ValidStartValue",
        InvalidIntermediateValue = "InvalidIntermediateValue",
        IntermediateValue = "IntermediateValue",
        ValidIntermediateValue = "ValidIntermediateValue",
        InvalidStopValue = "InvalidStopValue",
        StopValue = "StopValue",
        ValidStopValue = "ValidStopValue",
        PublicKeyNotFound = "PublicKeyNotFound",
        UnknownPublicKeyFormat = "UnknownPublicKeyFormat",
        InvalidPublicKey = "InvalidPublicKey",
        UnknownSignatureFormat = "UnknownSignatureFormat",
        InvalidSignature = "InvalidSignature",
        ValidSignature = "ValidSignature",
        ValidationError = "ValidationError",
    }
}

text_enum! {
    /// How much a warning or an error matters.
    Level { Low = "low", Medium = "medium", High = "high" }
}

text_enum! {
    /// Whether the energy of a session is within the configured limits.
    TotalEnergyPlausibility {
        Plausible = "plausible",
        Implausible = "implausible",
        NotEvaluated = "not-evaluated",
    }
}

/// A warning or an error.
#[derive(Debug, Clone, PartialEq)]
pub struct Issue {
    pub level: Level,
    pub message: Text,
    /// Stable identifier, independent of the language.
    pub code: Option<String>,
    /// Technical detail, not translated.
    pub details: Option<String>,
}

impl Issue {
    pub fn new(message: Text, level: Level) -> Self {
        Self { level, message, code: None, details: None }
    }
    pub fn with_code(mut self, code: impl Into<String>) -> Self {
        self.code = Some(code.into());
        self
    }
    pub fn with_details(mut self, details: Option<String>) -> Self {
        self.details = details;
        self
    }
    pub fn to_json(&self) -> Value {
        ObjectBuilder::new()
            .set("level", self.level)
            .set("message", self.message.clone())
            .opt("code", self.code.clone())
            .opt("details", self.details.clone())
            .build()
    }
}

fn issues(list: &[Issue]) -> Option<Value> {
    (!list.is_empty()).then(|| list.iter().map(Issue::to_json).collect())
}

/// The outcome for a session, or the reason why there is no session at all.
#[derive(Debug, Clone, PartialEq)]
pub struct SessionCryptoResult {
    pub status: SessionVerificationResult,
    pub message: Option<Text>,
    /// The technical reason of a failure.
    pub exception: Option<String>,
    /// How sure a parser is that the input has its format. Several formats
    /// carry no identifier, so the most certain parser wins.
    pub certainty: f64,
    pub warnings: Vec<Issue>,
    pub errors: Vec<Issue>,
}

impl SessionCryptoResult {
    pub fn new(status: SessionVerificationResult) -> Self {
        Self { status, message: None, exception: None, certainty: 0.0, warnings: Vec::new(), errors: Vec::new() }
    }
    pub fn with_message(mut self, message: Text) -> Self {
        self.message = Some(message);
        self
    }
    pub fn with_certainty(mut self, certainty: f64) -> Self {
        self.certainty = certainty;
        self
    }
    pub fn with_exception(mut self, exception: impl fmt::Display) -> Self {
        self.exception = Some(exception.to_string());
        self
    }
    pub fn to_json(&self) -> Value {
        ObjectBuilder::new()
            .set("status", self.status)
            .opt("message", self.message.clone())
            .opt("exception", self.exception.clone())
            .set("certainty", crate::json::number(self.certainty))
            .opt("warnings", issues(&self.warnings))
            .opt("errors", issues(&self.errors))
            .build()
    }
}

/// The outcome for one reading. Formats add the values they compared, for
/// example `hashValue`, `publicKey` or `signature`.
#[derive(Debug, Clone, PartialEq)]
pub struct CryptoResult {
    pub status: VerificationResult,
    pub errors: Vec<Issue>,
    pub warnings: Vec<Issue>,
    pub details: crate::json::Object,
}

impl CryptoResult {
    pub fn new(status: VerificationResult) -> Self {
        Self { status, errors: Vec::new(), warnings: Vec::new(), details: Default::default() }
    }
    pub fn with(mut self, key: &str, value: impl Into<Value>) -> Self {
        self.details.insert(key.into(), value.into());
        self
    }
    pub fn to_json(&self) -> Value {
        let mut builder = ObjectBuilder::new().set("status", self.status);
        for (key, value) in &self.details {
            builder = builder.set(key, value.clone());
        }
        builder.opt("errors", issues(&self.errors)).opt("warnings", issues(&self.warnings)).build()
    }
}
