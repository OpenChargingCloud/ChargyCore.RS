/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

use std::fmt;

/// An error with the text a user or a report gets to see.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Error(String);

pub type Result<T> = std::result::Result<T, Error>;

impl Error {
    pub fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }

    pub fn message(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

impl From<vanaheimr_cose::CoseError> for Error {
    fn from(error: vanaheimr_cose::CoseError) -> Self {
        Self::new(error.message())
    }
}

impl From<metrological_cbor::Error> for Error {
    fn from(error: metrological_cbor::Error) -> Self {
        Self::new(error.to_string())
    }
}

/// Returns early with an [`Error`] made of a format string.
macro_rules! bail {
    ($($arg:tt)*) => { return Err($crate::error::Error::new(format!($($arg)*))) };
}
pub(crate) use bail;

/// Returns early with an [`Error`] unless a condition holds.
macro_rules! ensure {
    ($condition:expr, $($arg:tt)*) => { if !$condition { $crate::error::bail!($($arg)*) } };
}
pub(crate) use ensure;
