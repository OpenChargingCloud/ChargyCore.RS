/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! From files to documents: archives, attachments and pictures are unpacked,
//! and public keys are matched with the documents they arrived with.

mod archive;
mod keys;
mod media;
#[cfg(test)]
mod tests;

pub(crate) use archive::unpack_archives;
pub(crate) use keys::{key_id_from_file_name, parse_key_file, KeyFile};
pub(crate) use media::{read_qr_codes, unpack_pdfs};

use std::collections::{BTreeMap, BTreeSet};

use crate::json::Value;
use crate::model::InputFile;

/// How deep archives may be nested.
pub const MAX_ARCHIVE_NESTING_DEPTH: usize = 5;
/// How many files an import may contain after unpacking.
pub const MAX_ARCHIVE_ENTRIES: usize = 1000;
/// How many bytes an import may unpack, over all archives.
pub const MAX_DECOMPRESSED_BYTES: usize = 50 * 1024 * 1024;

/// The public keys that accompany the documents of the same container.
#[derive(Debug, Default)]
pub(crate) struct CompanionKeys {
    /// Keys as hex, by the identifier in the name of their file.
    pub raw: BTreeMap<String, BTreeSet<String>>,
    pub public_keys: Vec<Value>,
    /// Documents that could need one of the keys.
    pub documents: usize,
}

/// One entry per container. The files somebody handed over together are the
/// first one.
#[derive(Debug)]
pub(crate) struct Scopes(Vec<CompanionKeys>);

impl Scopes {
    pub fn new() -> Self {
        Self(vec![CompanionKeys::default()])
    }
    /// Opens the scope of another container.
    pub fn add(&mut self) -> usize {
        self.0.push(CompanionKeys::default());
        self.0.len() - 1
    }
    pub fn of(&mut self, file: &InputFile) -> &mut CompanionKeys {
        &mut self.0[file.scope]
    }
}

/// `trim` of JavaScript, which also removes byte order marks, but not U+0085.
pub(crate) fn trim(text: &str) -> &str {
    text.trim_matches(|c: char| c.is_whitespace() && c != '\u{85}' || c == '\u{feff}')
}
