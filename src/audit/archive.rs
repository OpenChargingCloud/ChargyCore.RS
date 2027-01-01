/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! The container of evidence: a ZIP file any tool can open, but with only one
//! valid encoding for the same entries. Entries are stored uncompressed and
//! sorted by name. Comments, extra fields, times and ZIP64 are not allowed.

use std::collections::BTreeMap;

use crate::error::{bail, Error, Result};
use crate::import::{MAX_ARCHIVE_ENTRIES, MAX_DECOMPRESSED_BYTES};

/// Path → content.
pub type Entries = BTreeMap<String, Vec<u8>>;

const MAX_PATH: usize = 80;
const LOCAL_HEADER: usize = 30;
const DIRECTORY_HEADER: usize = 46;
const TRAILER: usize = 22;

fn check_bounds(entries: usize, size: usize) -> Result<()> {
    if !(1..=MAX_ARCHIVE_ENTRIES).contains(&entries) || !(TRAILER..=MAX_DECOMPRESSED_BYTES).contains(&size) {
        bail!("Evidence archive outside size or entry limits");
    }
    Ok(())
}

/// Lower case letters and digits, separated by `/`, with a file extension.
fn is_valid_path(path: &str) -> bool {
    let word = |text: &str| !text.is_empty() && text.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit());
    let (folder, file) = path.rsplit_once('/').map_or((None, path), |(folder, file)| (Some(folder), file));
    path.len() <= MAX_PATH && file.contains('.') && file.split('.').all(word) && folder.is_none_or(|f| f.split('/').all(word))
}

fn crc32(data: &[u8]) -> u32 {
    let mut crc = flate2::Crc::new();
    crc.update(data);
    crc.sum()
}

pub fn encode(entries: &Entries) -> Result<Vec<u8>> {
    if !entries.keys().all(|path| is_valid_path(path)) {
        bail!("Invalid path in evidence archive");
    }
    let size = entries.iter().map(|(path, data)| LOCAL_HEADER + DIRECTORY_HEADER + 2 * path.len() + data.len()).sum::<usize>() + TRAILER;
    check_bounds(entries.len(), size)?;
    // The limits guarantee that all lengths fit into 32 bits, or 16 for paths and counts.
    let u32 = |n: usize| (n as u32).to_le_bytes();
    let u16 = |n: usize| (n as u16).to_le_bytes();
    let mut out = Vec::with_capacity(size);
    let mut directory = Vec::new();
    for (path, data) in entries {
        // Both headers share these fields: version 1.0, no flags, stored, 1980-01-01 00:00.
        let common = [&[10, 0, 0, 0, 0, 0, 0, 0, 33, 0][..], &crc32(data).to_le_bytes(), &u32(data.len()), &u32(data.len()),
                      &u16(path.len()), &[0, 0]].concat();
        directory.extend([b"PK\x01\x02\x0a\x00", &common[..], &[0; 10], &u32(out.len()), path.as_bytes()].concat());
        out.extend([b"PK\x03\x04", &common[..], path.as_bytes()].concat());
        out.extend(data);
    }
    let trailer = [b"PK\x05\x06\0\0\0\0", &u16(entries.len())[..], &u16(entries.len()), &u32(directory.len()), &u32(out.len()),
                   &[0, 0]].concat();
    out.extend(directory);
    out.extend(trailer);
    Ok(out)
}

/// Fails for every archive [`encode`] would not have written.
pub fn decode(bytes: &[u8]) -> Result<Entries> {
    check_bounds(1, bytes.len())?;
    let invalid = || Error::new("Invalid entry in evidence archive");
    let (mut rest, trailer) = bytes.split_at(bytes.len() - TRAILER);
    let count = usize::from(u16::from_le_bytes([trailer[10], trailer[11]]));
    check_bounds(count, bytes.len())?;
    let mut entries = Entries::new();
    for _ in 0..count {
        let (header, content) = rest.split_at_checked(LOCAL_HEADER).ok_or_else(invalid)?;
        if !header.starts_with(b"PK\x03\x04") {
            return Err(invalid());
        }
        let length = u32::from_le_bytes([header[18], header[19], header[20], header[21]]) as usize;
        let (path, content) = content.split_at_checked(usize::from(u16::from_le_bytes([header[26], header[27]]))).ok_or_else(invalid)?;
        let (data, following) = content.split_at_checked(length).ok_or_else(invalid)?;
        let path = std::str::from_utf8(path).map_err(|_| invalid())?;
        if entries.insert(path.into(), data.to_vec()).is_some() {
            bail!("Duplicate entry in evidence archive");
        }
        rest = following;
    }
    // Leaves a single interpretation. Checks the checksums, the directory with
    // its second copy of every name, the order and all unused fields as well.
    if encode(&entries)? != bytes {
        bail!("Non-canonical or damaged evidence archive");
    }
    Ok(entries)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries() -> Entries {
        [("b/x.bin", &b"data"[..]), ("a.json", b"")].map(|(path, data)| (path.to_string(), data.to_vec())).into()
    }

    #[test]
    fn every_changed_byte_is_found() {
        let bytes = encode(&entries()).unwrap();
        assert_eq!(decode(&bytes).unwrap(), entries());
        for index in 0..bytes.len() {
            let mut damaged = bytes.clone();
            damaged[index] ^= 1;
            assert!(decode(&damaged).is_err(), "{index}");
            assert!(decode(&bytes[..index]).is_err(), "{index}");
        }
        assert!(decode(&[bytes, vec![0]].concat()).is_err());
    }

    #[test]
    fn paths_cannot_leave_the_archive() {
        for (path, valid) in [("a.b", true), ("a/b0/c.d.e", true), ("a", false), ("a.b/c", false), ("../a.b", false), ("/a.b", false),
                              ("a//b.c", false), ("A.b", false), ("a.", false), (".a", false), ("ä.b", false)] {
            assert_eq!(encode(&[(path.to_string(), Vec::new())].into()).is_ok(), valid, "{path}");
        }
        assert!(encode(&Entries::new()).is_err());
    }
}
