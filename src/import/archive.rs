/*
 * Copyright (c) 2018-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! ZIP, TAR, GZIP and BZIP2.

use std::io::Read;

use super::media::{image_type, sniff_image};
use super::{Scopes, MAX_ARCHIVE_ENTRIES, MAX_ARCHIVE_NESTING_DEPTH, MAX_DECOMPRESSED_BYTES};
use crate::bytes::{to_base64, to_hex};
use crate::dcc;
use crate::error::{bail, Error, Result};
use crate::json::{self, Value};
use crate::model::InputFile;

struct Entry {
    path: String,
    data: Vec<u8>,
}

#[derive(Clone, Copy)]
enum Archive {
    Zip,
    Tar,
    Gzip,
    Bzip2,
}

/// What an archive may still contain.
struct Limits {
    entries: usize,
    bytes: usize,
}

impl Limits {
    fn too_many_bytes<T>() -> Result<T> {
        bail!("Decompressed archive size exceeded limit ({MAX_DECOMPRESSED_BYTES} bytes).")
    }
    fn too_many_entries<T>() -> Result<T> {
        bail!("Archive entry count exceeded limit ({MAX_ARCHIVE_ENTRIES}).")
    }
    fn read(&self, reader: impl Read, used: usize) -> Result<Vec<u8>> {
        let remaining = self.bytes - used;
        let mut data = Vec::new();
        reader.take(remaining as u64 + 1).read_to_end(&mut data).map_err(|e| Error::new(e.to_string()))?;
        if data.len() > remaining { Self::too_many_bytes() } else { Ok(data) }
    }
}

fn archive_type(data: &[u8]) -> Option<Archive> {
    match data {
        [b'P', b'K', 3 | 5 | 7, 4 | 6 | 8, ..] => Some(Archive::Zip),
        [0x1f, 0x8b, 8, ..] => Some(Archive::Gzip),
        [b'B', b'Z', b'h', ..] => Some(Archive::Bzip2),
        _ if has_tar_header(data) => Some(Archive::Tar),
        _ => None,
    }
}

/// A document that needs no unpacking.
fn document_info(file: &InputFile) -> Option<&'static str> {
    let data = &file.data[..];
    if file.name.ends_with(".chargy") {
        Some(".chargy file")
    } else if data.starts_with(b"<?xml ") || data.starts_with(b"\xef\xbb\xbf<?xml ") {
        Some("XML file")
    } else if dcc::is_certificate_mcbor(data) {
        Some("mCBOR file")
    } else {
        None
    }
}

/// Unpacks all archives, level by level, within the limits of an import.
pub(crate) fn unpack_archives(files: Vec<InputFile>, scopes: &mut Scopes) -> Vec<InputFile> {
    let mut remaining = MAX_DECOMPRESSED_BYTES;
    let mut pending = files;
    for depth in 0.. {
        let mut expanded = Vec::new();
        let mut found = false;
        for mut file in pending {
            if file.data.is_empty() {
                continue;
            }
            let image = image_type(&file, sniff_image(&file.data));
            if image.is_some() {
                file.media_type = file.media_type.or(image.map(str::to_string));
                file.info = Some("QR code image file".into());
                expanded.push(file);
                continue;
            }
            if let Some(info) = document_info(&file) {
                file.info = Some(info.into());
                expanded.push(file);
                continue;
            }
            let Some(archive) = archive_type(&file.data) else {
                file.exception = Some("Unknown file type!".into());
                expanded.push(file);
                continue;
            };
            let limits = Limits { entries: MAX_ARCHIVE_ENTRIES.saturating_sub(expanded.len()), bytes: remaining };
            match unpack(&file, archive, depth, &limits) {
                Ok(entries) if entries.is_empty() => {}
                Ok(entries) => match open(&mut expanded, &file, entries, scopes) {
                    Ok(bytes) => {
                        remaining -= bytes;
                        found = true;
                    }
                    Err(e) => {
                        file.exception = Some(e.to_string());
                        expanded.push(file);
                    }
                },
                Err(e) => {
                    file.exception = Some(e.to_string());
                    expanded.push(file);
                }
            }
        }
        pending = expanded;
        if !found {
            break;
        }
    }
    pending
}

fn unpack(file: &InputFile, archive: Archive, depth: usize, limits: &Limits) -> Result<Vec<Entry>> {
    if depth >= MAX_ARCHIVE_NESTING_DEPTH {
        bail!("Archive nesting depth exceeded limit ({MAX_ARCHIVE_NESTING_DEPTH}).");
    }
    if limits.entries == 0 {
        return Limits::too_many_entries();
    }
    if limits.bytes == 0 {
        return Limits::too_many_bytes();
    }
    let data = &file.data[..];
    let stream = match archive {
        Archive::Zip => return unpack_zip(data, limits),
        Archive::Tar => return unpack_tar(data, limits),
        Archive::Gzip => limits.read(flate2::read::MultiGzDecoder::new(data), 0)?,
        Archive::Bzip2 => limits.read(bzip2::read::MultiBzDecoder::new(data), 0)?,
    };
    // An ordinary document can be long enough for a TAR header, too.
    let entries = if has_tar_header(&stream) { unpack_tar(&stream, limits)? } else { Vec::new() };
    Ok(if entries.is_empty() { vec![Entry { path: without_extension(&file.name).into(), data: stream }] } else { entries })
}

fn without_extension(name: &str) -> &str {
    name.rsplit_once('.').map_or("", |(stem, _)| stem)
}

fn field(header: &[u8], offset: usize, length: usize) -> String {
    let bytes = &header[offset..offset + length];
    let end = bytes.iter().position(|b| *b == 0).unwrap_or(length);
    String::from_utf8_lossy(&bytes[..end]).trim().to_string()
}

fn has_tar_header(data: &[u8]) -> bool {
    let Some(header) = data.get(..512) else { return false };
    let sum: u64 = header.iter().enumerate().map(|(i, b)| if (148..156).contains(&i) { 32 } else { u64::from(*b) }).sum();
    u64::from_str_radix(&field(header, 148, 8), 8) == Ok(sum)
}

fn unpack_tar(data: &[u8], limits: &Limits) -> Result<Vec<Entry>> {
    let mut entries = Vec::new();
    let (mut offset, mut total) = (0usize, 0usize);
    while let Some(header) = data.get(offset..offset + 512) {
        let name = field(header, 0, 100);
        let size = field(header, 124, 12);
        let size = if size.is_empty() { Some(0) } else { usize::from_str_radix(&size, 8).ok() };
        let Some(size) = size.filter(|_| !name.is_empty()) else { break };
        let start = offset + 512;
        let Some(content) = start.checked_add(size).and_then(|end| data.get(start..end)) else { break };
        // Everything but directories.
        if header[156] != b'5' {
            total += size;
            if entries.len() >= limits.entries {
                return Limits::too_many_entries();
            }
            if total > limits.bytes {
                return Limits::too_many_bytes();
            }
            let prefix = field(header, 345, 155);
            let path = if prefix.is_empty() { name } else { format!("{prefix}/{name}") };
            entries.push(Entry { path, data: content.to_vec() });
        }
        offset = start + size.div_ceil(512) * 512;
    }
    Ok(entries)
}

fn u16_at(data: &[u8], offset: usize) -> Option<usize> {
    Some(u16::from_le_bytes(data.get(offset..offset + 2)?.try_into().ok()?) as usize)
}

fn u32_at(data: &[u8], offset: usize) -> Option<usize> {
    Some(u32::from_le_bytes(data.get(offset..offset + 4)?.try_into().ok()?) as usize)
}

fn unpack_zip(data: &[u8], limits: &Limits) -> Result<Vec<Entry>> {
    let first = data.len().saturating_sub(65_557);
    let end = data.len().checked_sub(22).and_then(|last| (first..=last).rev().find(|at| data[*at..].starts_with(b"PK\x05\x06")));
    let Some(end) = end else { return Ok(Vec::new()) };
    let (Some(count), Some(mut offset)) = (u16_at(data, end + 10), u32_at(data, end + 16)) else { return Ok(Vec::new()) };
    if count > limits.entries {
        return Limits::too_many_entries();
    }
    let mut entries = Vec::new();
    let mut total = 0;
    for _ in 0..count {
        let Some((entry, next)) = zip_entry(data, offset) else { break };
        offset = next;
        if entry.path.ends_with('/') {
            continue;
        }
        if entry.size > limits.bytes - total {
            return Limits::too_many_bytes();
        }
        let content = match entry.compression {
            0 => limits.read(entry.data, total)?,
            8 => limits.read(flate2::read::DeflateDecoder::new(entry.data), total)?,
            _ => continue,
        };
        total += content.len();
        entries.push(Entry { path: entry.path, data: content });
    }
    Ok(entries)
}

struct ZipEntry<'a> {
    path: String,
    compression: usize,
    /// The unpacked size the archive claims.
    size: usize,
    data: &'a [u8],
}

/// The entry of the central directory at `offset`, and where the next one is.
fn zip_entry(data: &[u8], offset: usize) -> Option<(ZipEntry<'_>, usize)> {
    let central = data.get(offset..)?;
    let local = data.get(u32_at(central, 42)?..)?;
    if !central.starts_with(b"PK\x01\x02") || !local.starts_with(b"PK\x03\x04") {
        return None;
    }
    let name = u16_at(central, 28)?;
    let start = 30 + u16_at(local, 26)? + u16_at(local, 28)?;
    let entry = ZipEntry {
        path: String::from_utf8_lossy(central.get(46..46 + name)?).into_owned(),
        compression: u16_at(central, 10)?,
        size: u32_at(central, 24)?,
        data: local.get(start..start + u32_at(central, 20)?)?,
    };
    Some((entry, offset + 46 + name + u16_at(central, 30)? + u16_at(central, 32)?))
}

/// Evidence packages have an authenticated entry point of their own.
fn is_evidence_package(name: &str, entries: &[Entry]) -> bool {
    let has = |path: &str| entries.iter().any(|entry| entry.path == path);
    let name = name.to_lowercase();
    name.ends_with(".vep") || name.ends_with(".vepl")
        || (has("evidence.vep") && has("timestamps/0001.cose"))
        || (has("manifest.mcbor") && has("reports/verification.mcbor"))
}

/// ChargePoint signs the exact bytes of `secrrct` and packs the signature next
/// to it. Together they are one document. A text that is not UTF-8 is refused,
/// because reading it would replace some of its characters.
fn charge_point_document(entries: &[Entry]) -> Result<Option<Vec<u8>>> {
    let find = |path: &str| entries.iter().rev().find(|entry| entry.path == path).map(|entry| &entry.data).filter(|data| !data.is_empty());
    let (Some(payload), Some(signature)) = (find("secrrct"), find("secrrct.sign")) else { return Ok(None) };
    let text = std::str::from_utf8(payload).map_err(|e| Error::new(format!("Invalid chargepoint 'secrrct' file: {e}")))?;
    // A byte order mark is signed as well, but it is no part of the JSON.
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    if text.is_empty() {
        return Ok(None);
    }
    let Value::Object(mut record) = json::parse(text)? else { bail!("Invalid chargepoint 'secrrct' JSON file!") };
    record.insert("original".into(), to_base64(payload).into());
    record.insert("signature".into(), to_hex(signature).into());
    Ok(Some(json::stringify(&record.into()).into_bytes()))
}

/// Adds the content of an archive and returns its size.
fn open(output: &mut Vec<InputFile>, parent: &InputFile, mut entries: Vec<Entry>, scopes: &mut Scopes) -> Result<usize> {
    let bytes = entries.iter().map(|entry| entry.data.len()).sum();
    if is_evidence_package(&parent.name, &entries) {
        bail!("Open verification evidence packages with their own function.");
    }
    let mut add = |name: &str, data, scope| output.push(InputFile { scope, ..InputFile::new(name, data) });
    if entries.len() == 1 {
        add(without_extension(&parent.name), entries.remove(0).data, parent.scope);
    } else if let Some(document) = charge_point_document(&entries)? {
        add(&parent.name, document, parent.scope);
    } else {
        let scope = scopes.add();
        for entry in entries {
            add(entry.path.rsplit('/').next().unwrap_or_default(), entry.data, scope);
        }
    }
    Ok(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bytes::from_base64;
    use crate::testing::{fixture, gzip, tar, zip, ZipFile};

    fn names(files: &[InputFile]) -> Vec<&str> {
        files.iter().map(|file| file.name.as_str()).collect()
    }

    #[test]
    fn nested_archives() {
        let inner = gzip(&tar(&[("x/a.ocmf", b"OCMF|{}"), ("x/b-publicKey.txt", b"30")]));
        let mut scopes = Scopes::new();
        let files = unpack_archives(vec![InputFile::new("all.tar.gz.gz", gzip(&inner)), InputFile::new("c.txt", *b"c")], &mut scopes);
        assert_eq!(names(&files), ["a.ocmf", "b-publicKey.txt", "c.txt"]);
        assert_eq!(files.iter().map(|f| f.scope).collect::<Vec<_>>(), [1, 1, 0]);
    }

    #[test]
    fn charge_point_pair() {
        let archive = tar(&[("secrrct", b"{\"a\": 1}"), ("secrrct.sign", &[1, 255])]);
        let files = unpack_archives(vec![InputFile::new("x.tar", archive)], &mut Scopes::new());
        assert_eq!(String::from_utf8_lossy(&files[0].data), r#"{"a":1,"original":"eyJhIjogMX0=","signature":"01ff"}"#);

        // The original has the signed bytes, with a byte order mark as well.
        let archive = |text: &[u8]| vec![InputFile::new("x.tar", tar(&[("secrrct", text), ("secrrct.sign", &[1])]))];
        let files = unpack_archives(archive("\u{feff}{}".as_bytes()), &mut Scopes::new());
        assert_eq!(String::from_utf8_lossy(&files[0].data), r#"{"original":"77u/e30=","signature":"01"}"#);
        let files = unpack_archives(archive(b"{\"a\": \"K\xf6ln\"}"), &mut Scopes::new());
        assert!(files.len() == 1 && files[0].exception.is_some());
    }

    #[test]
    fn bombs() {
        let bomb = gzip(&vec![b' '; MAX_DECOMPRESSED_BYTES + 1]);
        let files = unpack_archives(vec![InputFile::new("a.gz", bomb)], &mut Scopes::new());
        assert!(files[0].exception.as_ref().unwrap().contains("size exceeded"));
        let deep = (0..8).fold(b"x".to_vec(), |data, _| gzip(&data));
        let files = unpack_archives(vec![InputFile::new("a", deep)], &mut Scopes::new());
        assert!(files[0].exception.as_ref().unwrap().contains("nesting"));
    }

    fn unpack_one(name: &str, data: Vec<u8>) -> Vec<InputFile> {
        unpack_archives(vec![InputFile::new(name, data)], &mut Scopes::new())
    }

    fn refused(files: &[InputFile], reason: &str) -> bool {
        matches!(files, [file] if file.exception.as_ref().is_some_and(|exception| exception.contains(reason)))
    }

    #[test]
    fn zip_archives() {
        let text = "a long text ".repeat(100);
        let archive = zip(&[
            ZipFile::new("folder/", b""), ZipFile::new("folder/stored.txt", b"stored"),
            ZipFile { compression: 8, ..ZipFile::new("deflated.txt", text.as_bytes()) },
            ZipFile { compression: 99, ..ZipFile::new("encrypted.txt", b"secret") },
            // Only the last part counts, so that nothing looks like a path.
            ZipFile::new("../../etc/evil.txt", b"nope"),
        ]);
        let files = unpack_one("a.zip", archive);
        assert_eq!(names(&files), ["stored.txt", "deflated.txt", "evil.txt"]);
        assert_eq!((files[0].data.as_slice(), files[1].data.as_slice()), (&b"stored"[..], text.as_bytes()));
        assert!(files.iter().all(|file| file.scope == 1));

        let files = unpack_one("chargeIT-Testdata-02.zip", fixture("chargeIT/chargeIT-Testdata-02.zip"));
        assert_eq!((names(&files), &files[0].data), (vec!["chargeIT-Testdata-02"], &fixture("chargeIT/chargeIT-Testdata-02.chargy")));
    }

    #[test]
    fn zip_archives_may_not_lie_about_sizes() {
        let too_long = vec![b' '; MAX_DECOMPRESSED_BYTES + 1];
        let bomb = || ZipFile { compression: 8, ..ZipFile::new("bomb.xml", &too_long) };
        for claimed in [0, 1, too_long.len() as u32] {
            let files = unpack_one("a.zip", zip(&[ZipFile { claimed_size: Some(claimed), ..bomb() }]));
            assert!(refused(&files, "size exceeded"), "{claimed}");
        }
        // What is claimed counts even if it is not there.
        let small = ZipFile::new("a.xml", b"<a/>");
        assert!(refused(&unpack_one("a.zip", zip(&[ZipFile { claimed_size: Some(u32::MAX), ..small }])), "size exceeded"));
        // All entries together.
        let third = vec![b' '; MAX_DECOMPRESSED_BYTES / 3 + 1];
        for claimed_size in [Some(0), None] {
            let third = || ZipFile { compression: 8, claimed_size, ..ZipFile::new("third.xml", &third) };
            assert!(refused(&unpack_one("a.zip", zip(&[third(), third(), third()])), "size exceeded"));
            assert_eq!(unpack_one("a.zip", zip(&[third(), third()])).len(), 2);
        }
        let archive = |files: &[(&str, &[u8])]| unpack_one("a.tar", tar(files));
        assert!(refused(&archive(&[("a.xml", &third[..]); 3]), "size exceeded"));
        assert_eq!(archive(&[("a.xml", &third[..]); 2]).len(), 2);
        // More compressed bytes than the archive has.
        for stored_size in [MAX_DECOMPRESSED_BYTES as u32 + 1_024, u32::MAX] {
            let lie = ZipFile { stored_size: Some(stored_size), claimed_size: Some(0), ..ZipFile::new("../../evil.xml", &[0; 16]) };
            assert!(unpack_one("lie.zip", zip(&[lie])).is_empty());
        }
    }

    #[test]
    fn broken_zip_archives_are_no_panic() {
        let archive = zip(&[ZipFile { compression: 8, ..ZipFile::new("a.txt", b"some text some text") }, ZipFile::new("b.txt", b"b")]);
        for length in 0..archive.len() {
            unpack_one("a.zip", archive[..length].to_vec());
        }
        for index in 0..archive.len() {
            for value in [0, 1, 0x7f, 0xff] {
                let mut changed = archive.clone();
                changed[index] = value;
                unpack_one("a.zip", changed);
            }
        }
    }

    #[test]
    fn the_number_of_files_is_limited() {
        let many = |count: usize| vec![("a.txt", &b"a"[..]); count];
        let zipped = |count| zip(&many(count).into_iter().map(|(name, data)| ZipFile::new(name, data)).collect::<Vec<_>>());
        for archive in [tar(&many(MAX_ARCHIVE_ENTRIES)), zipped(MAX_ARCHIVE_ENTRIES)] {
            assert_eq!(unpack_one("a", archive).len(), MAX_ARCHIVE_ENTRIES);
        }
        for archive in [tar(&many(MAX_ARCHIVE_ENTRIES + 1)), zipped(MAX_ARCHIVE_ENTRIES + 1), gzip(&tar(&many(MAX_ARCHIVE_ENTRIES + 1)))] {
            assert!(refused(&unpack_one("a", archive), "entry count"));
        }
        // An archive that only claims to have that many.
        let mut claims = zip(&[ZipFile::new("a.txt", b"a")]);
        let end = claims.len() - 22;
        claims[end + 10..end + 12].copy_from_slice(&(MAX_ARCHIVE_ENTRIES as u16 + 1).to_le_bytes());
        assert!(refused(&unpack_one("a", claims), "entry count"));
        // Two archives share the limit.
        let half = || InputFile::new("a", zipped(MAX_ARCHIVE_ENTRIES / 2 + 1));
        let files = unpack_archives(vec![half(), half()], &mut Scopes::new());
        assert_eq!(files.len(), MAX_ARCHIVE_ENTRIES / 2 + 2);
        assert!(refused(&files[files.len() - 1..], "entry count"));
    }

    #[test]
    fn the_budget_is_that_of_the_import() {
        let part = || InputFile::new("a.txt.gz", gzip(&vec![b' '; MAX_DECOMPRESSED_BYTES / 2 + 1]));
        let files = unpack_archives(vec![part(), part()], &mut Scopes::new());
        assert!(files[0].exception.as_deref() == Some("Unknown file type!") && refused(&files[1..], "size exceeded"));
        // The next import has its own.
        assert!(!refused(&unpack_archives(vec![part()], &mut Scopes::new()), "size exceeded"));
    }

    /// 357 bytes that become 51 MiB.
    #[test]
    fn bzip2_bombs() {
        let bomb = from_base64(
            "QlpoMTFBWSZTWX6yQ8QADQTAAMAAAAggACCkCDSoKjEqCo5igrJMprL9ZIeIABoJgAGAAAAQQABBSBBpUFRiVBUcxQVkmU1l+skPEAA0EwADAAAA\
             IIAAgpAg0qCoxKgqOYoKyTKay/WSHiAAaCYABgAAAEEAAQUgQaVBUYlQVHMUFZJlNZfrJDxAANBMAAwAAACCAAIKQINKgqMSoKjmKCskymsv1kh4\
             gAGgmAAYAAABBAAEFIEGlQVGJUFRzFBWSZTWX6yQ8QADQTAAMAAAAggACCkCDSoKjEqCo5igrJMprL9ZIeIABoJgAGAAAAQQABBSBBpUFRiVBUcx\
             QVkmU1l+skPEAA0EwADAAAAIIAAgpAg0qCoxKgqOYoKyTKay/WSHiAAaCYABgAAAEEAAQUgQaVBUYlQVHMUFZJlNZYYYPJAATCNAAwAAAAIAIIAA\
             wzAUppoQUbCIKPF3JFOFCQRK+TDw");
        assert!(bomb.len() < 512);
        assert!(refused(&unpack_one("bomb.tar.bz2", bomb), "size exceeded"));
        let files = unpack_one("sample.txt.bz2", from_base64(
            "QlpoMTFBWSZTWWM8iigAAAMZgAACEAASZMwQIAAiAAyEDQNDH2LCHQgeyfF3JFOFCQYzyKKA"));
        assert_eq!((names(&files), files[0].data.as_slice()), (vec!["sample.txt"], &b"hello-bzip2-test"[..]));
    }

    #[test]
    fn nesting_up_to_the_limit() {
        let nested = |depth| (0..depth).fold(b"text".to_vec(), |data, _| gzip(&data));
        let files = unpack_one("a", nested(MAX_ARCHIVE_NESTING_DEPTH));
        assert_eq!((files[0].data.as_slice(), files[0].exception.as_deref()), (&b"text"[..], Some("Unknown file type!")));
        assert!(refused(&unpack_one("a", nested(MAX_ARCHIVE_NESTING_DEPTH + 1)), "nesting depth"));
    }

    #[test]
    fn tar_archives_that_lie() {
        let sized = |size: &str| {
            let mut archive = tar(&[("../../etc/passwd", b"text")]);
            archive[124..124 + size.len()].copy_from_slice(size.as_bytes());
            archive[148..156].fill(b' ');
            let sum: u64 = archive[..512].iter().map(|b| u64::from(*b)).sum();
            archive[148..155].copy_from_slice(format!("{sum:06o}\0").as_bytes());
            archive
        };
        assert_eq!(names(&unpack_one("a.tar", sized("00000000004"))), ["a"]);
        for size in ["77777777777", "0000000000x", "-0000000001"] {
            assert!(unpack_one("a.tar", sized(size)).is_empty(), "{size}");
        }
        // Without its checksum it is no archive at all.
        let mut broken = tar(&[("a", b"text")]);
        broken[0] ^= 1;
        assert!(refused(&unpack_one("a.tar", broken), "Unknown file type"));
    }

    #[test]
    fn evidence_packages_are_no_ordinary_archives() {
        for (name, paths) in [
            ("a.vep", ["record.chargy", "b"]), ("A.VEPL", ["record.chargy", "b"]),
            ("a.zip", ["evidence.vep", "timestamps/0001.cose"]), ("a.zip", ["manifest.mcbor", "reports/verification.mcbor"]),
        ] {
            let files = unpack_one(name, zip(&paths.map(|path| ZipFile::new(path, b"{}"))));
            assert!(refused(&files, "Open verification evidence packages"), "{name} {paths:?}");
        }
        assert_eq!(unpack_one("a.zip", zip(&["evidence.vep", "manifest.mcbor"].map(|path| ZipFile::new(path, b"{}")))).len(), 2);
    }
}
