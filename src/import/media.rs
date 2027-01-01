/*
 * Copyright (c) 2018-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of ChargyCore <https://github.com/OpenChargingCloud/ChargyCore.RS>
 * SPDX-License-Identifier: AGPL-3.0-only
 */

//! Attachments of PDF files and QR codes in pictures.

use super::Scopes;
use crate::model::InputFile;

const SVG: &str = "image/svg+xml";

/// The type of a picture that could contain a QR code. The content counts
/// first, then the stated type, then the name.
pub(super) fn image_type(file: &InputFile, detected: Option<&'static str>) -> Option<&'static str> {
    let declared = file.media_type.as_deref().map(|t| t.split(';').next().unwrap_or_default().trim().to_lowercase());
    detected.or_else(|| {
        ["image/png", "image/jpeg", "image/jpg", "image/gif", "image/webp", "image/bmp", "image/svg", SVG]
            .into_iter().find(|known| declared.as_deref() == Some(known))
    }).or_else(|| {
        let name = file.name.to_lowercase();
        [(".png", "image/png"), (".jpeg", "image/jpeg"), (".jpg", "image/jpeg"), (".gif", "image/gif"),
         (".webp", "image/webp"), (".bmp", "image/bmp"), (".svg", SVG)]
            .into_iter().find(|(extension, _)| name.ends_with(extension)).map(|(_, known)| known)
    })
}

pub(super) fn sniff_image(data: &[u8]) -> Option<&'static str> {
    match data {
        [0x89, b'P', b'N', b'G', ..] => Some("image/png"),
        [0xff, 0xd8, 0xff, ..] => Some("image/jpeg"),
        [b'G', b'I', b'F', ..] => Some("image/gif"),
        [b'B', b'M', ..] => Some("image/bmp"),
        [b'R', b'I', b'F', b'F', _, _, _, _, b'W', b'E', b'B', b'P', ..] => Some("image/webp"),
        _ => None,
    }
}

/// The name of the document a QR code contains.
fn text_file_name(name: &str, text: &str) -> String {
    let separator = name.rfind(['/', '\\']);
    let stem = match name.rfind('.') {
        Some(dot) if separator.is_none_or(|at| dot > at) => &name[..dot],
        _ => name,
    };
    let extension = match text {
        t if t.starts_with('<') => "xml",
        t if t.starts_with('{') || t.starts_with('[') => "json",
        t if t.starts_with("OCMF|") => "ocmf",
        _ => "txt",
    };
    format!("{stem}.{extension}")
}

/// Replaces pictures by the text of their QR code.
pub(crate) fn read_qr_codes(files: Vec<InputFile>) -> Vec<InputFile> {
    files.into_iter().map(|mut file| {
        let Some(image) = image_type(&file, None) else { return file };
        match qr_code_text(&file.data, image) {
            Some(text) => InputFile {
                media_type: Some("text/plain".into()),
                info: Some("Text extracted from QR code image".into()),
                scope: file.scope,
                ..InputFile::new(text_file_name(&file.name, &text), text)
            },
            None => {
                file.info = None;
                file.exception = Some("No QR code with charge transparency data found!".into());
                file
            }
        }
    }).collect()
}

/// Replaces PDF files by the documents attached to them.
pub(crate) fn unpack_pdfs(files: &[InputFile], scopes: &mut Scopes) -> Vec<InputFile> {
    const TYPES: [(&str, &str, &str); 7] = [
        (".chargy", "application/chargy", "A CHARGY"), (".mcbor", "application/vnd.ptb.dcc+cbor", "An mCBOR"),
        (".cbor", "application/cbor", "A CBOR"), (".dcc", "application/xml", "A DCC"), (".xml", "application/xml", "A XML"),
        (".json", "application/json", "A JSON"), (".csv", "text/csv", "A CSV"),
    ];
    let mut expanded = Vec::new();
    for file in files {
        if file.media_type.as_deref() != Some("application/pdf") && !file.name.ends_with(".pdf") {
            expanded.push(InputFile { scope: 0, ..file.clone() });
            continue;
        }
        let scope = scopes.add();
        for (name, data) in pdf_attachments(&file.data) {
            if let Some((_, media_type, kind)) = TYPES.iter().find(|(extension, ..)| name.ends_with(extension)) {
                expanded.push(InputFile {
                    media_type: Some((*media_type).into()),
                    info: Some(format!("{kind} file extracted from a PDF/A-3 or newer attachment")),
                    scope,
                    ..InputFile::new(name, data)
                });
            }
        }
    }
    expanded
}

#[cfg(not(feature = "qr-codes"))]
fn qr_code_text(_data: &[u8], _media_type: &str) -> Option<String> {
    None
}

#[cfg(feature = "qr-codes")]
fn qr_code_text(data: &[u8], media_type: &str) -> Option<String> {
    let picture = if media_type.starts_with("image/svg") { render_svg(data)? } else { decode_picture(data)? };
    [false, true].into_iter().find_map(|inverted| {
        let mut grid = rqrr::PreparedImage::prepare_from_greyscale(picture.width() as usize, picture.height() as usize, |x, y| {
            let level = picture.get_pixel(x as u32, y as u32).0[0];
            if inverted { 255 - level } else { level }
        });
        grid.detect_grids().into_iter().find_map(|code| code.decode().ok())
            .map(|(_, text)| super::trim(&text).to_string()).filter(|text| !text.is_empty())
    })
}

#[cfg(feature = "qr-codes")]
const MAX_PICTURE_SIZE: u32 = 8_192;

#[cfg(feature = "qr-codes")]
fn decode_picture(data: &[u8]) -> Option<image::GrayImage> {
    let mut reader = image::ImageReader::new(std::io::Cursor::new(data)).with_guessed_format().ok()?;
    let mut limits = image::Limits::default();
    limits.max_image_width = Some(MAX_PICTURE_SIZE);
    limits.max_image_height = Some(MAX_PICTURE_SIZE);
    reader.limits(limits);
    // Transparent parts are paper.
    let mut picture = reader.decode().ok()?.into_rgba8();
    for pixel in picture.pixels_mut() {
        let [r, g, b, a] = pixel.0.map(u32::from);
        pixel.0 = [r, g, b, 255].map(|c| ((c * a + 255 * (255 - a)) / 255) as u8);
    }
    Some(image::DynamicImage::ImageRgba8(picture).into_luma8())
}

#[cfg(feature = "qr-codes")]
fn render_svg(data: &[u8]) -> Option<image::GrayImage> {
    use resvg::{tiny_skia, usvg};
    // By default a drawing could make this read any file of the computer.
    #[allow(clippy::needless_update)] // There is a font resolver too, when another crate enables the texts of usvg.
    let resolvers = usvg::Resolvers {
        image_href: usvg::ImageHrefResolver {
            resolve_data: usvg::ImageHrefResolver::default_data_resolver(),
            resolve_string: Box::new(|_, _, _| None),
        },
        ..Default::default()
    };
    let tree = usvg::Tree::from_data(data, &usvg::Options::default(), &resolvers).ok()?;
    let size = tree.size();
    // Small drawings are enlarged, so that every module gets enough pixels.
    let longest = size.width().max(size.height());
    let scale = (longest.clamp(1_024.0, 4_096.0)) / longest;
    let (width, height) = ((size.width() * scale).ceil() as u32, (size.height() * scale).ceil() as u32);
    let mut pixels = tiny_skia::Pixmap::new(width, height)?;
    pixels.fill(tiny_skia::Color::WHITE);
    resvg::render(&tree, tiny_skia::Transform::from_scale(scale, scale), &mut pixels.as_mut());
    let picture = image::RgbaImage::from_raw(width, height, pixels.take())?;
    Some(image::DynamicImage::ImageRgba8(picture).into_luma8())
}

#[cfg(not(feature = "pdf"))]
fn pdf_attachments(_data: &[u8]) -> Vec<(String, Vec<u8>)> {
    Vec::new()
}

/// All files of the name tree `EmbeddedFiles`.
#[cfg(feature = "pdf")]
fn pdf_attachments(data: &[u8]) -> Vec<(String, Vec<u8>)> {
    use lopdf::{Dictionary, Document, Object};

    const MAX_NODES: usize = 10_000;

    fn dictionary<'a>(document: &'a Document, parent: &'a Dictionary, key: &[u8]) -> Option<&'a Dictionary> {
        document.dereference(parent.get(key).ok()?).ok()?.1.as_dict().ok()
    }
    fn attachment(document: &Document, specification: &Object) -> Option<(String, Vec<u8>)> {
        let specification = document.dereference(specification).ok()?.1.as_dict().ok()?;
        let name = [&b"UF"[..], b"F"].into_iter().find_map(|key| {
            lopdf::decode_text_string(document.dereference(specification.get(key).ok()?).ok()?.1).ok()
        })?;
        let files = dictionary(document, specification, b"EF")?;
        let stream = [&b"UF"[..], b"F"].into_iter()
            .find_map(|key| document.dereference(files.get(key).ok()?).ok()?.1.as_stream().ok())?;
        let content = if stream.dict.has(b"Filter") {
            stream.decompressed_content_with_limit(super::MAX_DECOMPRESSED_BYTES).ok()?
        } else {
            stream.content.clone()
        };
        Some((name.rsplit(['/', '\\']).next().unwrap_or_default().to_string(), content))
    }

    let Ok(document) = Document::load_mem(data) else { return Vec::new() };
    let root = document.catalog().ok().and_then(|catalog| dictionary(&document, dictionary(&document, catalog, b"Names")?, b"EmbeddedFiles"));
    let mut pending: Vec<&Dictionary> = root.into_iter().collect();
    let mut attachments = Vec::new();
    let mut nodes = 0;
    while let Some(node) = pending.pop() {
        nodes += 1;
        if nodes > MAX_NODES {
            break;
        }
        let list = |key: &[u8]| node.get(key).ok().and_then(|o| document.dereference(o).ok()).and_then(|(_, o)| o.as_array().ok());
        for [_, file] in list(b"Names").into_iter().flat_map(|names| names.as_chunks::<2>().0) {
            attachments.extend(attachment(&document, file));
        }
        for kid in list(b"Kids").into_iter().flatten().rev() {
            pending.extend(document.dereference(kid).ok().and_then(|(_, kid)| kid.as_dict().ok()));
        }
    }
    attachments
}
