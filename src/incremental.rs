// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared ISO 32000-1 incremental update reader/writer used by both PDF/A-3 attachment
//! embedding (`embed.rs`) and PAdES signing (`pades_sign.rs`).

use std::io::Write as _;

use lopdf::{Dictionary, Document, LoadOptions, Object, ObjectId, StringFormat};

use crate::{
    audit::is_pdf_bytes,
    error::PdfError,
    util::{DEFAULT_MAX_PDF_BYTES, DEFAULT_MAX_PDF_STREAM_BYTES, is_pdf_whitespace},
};

pub(crate) const MAX_UPDATE_INPUT_BYTES: usize = DEFAULT_MAX_PDF_BYTES;
pub(crate) const MAX_UPDATE_STREAM_BYTES: usize = DEFAULT_MAX_PDF_STREAM_BYTES;

/// Strictly parse an unencrypted PDF and return `(doc, prev_startxref_offset)`.
pub(crate) fn load_updatable_pdf(pdf_bytes: &[u8]) -> Result<(Document, usize), PdfError> {
    if pdf_bytes.len() > MAX_UPDATE_INPUT_BYTES {
        return Err(PdfError::SizeLimit(format!(
            "PDF input ({} bytes) exceeds update limit ({MAX_UPDATE_INPUT_BYTES} bytes)",
            pdf_bytes.len()
        )));
    }
    if !is_pdf_bytes(pdf_bytes) {
        return Err(PdfError::InvalidPdf(
            "input does not carry a valid %PDF- header".into(),
        ));
    }
    let doc = Document::load_mem_with_options(
        pdf_bytes,
        LoadOptions {
            strict: true,
            max_decompressed_size: Some(MAX_UPDATE_STREAM_BYTES),
            ..LoadOptions::default()
        },
    )
    .map_err(|err| {
        PdfError::InvalidPdf(format!("failed to parse PDF strictly for update: {err}"))
    })?;
    if doc.is_encrypted() || doc.trailer.has(b"Encrypt") {
        return Err(PdfError::Unsupported(
            "encrypted PDFs are not supported for incremental updates".into(),
        ));
    }
    let prev_xref = find_last_startxref(pdf_bytes)?;
    Ok((doc, prev_xref))
}

/// Strictly locate the trailing `startxref <offset> %%EOF` offset in `bytes` (within the final `window` bytes).
pub(crate) fn find_footer_startxref(bytes: &[u8], window: usize) -> Option<usize> {
    let tail_start = bytes.len().saturating_sub(window);
    let tail = &bytes[tail_start..];
    let eof_pos = tail.windows(5).rposition(|w| w == b"%%EOF")?;
    let after_eof = &tail[eof_pos + 5..];
    if after_eof
        .iter()
        .any(|&b| !is_pdf_whitespace(b) && b != b'%' && b != b'\x00')
    {
        return None;
    }
    let before_eof = &tail[..eof_pos];
    let before_eof_trimmed = trim_pdf_whitespace_end(before_eof);
    if !before_eof[before_eof_trimmed.len()..]
        .iter()
        .any(|&b| matches!(b, b'\r' | b'\n'))
    {
        return None;
    }
    let separator = before_eof_trimmed
        .iter()
        .rposition(|&b| is_pdf_whitespace(b))?;
    let (start, offset) = before_eof_trimmed.split_at(separator);
    let before_keyword = trim_pdf_whitespace_end(start).strip_suffix(b"startxref")?;
    if !before_keyword.is_empty() && !before_keyword.last().is_some_and(|&b| is_pdf_whitespace(b)) {
        return None;
    }
    let offset = trim_pdf_whitespace(offset);
    if offset.is_empty() || !offset.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let offset = std::str::from_utf8(offset).ok()?.parse().ok()?;
    (offset < bytes.len()).then_some(offset)
}

fn find_last_startxref(bytes: &[u8]) -> Result<usize, PdfError> {
    if let Some(offset) = find_footer_startxref(bytes, 2048) {
        return Ok(offset);
    }
    Err(PdfError::InvalidPdf(
        "PDF trailer missing valid startxref offset".into(),
    ))
}

fn trim_pdf_whitespace_end(mut bytes: &[u8]) -> &[u8] {
    while let Some((&last, rest)) = bytes.split_last() {
        if is_pdf_whitespace(last) {
            bytes = rest;
        } else {
            break;
        }
    }
    bytes
}

fn trim_pdf_whitespace(mut bytes: &[u8]) -> &[u8] {
    while let Some((&first, rest)) = bytes.split_first() {
        if is_pdf_whitespace(first) {
            bytes = rest;
        } else {
            break;
        }
    }
    trim_pdf_whitespace_end(bytes)
}

/// Append a standard incremental update revision containing `objects` to `original_pdf`.
pub(crate) fn append_plain_incremental_update(
    original_pdf: &[u8],
    doc: &Document,
    prev_xref: usize,
    next_id: u32,
    objects: Vec<(ObjectId, Object)>,
) -> Result<Vec<u8>, PdfError> {
    let mut out = Vec::with_capacity(original_pdf.len() + 4096);
    out.extend_from_slice(original_pdf);
    if !out.ends_with(b"\n") {
        out.push(b'\n');
    }
    let mut entries: Vec<(u32, u16, usize)> = Vec::with_capacity(objects.len());
    for (id, obj) in objects {
        let offset = out.len();
        write_indirect_object(&mut out, id, &obj);
        entries.push((id.0, id.1, offset));
    }
    write_incremental_xref_and_trailer(&mut out, doc, prev_xref, next_id, &mut entries)?;
    Ok(out)
}

pub(crate) fn write_incremental_xref_and_trailer(
    out: &mut Vec<u8>,
    doc: &Document,
    prev_xref: usize,
    next_id: u32,
    entries: &mut [(u32, u16, usize)],
) -> Result<(), PdfError> {
    entries.sort_by_key(|&(num, _, _)| num);
    let xref_offset = out.len();
    out.extend_from_slice(b"xref\n");

    let mut i = 0;
    while i < entries.len() {
        let start_num = entries[i].0;
        let mut end = i + 1;
        while end < entries.len() && entries[end - 1].0.checked_add(1) == Some(entries[end].0) {
            end += 1;
        }
        let count = end - i;
        let _ = writeln!(out, "{start_num} {count}");
        for &(_, gen_num, offset) in &entries[i..end] {
            let _ = writeln!(out, "{offset:010} {gen_num:05} n ");
        }
        i = end;
    }

    let mut trailer = Dictionary::new();
    trailer.set("Size", Object::Integer(i64::from(next_id)));
    if let Ok(root) = doc.trailer.get(b"Root") {
        trailer.set("Root", root.clone());
    }
    if let Ok(info) = doc.trailer.get(b"Info") {
        trailer.set("Info", info.clone());
    }
    if let Ok(id_arr) = doc.trailer.get(b"ID") {
        trailer.set("ID", id_arr.clone());
    }
    trailer.set("Prev", Object::Integer(prev_xref as i64));

    out.extend_from_slice(b"trailer\n");
    write_pdf_dict(out, &trailer);
    let _ = write!(out, "\nstartxref\n{xref_offset}\n%%EOF\n");
    Ok(())
}

pub(crate) fn write_indirect_object(out: &mut Vec<u8>, id: ObjectId, obj: &Object) {
    let _ = writeln!(out, "{} {} obj", id.0, id.1);
    write_pdf_object(out, obj);
    out.extend_from_slice(b"\nendobj\n");
}

fn write_pdf_name(out: &mut Vec<u8>, name: &[u8]) {
    const HEX_UPPER: &[u8; 16] = b"0123456789ABCDEF";
    out.push(b'/');
    for &b in name {
        if (0x21..=0x7E).contains(&b)
            && !matches!(
                b,
                b'#' | b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
            )
        {
            out.push(b);
        } else {
            out.push(b'#');
            out.push(HEX_UPPER[(b >> 4) as usize]);
            out.push(HEX_UPPER[(b & 0x0f) as usize]);
        }
    }
}

pub(crate) fn write_pdf_object(out: &mut Vec<u8>, obj: &Object) {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    match obj {
        Object::Null => out.extend_from_slice(b"null"),
        Object::Boolean(b) => out.extend_from_slice(if *b { b"true" } else { b"false" }),
        Object::Integer(i) => {
            let _ = write!(out, "{i}");
        }
        Object::Real(r) => {
            let _ = write!(out, "{r}");
        }
        Object::Name(n) => write_pdf_name(out, n),
        Object::String(bytes, fmt) => match fmt {
            StringFormat::Hexadecimal => {
                out.reserve(bytes.len() * 2 + 2);
                out.push(b'<');
                for &b in bytes {
                    out.push(HEX_LOWER[(b >> 4) as usize]);
                    out.push(HEX_LOWER[(b & 0x0f) as usize]);
                }
                out.push(b'>');
            }
            StringFormat::Literal => {
                out.push(b'(');
                for &b in bytes {
                    match b {
                        b'\\' => out.extend_from_slice(b"\\\\"),
                        b'(' => out.extend_from_slice(b"\\("),
                        b')' => out.extend_from_slice(b"\\)"),
                        b'\r' => out.extend_from_slice(b"\\r"),
                        b'\n' => out.extend_from_slice(b"\\n"),
                        _ => out.push(b),
                    }
                }
                out.push(b')');
            }
        },
        Object::Array(arr) => {
            out.push(b'[');
            for (idx, item) in arr.iter().enumerate() {
                if idx > 0 {
                    out.push(b' ');
                }
                write_pdf_object(out, item);
            }
            out.push(b']');
        }
        Object::Dictionary(d) => write_pdf_dict(out, d),
        Object::Stream(s) => {
            out.extend_from_slice(b"<<");
            for (k, v) in s.dict.iter() {
                if k.as_slice() == b"Length" {
                    continue;
                }
                out.push(b' ');
                write_pdf_name(out, k);
                out.push(b' ');
                write_pdf_object(out, v);
            }
            let _ = write!(out, " /Length {} >>\nstream\n", s.content.len());
            out.extend_from_slice(&s.content);
            out.extend_from_slice(b"\nendstream");
        }
        Object::Reference(r) => {
            let _ = write!(out, "{} {} R", r.0, r.1);
        }
    }
}

pub(crate) fn write_pdf_dict(out: &mut Vec<u8>, dict: &Dictionary) {
    out.extend_from_slice(b"<<");
    for (k, v) in dict.iter() {
        out.push(b' ');
        write_pdf_name(out, k);
        out.push(b' ');
        write_pdf_object(out, v);
    }
    out.extend_from_slice(b" >>");
}

#[cfg(feature = "pades")]
pub(crate) fn pdf_escape_literal(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '(' => out.push_str("\\("),
            ')' => out.push_str("\\)"),
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            _ => out.push(ch),
        }
    }
    out
}

pub(crate) fn format_pdf_date_utc(unix_secs: u64) -> String {
    let days = (unix_secs / 86_400) as i64;
    let rem = unix_secs % 86_400;
    let hour = rem / 3600;
    let minute = (rem % 3600) / 60;
    let second = rem % 60;

    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = (yoe as i64) + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = y + i64::from(m <= 2);

    format!("D:{year:04}{m:02}{d:02}{hour:02}{minute:02}{second:02}Z")
}
