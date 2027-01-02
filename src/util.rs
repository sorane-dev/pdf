// SPDX-License-Identifier: MIT OR Apache-2.0

//! Small self-contained XML/HTML escaping and text helpers used by `sorane-pdf`.

/// Escape XML/SVG/HTML special characters (`&`, `<`, `>`, `"`, `'`).
pub(crate) fn escape_xml(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for ch in input.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
    out
}

/// Return `true` if `bytes` start with a UTF-32LE or UTF-32BE BOM.
pub(crate) fn is_utf32_bom(bytes: &[u8]) -> bool {
    bytes.starts_with(&[0xFF, 0xFE, 0x00, 0x00]) || bytes.starts_with(&[0x00, 0x00, 0xFE, 0xFF])
}

/// Return `true` if `bytes` start with a UTF-7 BOM or UTF-7-encoded `<` (`+ADw`..`+ADz`).
pub(crate) fn has_utf7_prefix(bytes: &[u8]) -> bool {
    if bytes.starts_with(b"+/v8")
        || bytes.starts_with(b"+/v9")
        || bytes.starts_with(b"+/v+")
        || bytes.starts_with(b"+/v/")
    {
        return true;
    }
    let trimmed = bytes
        .iter()
        .position(|b| !b.is_ascii_whitespace())
        .map_or(&[][..], |idx| &bytes[idx..]);
    trimmed.starts_with(b"+ADw")
        || trimmed.starts_with(b"+ADx")
        || trimmed.starts_with(b"+ADy")
        || trimmed.starts_with(b"+ADz")
}

/// Heuristic check for whether raw bytes appear to contain an XML payload
/// (UTF-8 / BOM / UTF-16 / UTF-32 / UTF-7).
pub(crate) fn looks_like_xml(bytes: &[u8]) -> bool {
    if is_utf32_bom(bytes) || has_utf7_prefix(bytes) {
        return true;
    }
    let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if stripped.starts_with(&[0xFF, 0xFE, b'<', 0x00])
        || stripped.starts_with(&[0xFE, 0xFF, 0x00, b'<'])
        || stripped.starts_with(&[b'<', 0x00, b'?', 0x00])
        || stripped.starts_with(&[0x00, b'<', 0x00, b'?'])
        || stripped.starts_with(&[b'<', 0x00, b'!', 0x00])
        || stripped.starts_with(&[0x00, b'<', 0x00, b'!'])
    {
        return true;
    }
    for &b in stripped.iter().take(256) {
        if b.is_ascii_whitespace() {
            continue;
        }
        return b == b'<';
    }
    false
}

fn decode_xml_bytes_for_scan(bytes: &[u8]) -> String {
    if let Some(rest) = bytes.strip_prefix(&[0xFF, 0xFE]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if let Some(rest) = bytes.strip_prefix(&[0xFE, 0xFF]) {
        let units: Vec<u16> = rest
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_be_bytes)
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.starts_with(&[b'<', 0x00, b'?', 0x00]) || bytes.starts_with(&[b'<', 0x00, b'!', 0x00])
    {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_le_bytes)
            .collect();
        return String::from_utf16_lossy(&units);
    }
    if bytes.starts_with(&[0x00, b'<', 0x00, b'?']) || bytes.starts_with(&[0x00, b'<', 0x00, b'!'])
    {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .copied()
            .map(u16::from_be_bytes)
            .collect();
        return String::from_utf16_lossy(&units);
    }
    let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    String::from_utf8_lossy(stripped).into_owned()
}

fn decode_basic_xml_char_refs(input: &str) -> String {
    let bytes = input.as_bytes();
    let mut out = String::with_capacity(input.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'&'
            && bytes.get(i + 1) == Some(&b'#')
            && let Some(semi_rel) = bytes[i + 2..bytes.len().min(i + 16)]
                .iter()
                .position(|&b| b == b';')
        {
            let body = &input[i + 2..i + 2 + semi_rel];
            let parsed =
                if let Some(hex) = body.strip_prefix('x').or_else(|| body.strip_prefix('X')) {
                    u32::from_str_radix(hex, 16).ok()
                } else {
                    body.parse::<u32>().ok()
                };
            if let Some(ch) = parsed.and_then(char::from_u32) {
                out.push(ch);
                i += 2 + semi_rel + 1;
                continue;
            }
        }
        let ch = input[i..].chars().next().unwrap_or('\u{FFFD}');
        out.push(ch);
        i += ch.len_utf8();
    }
    out
}

fn has_unsafe_attr_uri(lower: &str, attr_name: &str, dangerous_only: bool) -> bool {
    let bytes = lower.as_bytes();
    let needle = attr_name.as_bytes();
    let mut pos = 0usize;
    while pos + needle.len() + 2 < bytes.len() {
        let Some(rel) = lower[pos..].find(attr_name) else {
            break;
        };
        let start = pos + rel;
        let prev_ok =
            start == 0 || matches!(bytes[start - 1], b' ' | b'\t' | b'\r' | b'\n' | b'<' | b'/');
        let mut p = start + needle.len();
        pos = p;
        if !prev_ok {
            continue;
        }
        while p < bytes.len() && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        if bytes.get(p) != Some(&b'=') {
            continue;
        }
        p += 1;
        while p < bytes.len() && bytes[p].is_ascii_whitespace() {
            p += 1;
        }
        let Some(&quote @ (b'"' | b'\'')) = bytes.get(p) else {
            continue;
        };
        let val_start = p + 1;
        let Some(end_rel) = lower[val_start..].find(char::from(quote)) else {
            continue;
        };
        let raw_val = &lower[val_start..val_start + end_rel];
        let norm: String = raw_val
            .chars()
            .filter(|c| !c.is_ascii_whitespace() && !c.is_ascii_control())
            .collect();
        let is_dangerous = norm.starts_with("javascript:")
            || norm.starts_with("file:")
            || norm.starts_with("data:")
            || norm.starts_with("vbscript:");
        if is_dangerous {
            return true;
        }
        if !dangerous_only
            && (norm.contains("://")
                || norm.starts_with("//")
                || norm.starts_with("\\\\")
                || norm.contains("../")
                || norm.contains("..\\"))
        {
            return true;
        }
        pos = val_start + end_rel + 1;
    }
    false
}

/// Zero-dependency bounded static check for unsafe XML/XXE/XInclude/encoding constructs
/// inside a PDF `/Metadata` (XMP) stream (ISO 16684-1 forbids DTDs in XMP packets).
pub(crate) fn detect_unsafe_xmp_construct(bytes: &[u8]) -> Option<&'static str> {
    if has_utf7_prefix(bytes) {
        return Some("UTF-7 encoded XMP metadata stream");
    }
    if is_utf32_bom(bytes) {
        return Some("UTF-32 encoded XMP metadata stream");
    }
    let decoded = decode_xml_bytes_for_scan(bytes);
    let lower = decoded.to_ascii_lowercase();
    let decoded_refs = if lower.contains("&#") {
        Some(decode_basic_xml_char_refs(&lower).to_ascii_lowercase())
    } else {
        None
    };

    for text in std::iter::once(lower.as_str()).chain(decoded_refs.as_deref()) {
        if text.contains("<!doctype") {
            return Some("DTD declaration (<!DOCTYPE) in XMP metadata");
        }
        if text.contains("<!entity") {
            return Some("ENTITY declaration (<!ENTITY) in XMP metadata");
        }
        if text.contains("<?xml-stylesheet") {
            return Some("<?xml-stylesheet?> processing instruction in XMP metadata");
        }
        if text.contains("http://www.w3.org/2001/xinclude")
            || text.contains("http://www.w3.org/2003/xinclude")
            || text.contains("<xi:include")
        {
            return Some("XInclude directive in XMP metadata");
        }
        if has_unsafe_attr_uri(text, "xml:base", false) {
            return Some("external or traversal xml:base in XMP metadata");
        }
        if has_unsafe_attr_uri(text, "xlink:href", true) {
            return Some("dangerous scheme in XLink xlink:href inside XMP metadata");
        }
        if text.contains("xlink:actuate") && text.contains("onload") {
            return Some("active XLink xlink:actuate=\"onLoad\" in XMP metadata");
        }
    }
    None
}

/// Truncate a string to at most `max_chars` Unicode scalar values.
pub(crate) fn truncate_chars(input: &str, max_chars: usize) -> String {
    match input.char_indices().nth(max_chars) {
        Some((idx, _)) => input[..idx].to_owned(),
        None => input.to_owned(),
    }
}

/// Decode a PDF text string object supporting PDF 2.0 UTF-8 BOM (`0xEF 0xBB 0xBF`,
/// ISO 32000-2 §7.9.2.2), UTF-16BE/LE BOM, and legacy PDFDocEncoding.
pub(crate) fn decode_pdf_text_string(obj: &lopdf::Object) -> Option<String> {
    if let lopdf::Object::String(bytes, _) = obj
        && let Some(utf8) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF])
        && let Ok(s) = std::str::from_utf8(utf8)
    {
        return Some(s.to_owned());
    }
    lopdf::decode_text_string(obj).ok()
}

/// Extract a finite `f64` from a PDF numeric object (`Integer` or `Real`).
pub(crate) fn obj_f64(o: &lopdf::Object) -> Option<f64> {
    match o {
        lopdf::Object::Integer(i) => Some(*i as f64),
        lopdf::Object::Real(f) if f.is_finite() => Some(*f),
        _ => None,
    }
}

/// Return `true` if `b` is one of the six PDF whitespace bytes (ISO 32000-1 Table 1).
pub(crate) fn is_pdf_whitespace(b: u8) -> bool {
    matches!(b, 0 | b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')
}

/// Load a PDF from memory with strict-first, lenient-fallback parsing and a bounded stream
/// decompression limit. `InvalidPassword` errors from strict parsing are returned immediately
/// rather than retried leniently.
pub(crate) fn load_pdf_mem_bounded(
    bytes: &[u8],
    password: Option<&str>,
    max_decompressed_size: usize,
) -> Result<lopdf::Document, lopdf::Error> {
    let load = |strict| {
        lopdf::Document::load_mem_with_options(
            bytes,
            lopdf::LoadOptions {
                strict,
                password: password.map(str::to_owned),
                max_decompressed_size: Some(max_decompressed_size),
                ..lopdf::LoadOptions::default()
            },
        )
    };
    match load(true) {
        Ok(doc) => Ok(doc),
        Err(lopdf::Error::InvalidPassword) => Err(lopdf::Error::InvalidPassword),
        Err(_) => load(false),
    }
}
