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

/// Heuristic check for whether raw bytes appear to contain an XML payload (UTF-8 / BOM / UTF-16).
pub(crate) fn looks_like_xml(bytes: &[u8]) -> bool {
    let stripped = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(bytes);
    if stripped.starts_with(&[0xFF, 0xFE, b'<', 0x00])
        || stripped.starts_with(&[0xFE, 0xFF, 0x00, b'<'])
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
