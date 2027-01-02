// SPDX-License-Identifier: MIT OR Apache-2.0

//! Shared self-contained XML/HTML escaping, PDF parsing/text helpers, 2D affine matrices,
//! and binary/bit readers used across `sorane-pdf`.

use lopdf::{Dictionary, Document, LoadOptions, Object, Stream};

/// Default maximum PDF input size accepted by inspection, auditing, CDR, updates, and signing.
pub(crate) const DEFAULT_MAX_PDF_BYTES: usize = 32 * 1024 * 1024;
/// Default maximum single-stream decompressed size accepted during bounded PDF loading.
pub(crate) const DEFAULT_MAX_PDF_STREAM_BYTES: usize = 16 * 1024 * 1024;
/// Maximum indirect objects processed by static security audit and CDR disarmament.
pub(crate) const MAX_PDF_OBJECTS: usize = 65_536;
/// Maximum container nesting depth traversed during static audit and CDR disarmament.
pub(crate) const MAX_PDF_NESTING_DEPTH: usize = 16;
/// Maximum dictionary entries traversed per container during static audit and CDR disarmament.
pub(crate) const MAX_PDF_NESTED_DICT_ENTRIES: usize = 256;
/// Maximum array items traversed per container during static audit and CDR disarmament.
pub(crate) const MAX_PDF_NESTED_ARRAY_ITEMS: usize = 4_096;

/// ISO 32000-1 Table 1 PDF white-space characters.
pub(crate) const fn is_pdf_whitespace(byte: u8) -> bool {
    matches!(byte, 0 | b'\t' | b'\n' | b'\x0c' | b'\r' | b' ')
}

/// Convert an ASCII hex digit byte to its 4-bit value.
pub(crate) const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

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

/// Truncate an owned `String` in place to at most `max_chars` Unicode scalar values and
/// return the resulting character count without re-allocating.
pub(crate) fn truncate_chars_in_place(input: &mut String, max_chars: usize) -> usize {
    let mut count = 0usize;
    for (idx, _) in input.char_indices() {
        if count == max_chars {
            input.truncate(idx);
            return max_chars;
        }
        count += 1;
    }
    count
}

/// Decode a PDF text string object supporting PDF 2.0 UTF-8 BOM (`0xEF 0xBB 0xBF`,
/// ISO 32000-2 §7.9.2.2), UTF-16BE/LE BOM, and legacy PDFDocEncoding.
pub(crate) fn decode_pdf_text_string(obj: &Object) -> Option<String> {
    if let Object::String(bytes, _) = obj
        && let Some(utf8) = bytes.strip_prefix(&[0xEF, 0xBB, 0xBF])
        && let Ok(s) = std::str::from_utf8(utf8)
    {
        return Some(s.to_owned());
    }
    lopdf::decode_text_string(obj).ok()
}

/// Decode a PDF text string with lossy UTF-8 fallback for non-conforming string objects.
pub(crate) fn decode_pdf_text_string_lossy(obj: &Object) -> Option<String> {
    decode_pdf_text_string(obj).or_else(|| {
        obj.as_str()
            .ok()
            .map(|b| String::from_utf8_lossy(b).into_owned())
    })
}

/// Read, dereference, decode, and trim a non-empty text string entry from a PDF dictionary.
pub(crate) fn dict_trimmed_text(doc: &Document, dict: &Dictionary, key: &[u8]) -> Option<String> {
    dict.get_deref(key, doc)
        .ok()
        .and_then(decode_pdf_text_string)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty())
}

/// Format a PDF date string (`D:YYYYMMDDHHmmSSOHH'mm'`) into `YYYY-MM-DD HH:MM:SS[ ][±HH:MM|Z]`.
pub(crate) fn format_pdf_date(raw: &str, space_before_tz: bool) -> String {
    let trimmed = raw.trim();
    let body = trimmed.strip_prefix("D:").unwrap_or(trimmed);
    let body_bytes = body.as_bytes();
    if body_bytes.len() >= 14 && body_bytes[..14].iter().all(u8::is_ascii_digit) {
        let base = format!(
            "{}-{}-{} {}:{}:{}",
            &body[0..4],
            &body[4..6],
            &body[6..8],
            &body[8..10],
            &body[10..12],
            &body[12..14]
        );
        let tz = body[14..].trim();
        if tz.is_empty() {
            return base;
        }
        if tz == "Z" || tz == "Z00'00'" {
            return format!("{base}Z");
        }
        let clean_tz = tz.replace('\'', "");
        let tz_bytes = clean_tz.as_bytes();
        let sep = if space_before_tz { " " } else { "" };
        if tz_bytes.len() >= 5
            && matches!(tz_bytes[0], b'+' | b'-')
            && tz_bytes[1..5].iter().all(u8::is_ascii_digit)
        {
            return format!("{base}{sep}{}:{}", &clean_tz[0..3], &clean_tz[3..5]);
        }
        if !space_before_tz && (tz.starts_with('+') || tz.starts_with('-')) && tz.len() >= 3 {
            return format!("{base}{clean_tz}");
        }
        return format!("{base} {clean_tz}");
    }
    if space_before_tz {
        trimmed.to_owned()
    } else {
        raw.to_owned()
    }
}

/// Load a PDF from memory with strict-first, lenient-fallback parsing and a bounded stream
/// decompression limit. `InvalidPassword` errors from strict parsing are returned immediately
/// rather than retried leniently.
pub(crate) fn load_pdf_mem_bounded(
    bytes: &[u8],
    password: Option<&str>,
    max_decompressed_size: usize,
) -> Result<Document, lopdf::Error> {
    let load = |strict| {
        Document::load_mem_with_options(
            bytes,
            LoadOptions {
                strict,
                password: password.map(str::to_owned),
                max_decompressed_size: Some(max_decompressed_size),
                ..LoadOptions::default()
            },
        )
    };
    match load(true) {
        Ok(doc) => Ok(doc),
        Err(lopdf::Error::InvalidPassword) => Err(lopdf::Error::InvalidPassword),
        Err(_) => load(false),
    }
}

/// Extract a finite `f64` from a PDF numeric object (`Real` or `Integer`).
pub(crate) fn obj_f64(o: &Object) -> Option<f64> {
    match o {
        Object::Real(v) if v.is_finite() => Some(*v),
        Object::Integer(v) => Some(*v as f64),
        _ => None,
    }
}

/// Dereference a PDF object if indirect and return it as a [`Dictionary`].
pub(crate) fn resolve_dict<'a>(doc: &'a Document, obj: &'a Object) -> Option<&'a Dictionary> {
    match obj {
        Object::Dictionary(d) => Some(d),
        Object::Reference(id) => doc.get_dictionary(*id).ok(),
        _ => None,
    }
}

/// Dereference a PDF object if indirect and return it as a [`Stream`].
pub(crate) fn resolve_stream<'a>(doc: &'a Document, obj: &'a Object) -> Option<&'a Stream> {
    match obj {
        Object::Stream(s) => Some(s),
        Object::Reference(id) => doc.get_object(*id).ok().and_then(|o| o.as_stream().ok()),
        _ => None,
    }
}

/// Read a fixed-length array of finite `f64` numbers from a PDF dictionary entry.
pub(crate) fn read_f64_array<const N: usize>(
    doc: &Document,
    dict: &Dictionary,
    key: &[u8],
) -> Option<[f64; N]> {
    let arr = dict.get_deref(key, doc).and_then(Object::as_array).ok()?;
    if arr.len() < N {
        return None;
    }
    let mut out = [0.0; N];
    for (slot, item) in out.iter_mut().zip(arr.iter()) {
        *slot = obj_f64(item)?;
    }
    Some(out)
}

/// Parse a PDF signature `/ByteRange` 4-element integer array `[off1, len1, off2, len2]`.
pub(crate) fn parse_byte_range(doc: &Document, dict: &Dictionary) -> Option<[usize; 4]> {
    let arr = dict
        .get_deref(b"ByteRange", doc)
        .and_then(Object::as_array)
        .ok()?;
    let [start, first, second, last] = arr.as_slice() else {
        return None;
    };
    let num = |item: &Object| {
        let (_, resolved) = doc.dereference(item).ok()?;
        usize::try_from(resolved.as_i64().ok()?).ok()
    };
    Some([num(start)?, num(first)?, num(second)?, num(last)?])
}

/// 2D affine matrix `[a, b, c, d, e, f]` matching PDF `cm` / `Tm` convention:
/// `x' = a*x + c*y + e`, `y' = b*x + d*y + f`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Mat(pub(crate) [f64; 6]);

impl Mat {
    pub(crate) const fn identity() -> Self {
        Self([1.0, 0.0, 0.0, 1.0, 0.0, 0.0])
    }

    /// Post-multiply `self * other` (matching PDF `other cm` applying `other` in current user space).
    pub(crate) fn mul(self, other: Self) -> Self {
        let [a1, b1, c1, d1, e1, f1] = self.0;
        let [a2, b2, c2, d2, e2, f2] = other.0;
        Self([
            a1 * a2 + c1 * b2,
            b1 * a2 + d1 * b2,
            a1 * c2 + c1 * d2,
            b1 * c2 + d1 * d2,
            a1 * e2 + c1 * f2 + e1,
            b1 * e2 + d1 * f2 + f1,
        ])
    }

    pub(crate) fn apply(self, x: f64, y: f64) -> (f64, f64) {
        let [a, b, c, d, e, f] = self.0;
        (a * x + c * y + e, b * x + d * y + f)
    }

    pub(crate) fn scale_mag(self) -> f64 {
        let [a, b, c, d, _, _] = self.0;
        ((a.hypot(b) + c.hypot(d)) * 0.5).max(1e-4)
    }

    pub(crate) fn invert(self) -> Option<Self> {
        let [a, b, c, d, e, f] = self.0;
        let det = a * d - b * c;
        if det.abs() < 1e-12 {
            return None;
        }
        let inv_det = 1.0 / det;
        Some(Self([
            d * inv_det,
            -b * inv_det,
            -c * inv_det,
            a * inv_det,
            (c * f - d * e) * inv_det,
            (b * e - a * f) * inv_det,
        ]))
    }
}

/// MSB-first bit reader shared by CCITT Fax and PDF Mesh Shading decoders.
pub(crate) struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    pub(crate) fn position(&self) -> usize {
        self.bit_pos
    }

    pub(crate) fn seek(&mut self, bit_pos: usize) {
        self.bit_pos = bit_pos;
    }

    pub(crate) fn read_bit(&mut self) -> Option<u8> {
        let byte_idx = self.bit_pos >> 3;
        let &byte = self.data.get(byte_idx)?;
        let bit = (byte >> (7 - (self.bit_pos & 7))) & 1;
        self.bit_pos += 1;
        Some(bit)
    }

    /// Peek up to 16 MSB-first bits (padded with zeros past EOF) and return `(bits, available_bits)`.
    pub(crate) fn peek_bits_u16(&self, count: usize) -> (u16, usize) {
        let total_bits = self.data.len().saturating_mul(8);
        let avail = total_bits.saturating_sub(self.bit_pos).min(count);
        let mut val = 0u16;
        for i in 0..avail {
            let pos = self.bit_pos + i;
            let byte = self.data[pos >> 3];
            let bit = (byte >> (7 - (pos & 7))) & 1;
            val = (val << 1) | u16::from(bit);
        }
        val <<= count - avail;
        (val, avail)
    }

    pub(crate) fn consume_bits(&mut self, count: usize) {
        self.bit_pos = self.bit_pos.saturating_add(count);
    }

    pub(crate) fn read_bits(&mut self, count: usize) -> Option<u64> {
        if count == 0 || count > 32 {
            return None;
        }
        let total_bits = self.data.len().checked_mul(8)?;
        if self.bit_pos.checked_add(count)? > total_bits {
            return None;
        }
        let mut val = 0u64;
        for _ in 0..count {
            let byte = self.data[self.bit_pos >> 3];
            let bit = (byte >> (7 - (self.bit_pos & 7))) & 1;
            val = (val << 1) | u64::from(bit);
            self.bit_pos += 1;
        }
        Some(val)
    }

    pub(crate) fn align_byte(&mut self) {
        let rem = self.bit_pos & 7;
        if rem != 0 {
            self.bit_pos = self.bit_pos.saturating_add(8 - rem);
        }
    }
}

pub(crate) fn read_u16_be(data: &[u8], off: usize) -> Option<u16> {
    let slice = data.get(off..off.checked_add(2)?)?;
    Some(u16::from_be_bytes([slice[0], slice[1]]))
}

pub(crate) fn read_i16_be(data: &[u8], off: usize) -> Option<i16> {
    let slice = data.get(off..off.checked_add(2)?)?;
    Some(i16::from_be_bytes([slice[0], slice[1]]))
}

pub(crate) fn read_u32_be(data: &[u8], off: usize) -> Option<u32> {
    let slice = data.get(off..off.checked_add(4)?)?;
    Some(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
}
