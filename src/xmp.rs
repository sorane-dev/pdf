// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust, zero-XML-dependency XMP metadata and PDF/A conformance extractor
//! (ISO 19005-1/2/3/4 `pdfaid` schema, Dublin Core `dc:*`, `xmp:*`, and `pdf:*`).
//!
//! Enables PDF/A-1/2/3/4 profile identification and PDF/A-4 document metadata
//! extraction (where the legacy `/Info` dictionary is deprecated/omitted in favor
//! of `/Catalog /Metadata` XMP).

use serde::{Deserialize, Serialize};

/// Declared ISO 19005 (PDF/A) conformance profile parsed from XMP `pdfaid:*` properties.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfAConformance {
    /// ISO 19005 part number (`1`, `2`, `3`, or `4`).
    pub part: u8,
    /// Conformance level (`"A"`, `"B"`, `"U"`, `"E"`, `"F"`), or `None` for base PDF/A-4.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub conformance: Option<String>,
    /// Optional revision year (`pdfaid:rev`, e.g. `"2020"` in PDF/A-4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rev: Option<String>,
    /// Canonical display label (e.g. `"PDF/A-1B"`, `"PDF/A-2U"`, `"PDF/A-3B"`, `"PDF/A-4"`, `"PDF/A-4F"`).
    pub label: String,
}

/// Subset of document metadata extracted from an XMP XML packet.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct XmpDocumentMetadata {
    pub pdfa: Option<PdfAConformance>,
    pub title: Option<String>,
    pub author: Option<String>,
    pub subject: Option<String>,
    pub creator: Option<String>,
    pub producer: Option<String>,
    pub creation_date: Option<String>,
    pub mod_date: Option<String>,
}

/// Parse PDF/A identification and core document metadata fields from raw XMP XML text.
pub(crate) fn parse_xmp_metadata(xml: &str) -> XmpDocumentMetadata {
    let part = extract_xmp_scalar(xml, "pdfaid:part").and_then(|s| s.trim().parse::<u8>().ok());
    let conformance = extract_xmp_scalar(xml, "pdfaid:conformance")
        .map(|s| s.trim().to_ascii_uppercase())
        .filter(|s| !s.is_empty());
    let rev = extract_xmp_scalar(xml, "pdfaid:rev")
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());

    let pdfa = part.filter(|&p| (1..=4).contains(&p)).map(|p| {
        let label = match conformance.as_deref() {
            Some(c) => format!("PDF/A-{p}{c}"),
            None => format!("PDF/A-{p}"),
        };
        PdfAConformance {
            part: p,
            conformance,
            rev,
            label,
        }
    });

    let title = extract_xmp_container_or_scalar(xml, "dc:title");
    let author = extract_xmp_container_or_scalar(xml, "dc:creator");
    let subject = extract_xmp_container_or_scalar(xml, "dc:description");
    let creator = extract_xmp_scalar(xml, "xmp:CreatorTool");
    let producer = extract_xmp_scalar(xml, "pdf:Producer");
    let creation_date = extract_xmp_scalar(xml, "xmp:CreateDate");
    let mod_date = extract_xmp_scalar(xml, "xmp:ModifyDate");

    XmpDocumentMetadata {
        pdfa,
        title,
        author,
        subject,
        creator,
        producer,
        creation_date,
        mod_date,
    }
}

/// Extract an XMP property that may appear either as `<tag>value</tag>` or as an XML attribute
/// `tag="value"` / `tag='value'` on `<rdf:Description ...>`.
fn extract_xmp_scalar(xml: &str, prop: &str) -> Option<String> {
    if let Some(inner) = extract_element_inner(xml, prop) {
        let text = strip_xml_tags(inner);
        let decoded = unescape_xml_entities(text.trim());
        if !decoded.is_empty() {
            return Some(decoded);
        }
    }
    extract_xml_attribute(xml, prop)
        .map(|raw| unescape_xml_entities(raw.trim()))
        .filter(|s| !s.is_empty())
}

/// Extract an XMP Dublin Core property (`dc:title`, `dc:creator`, `dc:description`) which is
/// normally wrapped in `<rdf:Alt><rdf:li>...</rdf:li></rdf:Alt>` or `<rdf:Seq><rdf:li>...</rdf:li></rdf:Seq>`.
fn extract_xmp_container_or_scalar(xml: &str, prop: &str) -> Option<String> {
    if let Some(inner) = extract_element_inner(xml, prop) {
        // Collect <rdf:li ...>...</rdf:li> items if present
        let items = extract_all_rdf_li(inner);
        if !items.is_empty() {
            return Some(items.join(", "));
        }
        let text = strip_xml_tags(inner);
        let decoded = unescape_xml_entities(text.trim());
        if !decoded.is_empty() {
            return Some(decoded);
        }
    }
    extract_xml_attribute(xml, prop)
        .map(|raw| unescape_xml_entities(raw.trim()))
        .filter(|s| !s.is_empty())
}

fn extract_element_inner<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    let bytes = xml.as_bytes();
    let tag_bytes = tag.as_bytes();
    let mut search_from = 0usize;
    while let Some(rel_lt) = xml[search_from..].find('<') {
        let start = search_from + rel_lt;
        let name_start = start + 1;
        let after_name = name_start + tag_bytes.len();
        if bytes.get(name_start..after_name) != Some(tag_bytes) {
            search_from = name_start;
            continue;
        }
        let next_byte = bytes.get(after_name).copied();
        if !matches!(next_byte, Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n')) {
            search_from = after_name;
            continue;
        }
        let gt_rel = xml[after_name..].find('>')?;
        let gt_pos = after_name + gt_rel;
        if bytes.get(gt_pos.saturating_sub(1)) == Some(&b'/') {
            // Self-closing tag: empty
            search_from = gt_pos + 1;
            continue;
        }
        let body_start = gt_pos + 1;
        let mut close_search = body_start;
        while let Some(rel_close) = xml[close_search..].find("</") {
            let close_pos = close_search + rel_close;
            let c_name = close_pos + 2;
            let c_end = c_name + tag_bytes.len();
            if bytes.get(c_name..c_end) == Some(tag_bytes) && bytes.get(c_end) == Some(&b'>') {
                return Some(&xml[body_start..close_pos]);
            }
            close_search = c_name;
        }
        return None;
    }
    None
}

fn extract_all_rdf_li(fragment: &str) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while out.len() < 16 {
        let Some(rel_open) = fragment[pos..].find("<rdf:li") else {
            break;
        };
        let open = pos + rel_open;
        let after = open + "<rdf:li".len();
        let next_byte = fragment.as_bytes().get(after).copied();
        if !matches!(next_byte, Some(b'>' | b'/' | b' ' | b'\t' | b'\r' | b'\n')) {
            pos = after;
            continue;
        }
        let Some(gt_rel) = fragment[after..].find('>') else {
            break;
        };
        let gt = after + gt_rel;
        if fragment.as_bytes().get(gt.saturating_sub(1)) == Some(&b'/') {
            pos = gt + 1;
            continue;
        }
        let body_start = gt + 1;
        let Some(close_rel) = fragment[body_start..].find("</rdf:li>") else {
            break;
        };
        let body = &fragment[body_start..body_start + close_rel];
        let cleaned = unescape_xml_entities(strip_xml_tags(body).trim());
        if !cleaned.is_empty() {
            out.push(cleaned);
        }
        pos = body_start + close_rel + "</rdf:li>".len();
    }
    out
}

fn extract_xml_attribute<'a>(xml: &'a str, attr: &str) -> Option<&'a str> {
    let bytes = xml.as_bytes();
    let needle = attr.as_bytes();
    let mut i = 0usize;
    while i + needle.len() + 2 < bytes.len() {
        let Some(rel) = xml[i..].find(attr) else {
            break;
        };
        let start = i + rel;
        let prev_ok = start == 0 || matches!(bytes[start - 1], b' ' | b'\t' | b'\r' | b'\n' | b'<');
        let mut p = start + needle.len();
        if prev_ok {
            while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                p += 1;
            }
            if bytes.get(p) == Some(&b'=') {
                p += 1;
                while p < bytes.len() && bytes[p].is_ascii_whitespace() {
                    p += 1;
                }
                if let Some(&quote @ (b'"' | b'\'')) = bytes.get(p) {
                    let val_start = p + 1;
                    if let Some(end_rel) = xml[val_start..].find(char::from(quote)) {
                        return Some(&xml[val_start..val_start + end_rel]);
                    }
                }
            }
        }
        i = start + needle.len();
    }
    None
}

fn strip_xml_tags(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut in_tag = false;
    for ch in s.chars() {
        match ch {
            '<' => in_tag = true,
            '>' => in_tag = false,
            _ if !in_tag => out.push(ch),
            _ => {}
        }
    }
    out
}

fn unescape_xml_entities(s: &str) -> String {
    if !s.contains('&') {
        return s.to_owned();
    }
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        let after = &rest[amp + 1..];
        if let Some(semi) = after.as_bytes().iter().take(12).position(|&b| b == b';') {
            let ent = &after[..semi];
            let decoded = match ent {
                "amp" => Some('&'),
                "lt" => Some('<'),
                "gt" => Some('>'),
                "quot" => Some('"'),
                "apos" => Some('\''),
                _ if ent.starts_with("#x") || ent.starts_with("#X") => {
                    u32::from_str_radix(&ent[2..], 16)
                        .ok()
                        .and_then(char::from_u32)
                }
                _ if ent.starts_with('#') => ent[1..].parse::<u32>().ok().and_then(char::from_u32),
                _ => None,
            };
            if let Some(ch) = decoded {
                out.push(ch);
                rest = &after[semi + 1..];
                continue;
            }
        }
        out.push('&');
        rest = after;
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_pdfa3_element_and_pdfa4_attribute_xmp_packets() {
        let xmp_a3 = r#"<?xpacket begin="" id="W5M0MpCehiHzreSzNTczkc9d"?>
<x:xmpmeta xmlns:x="adobe:ns:meta/">
 <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">
  <rdf:Description rdf:about=""
    xmlns:pdfaid="http://www.aiim.org/pdfa/ns/id/"
    xmlns:dc="http://purl.org/dc/elements/1.1/"
    xmlns:xmp="http://ns.adobe.com/xap/1.0/"
    xmlns:pdf="http://ns.adobe.com/pdf/1.3/">
   <pdfaid:part>3</pdfaid:part>
   <pdfaid:conformance>B</pdfaid:conformance>
   <dc:title><rdf:Alt><rdf:li xml:lang="x-default">請求書 &amp; 明細</rdf:li></rdf:Alt></dc:title>
   <dc:creator><rdf:Seq><rdf:li>Sorane Corp</rdf:li></rdf:Seq></dc:creator>
   <xmp:CreatorTool>sorane-typeset</xmp:CreatorTool>
   <pdf:Producer>sorane-pdf</pdf:Producer>
   <xmp:CreateDate>2026-12-28T10:00:00Z</xmp:CreateDate>
  </rdf:Description>
 </rdf:RDF>
</x:xmpmeta>"#;

        let m3 = parse_xmp_metadata(xmp_a3);
        let pdfa3 = m3.pdfa.expect("PDF/A-3B detected");
        assert_eq!(pdfa3.part, 3);
        assert_eq!(pdfa3.conformance.as_deref(), Some("B"));
        assert_eq!(pdfa3.label, "PDF/A-3B");
        assert_eq!(m3.title.as_deref(), Some("請求書 & 明細"));
        assert_eq!(m3.author.as_deref(), Some("Sorane Corp"));
        assert_eq!(m3.creator.as_deref(), Some("sorane-typeset"));
        assert_eq!(m3.producer.as_deref(), Some("sorane-pdf"));
        assert_eq!(m3.creation_date.as_deref(), Some("2026-12-28T10:00:00Z"));

        let xmp_a4f = r#"<rdf:Description rdf:about="" pdfaid:part="4" pdfaid:conformance="F" pdfaid:rev="2020" pdf:Producer="PDF/A-4 Engine"/>"#;
        let m4 = parse_xmp_metadata(xmp_a4f);
        let pdfa4 = m4.pdfa.expect("PDF/A-4F detected");
        assert_eq!(pdfa4.part, 4);
        assert_eq!(pdfa4.conformance.as_deref(), Some("F"));
        assert_eq!(pdfa4.rev.as_deref(), Some("2020"));
        assert_eq!(pdfa4.label, "PDF/A-4F");
        assert_eq!(m4.producer.as_deref(), Some("PDF/A-4 Engine"));
    }

    #[test]
    fn unescape_xml_entities_is_linear_on_repeated_ampersands() {
        let evil = "&".repeat(100_000);
        let decoded = unescape_xml_entities(&evil);
        assert_eq!(decoded.len(), 100_000);
        assert_eq!(unescape_xml_entities("A &amp; &#x42; &#67;"), "A & B C");
    }
}
