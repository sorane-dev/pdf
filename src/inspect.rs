// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust PDF document inspection, XMP & embedded file extraction (Factur-X / ZUGFeRD /
//! hybrid PDF/A-3), bounded text extraction, and Strict-CSP-safe SVG/HTML page rendering.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
};

use lopdf::{Dictionary, Document, LoadOptions, Object, ObjectId};
use serde::{Deserialize, Serialize};

use crate::{
    audit::is_pdf_bytes,
    error::PdfError,
    render::{self, PdfRenderedPage},
    text,
    util::{decode_pdf_text_string, escape_xml, looks_like_xml, truncate_chars},
    xmp::{self, PdfAConformance},
};

const MAX_PDF_INSPECT_BYTES: usize = 32 * 1024 * 1024;
const MAX_PDF_STREAM_BYTES: usize = 24 * 1024 * 1024;
const MAX_EMBEDDED_FILES: usize = 32;
const MAX_TEXT_PAGES: usize = 64;
const MAX_TOTAL_TEXT_CHARS: usize = 262_144;
const MAX_OUTLINE_ITEMS: usize = 512;
const MAX_OUTLINE_DEPTH: usize = 8;
const MAX_STRUCT_NODES: usize = 2048;
const MAX_STRUCT_DEPTH: usize = 24;
const MAX_STRUCT_K_ITEMS: usize = 2048;
const MAX_STRUCT_OWN_TEXT_BYTES: usize = 32_768;
const PT_TO_MM: f64 = 25.4 / 72.0;

/// Bookmark / document outline entry extracted from `/Catalog /Outlines` (ISO 32000-1 §12.3.3).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfOutlineItem {
    /// Human-readable outline title (`/Title`).
    pub title: String,
    /// Optional 1-based target page number resolved from `/Dest` or `/A /GoTo`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_number: Option<u32>,
    /// Child outline items.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<PdfOutlineItem>,
}

/// Logical Tagged PDF structure element extracted from `/Catalog /StructTreeRoot`
/// (ISO 32000-1 §14.7–14.8; ISO 32000-2 / PDF 2.0 `/NS` namespaces; PDF/UA).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfStructureNode {
    /// Canonical structure role after `/RoleMap` resolution (e.g. `"Document"`, `"H1"`, `"P"`, `"Table"`, `"Figure"`).
    pub role: String,
    /// Optional PDF 2.0 namespace URI from `/NS /NS` (e.g. `"http://iso.org/pdf2/ssn"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
    /// Optional natural language tag (`/Lang`) on this structure element.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lang: Option<String>,
    /// Optional alternate description (`/Alt`, e.g. for `Figure` accessibility).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alt: Option<String>,
    /// Optional replacement text (`/ActualText`) on the structure element itself.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub actual_text: Option<String>,
    /// Optional 1-based page number where this element's content resides (`/Pg`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub page_number: Option<u32>,
    /// Resolved text directly owned by this node's MCIDs (excluding child structure elements).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    /// Child logical structure elements in reading order.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<PdfStructureNode>,
}

/// Embedded file attachment extracted from a PDF (`/Names /EmbeddedFiles` or `/Filespec`).
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfEmbeddedFile {
    /// Raw embedded file name extracted from PDF metadata (`/UF` or `/F`).
    ///
    /// This value is untrusted PDF metadata and may contain path traversal
    /// segments, drive prefixes, or control characters. Call
    /// [`Self::safe_filename`] (or [`sanitize_attachment_filename`]) before
    /// using it to construct a filesystem path.
    pub name: String,
    /// Optional MIME subtype (e.g. `"text/xml"`, `"application/xml"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mime_type: Option<String>,
    /// Optional description (`/Desc`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Optional ISO 19005-3 / PDF 2.0 `/AFRelationship` value (e.g. `"Alternative"`, `"Data"`, `"Source"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub af_relationship: Option<String>,
    /// Uncompressed file size in bytes.
    pub size_bytes: usize,
    /// `true` when the embedded payload appears to be XML (e.g. Factur-X / ZUGFeRD / JP PINT).
    pub is_xml: bool,
    /// Lowercase SHA-256 hex digest of the uncompressed embedded payload.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sha256: String,
    /// Optional semantic artifact kind (e.g. `"json-schema"`, `"spec-ir"`, `"cyclonedx-sbom"`,
    /// `"spdx-sbom"`, `"abnf-grammar"`, `"cddl-schema"`, `"facturx-xml"`, `"xml"`, `"json"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub artifact_kind: Option<String>,
    /// Raw decompressed bytes (omitted from JSON serialization).
    #[serde(skip)]
    pub bytes: Vec<u8>,
}

impl PdfEmbeddedFile {
    /// Return a filesystem-safe basename derived from [`Self::name`] via
    /// [`sanitize_attachment_filename`].
    ///
    /// Always use this helper (rather than raw [`Self::name`]) before writing
    /// extracted attachment bytes to a local filesystem path.
    pub fn safe_filename(&self) -> String {
        sanitize_attachment_filename(&self.name)
    }
}

/// Sanitize an untrusted PDF attachment filename into a safe single-segment basename.
///
/// - Strips ASCII control characters (`< 0x20` and `0x7F`).
/// - Keeps only the final path segment after `/` and `\`.
/// - Strips Windows drive prefixes (such as `C:`) and leading/trailing whitespace.
/// - Replaces empty names, `"."`, `".."`, and names with leading dots with `"attachment"`.
pub fn sanitize_attachment_filename(name: &str) -> String {
    let no_ctrl: String = name.chars().filter(|c| !c.is_ascii_control()).collect();
    let mut segment = no_ctrl.rsplit(['/', '\\']).next().unwrap_or("");
    loop {
        segment = segment.trim();
        let bytes = segment.as_bytes();
        if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
            segment = &segment[2..];
        } else {
            break;
        }
    }
    if segment.is_empty() || segment.starts_with('.') {
        "attachment".to_owned()
    } else {
        segment.to_owned()
    }
}

/// Structured inspection summary for a PDF document.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PdfInspection {
    /// PDF specification version (e.g. `"1.7"`, `"2.0"`).
    pub version: String,
    /// Total page count.
    pub page_count: usize,
    /// Whether an `/Encrypt` dictionary is present.
    pub encrypted: bool,
    /// `true` when the PDF carried `/Encrypt` and was successfully unlocked (empty user password
    /// or caller-supplied password).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub decrypted: bool,
    /// Declared ISO 19005 PDF/A conformance parsed from XMP `pdfaid:*`, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pdfa_conformance: Option<PdfAConformance>,
    /// Document natural language tag from `/Catalog /Lang` (e.g. `"ja-JP"`, `"en-US"`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<String>,
    /// Document title from `/Info /Title` or XMP `dc:title` (PDF/A-4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub title: Option<String>,
    /// Document author from `/Info /Author` or XMP `dc:creator` (PDF/A-4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub author: Option<String>,
    /// Document subject from `/Info /Subject` or XMP `dc:description` (PDF/A-4).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subject: Option<String>,
    /// Creating application from `/Info /Creator` or XMP `xmp:CreatorTool`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creator: Option<String>,
    /// PDF producer from `/Info /Producer` or XMP `pdf:Producer`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub producer: Option<String>,
    /// Creation date from `/Info /CreationDate` or XMP `xmp:CreateDate`, formatted for display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub creation_date: Option<String>,
    /// Modification date from `/Info /ModDate` or XMP `xmp:ModifyDate`, formatted for display.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mod_date: Option<String>,
    /// Raw XMP metadata XML extracted from `/Catalog /Metadata`, if present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xmp_metadata_xml: Option<String>,
    /// Declared `/Catalog /OutputIntents` descriptions (e.g. `"GTS_PDFA1 (sRGB IEC61966-2.1)"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub output_intents: Vec<String>,
    /// Document outline / bookmark tree extracted from `/Catalog /Outlines`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub outlines: Vec<PdfOutlineItem>,
    /// Logical page labels extracted from `/Catalog /PageLabels` (e.g. `"i"`, `"ii"`, `"A-1"`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub page_labels: Vec<String>,
    /// `true` when the PDF is a Tagged PDF (`/Catalog /MarkInfo /Marked == true` or `/StructTreeRoot` present).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub is_tagged: bool,
    /// Logical document structure tree extracted from `/Catalog /StructTreeRoot` (Tagged PDF / PDF/UA).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub structure_tree: Vec<PdfStructureNode>,
    /// Page dimensions `(width_mm, height_mm)` for each page.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub page_sizes_mm: Vec<(f64, f64)>,
    /// Extracted text per page (bounded).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub page_texts: Vec<String>,
    /// Embedded files extracted from the PDF (including Factur-X / ZUGFeRD / hybrid XML).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub embedded_files: Vec<PdfEmbeddedFile>,
    /// Count of AcroForm fields.
    pub form_field_count: usize,
    /// Count of signature fields (`/FT /Sig` or `/ByteRange`).
    pub signature_field_count: usize,
    /// Whether a PAdES Document Security Store (`/DSS`) is present.
    pub has_dss: bool,
    /// Non-fatal diagnostics.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

struct LoadedPdf {
    doc: Document,
    was_encrypted: bool,
    decrypted: bool,
}

fn load_pdf_bounded(bytes: &[u8], password: Option<&str>) -> Result<LoadedPdf, PdfError> {
    if bytes.len() > MAX_PDF_INSPECT_BYTES {
        return Err(PdfError::SizeLimit(format!(
            "PDF input ({} bytes) exceeds inspection limit ({MAX_PDF_INSPECT_BYTES} bytes)",
            bytes.len()
        )));
    }
    if !is_pdf_bytes(bytes) {
        return Err(PdfError::InvalidPdf(
            "input does not carry a valid %PDF- header".into(),
        ));
    }
    let load = |strict| {
        Document::load_mem_with_options(
            bytes,
            LoadOptions {
                strict,
                password: password.map(str::to_owned),
                max_decompressed_size: Some(MAX_PDF_STREAM_BYTES),
                ..LoadOptions::default()
            },
        )
    };
    let mut doc = match load(true) {
        Ok(d) => d,
        Err(lopdf::Error::InvalidPassword) => {
            return Err(PdfError::InvalidPdf(
                "failed to decrypt PDF with provided password: invalid password".into(),
            ));
        }
        Err(_) => {
            load(false).map_err(|e| PdfError::InvalidPdf(format!("failed to parse PDF: {e}")))?
        }
    };

    let was_encrypted = doc.was_encrypted() || doc.is_encrypted() || doc.trailer.has(b"Encrypt");
    let mut decrypted = doc.was_encrypted();
    if doc.is_encrypted() && !decrypted {
        match password {
            Some(pw) => {
                doc.decrypt(pw).map_err(|e| {
                    PdfError::InvalidPdf(format!(
                        "failed to decrypt PDF with provided password: {e}"
                    ))
                })?;
                decrypted = true;
            }
            None => {
                if doc.decrypt("").is_ok() {
                    decrypted = true;
                }
            }
        }
    }
    Ok(LoadedPdf {
        doc,
        was_encrypted,
        decrypted,
    })
}

/// Inspect a PDF document's structure, Info dictionary, XMP XML, page sizes, extracted text,
/// and embedded files (e.g. Factur-X / ZUGFeRD / hybrid PDF/A-3 XML).
///
/// Encrypted PDFs with an empty user password (owner-password-only print/edit restrictions)
/// are unlocked automatically.
pub fn inspect_pdf(bytes: &[u8]) -> Result<PdfInspection, PdfError> {
    let loaded = load_pdf_bounded(bytes, None)?;
    Ok(inspect_loaded_pdf(&loaded))
}

/// Inspect a password-protected PDF document using the supplied user or owner password.
pub fn inspect_pdf_with_password(bytes: &[u8], password: &str) -> Result<PdfInspection, PdfError> {
    let loaded = load_pdf_bounded(bytes, Some(password))?;
    Ok(inspect_loaded_pdf(&loaded))
}

/// Inspect a PDF and render its first page from a single parsed/decrypted `lopdf::Document`.
pub fn inspect_and_render_first_page(
    bytes: &[u8],
) -> Result<(PdfInspection, Vec<PdfRenderedPage>), PdfError> {
    let loaded = load_pdf_bounded(bytes, None)?;
    let info = inspect_loaded_pdf(&loaded);
    let rendered = render::render_document_pages_svg(&loaded.doc, 1);
    Ok((info, rendered))
}

fn inspect_loaded_pdf(loaded: &LoadedPdf) -> PdfInspection {
    let doc = &loaded.doc;
    let encrypted = loaded.was_encrypted;
    let decrypted = loaded.decrypted;
    let mut diagnostics = Vec::new();
    if encrypted {
        if decrypted {
            diagnostics.push("PDF に暗号化辞書 (/Encrypt) が設定されています（復号済み）。".into());
        } else {
            diagnostics.push(
                "PDF に暗号化辞書 (/Encrypt) が設定されており、ユーザーパスワードが必要です。"
                    .into(),
            );
        }
    }

    let info_dict = doc
        .trailer
        .get_deref(b"Info", doc)
        .and_then(Object::as_dict)
        .ok();
    let info_str = |key: &[u8]| -> Option<String> {
        info_dict
            .and_then(|d| d.get_deref(key, doc).ok())
            .and_then(decode_pdf_text_string)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
    };

    let catalog = doc.catalog().ok();
    let has_dss = catalog.is_some_and(|c| c.has(b"DSS"));

    // Extract XMP metadata XML & parse PDF/A conformance + fallback metadata (PDF/A-4)
    let xmp_metadata_xml = catalog
        .and_then(|c| c.get_deref(b"Metadata", doc).ok())
        .and_then(|o| o.as_stream().ok())
        .and_then(|s| s.decompressed_content_with_limit(2 * 1024 * 1024).ok())
        .and_then(|raw| String::from_utf8(raw).ok())
        .filter(|s| s.contains('<'));
    let xmp_parsed = xmp_metadata_xml
        .as_deref()
        .map(xmp::parse_xmp_metadata)
        .unwrap_or_default();
    if xmp_parsed.pdfa.is_some() && encrypted {
        diagnostics
            .push("PDF/A 準拠を宣言していますが暗号化辞書 (/Encrypt) が含まれています。".into());
    }

    let language = catalog
        .and_then(|c| c.get_deref(b"Lang", doc).ok())
        .and_then(decode_pdf_text_string)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let mut output_intents = catalog
        .map(|c| extract_output_intents(doc, c))
        .unwrap_or_default();

    // Pages: sizes + bounded text & MCID extraction + PDF 2.0 per-page /OutputIntents
    let pages = doc.get_pages();
    let page_count = pages.len();
    let page_id_to_num: BTreeMap<ObjectId, u32> =
        pages.iter().map(|(&num, &id)| (id, num)).collect();
    let outlines = catalog
        .map(|c| extract_outlines(doc, c, &page_id_to_num))
        .unwrap_or_default();
    let page_labels = catalog
        .map(|c| extract_page_labels(doc, c, page_count))
        .unwrap_or_default();

    let mut page_sizes_mm = Vec::with_capacity(page_count.min(256));
    let mut page_texts = Vec::with_capacity(page_count.min(MAX_TEXT_PAGES));
    let mut page_mcid_maps: BTreeMap<u32, BTreeMap<i64, String>> = BTreeMap::new();

    let mut total_chars = 0usize;

    for (&page_num, &page_id) in &pages {
        if let Ok(page_dict) = doc.get_dictionary(page_id)
            && output_intents.len() < 32
        {
            for pi in extract_output_intents(doc, page_dict) {
                let tagged = format!("Page {page_num}: {pi}");
                if !output_intents.contains(&tagged) {
                    output_intents.push(tagged);
                }
            }
        }
        if page_sizes_mm.len() < 256 {
            let geom = render::page_geometry(doc, page_id);
            let w_mm = ((geom.width_pt * PT_TO_MM) * 10.0).round() / 10.0;
            let h_mm = ((geom.height_pt * PT_TO_MM) * 10.0).round() / 10.0;
            page_sizes_mm.push((w_mm, h_mm));
        }
        if page_texts.len() < MAX_TEXT_PAGES && total_chars < MAX_TOTAL_TEXT_CHARS {
            let remaining = MAX_TOTAL_TEXT_CHARS.saturating_sub(total_chars);
            let (text, mcids) = text::extract_page_text_and_mcids(doc, page_id, remaining);
            let cleaned = normalize_extracted_text(&text);
            let bounded = truncate_chars(&cleaned, remaining);
            total_chars += bounded.chars().count();
            page_texts.push(bounded);
            if !mcids.is_empty() {
                page_mcid_maps.insert(page_num, mcids);
            }
        }
    }

    // Parse Tagged PDF /StructTreeRoot (ISO 32000-1 §14.7, PDF 2.0 /NS) and reconstruct
    // logical reading order per page (excluding Artifacts) when MCIDs resolve.
    let mark_info_marked = catalog
        .and_then(|c| c.get_deref(b"MarkInfo", doc).and_then(Object::as_dict).ok())
        .and_then(|mi| mi.get_deref(b"Marked", doc).and_then(Object::as_bool).ok())
        .unwrap_or(false);
    let structure_tree = catalog
        .map(|c| extract_structure_tree(doc, c, &page_id_to_num, &page_mcid_maps))
        .unwrap_or_default();
    let is_tagged = mark_info_marked || !structure_tree.is_empty();
    if !structure_tree.is_empty() && !page_mcid_maps.is_empty() {
        let mut logical_by_page: BTreeMap<u32, String> = BTreeMap::new();
        collect_logical_text_by_page(&structure_tree, &mut logical_by_page);
        for (pnum, logical_raw) in logical_by_page {
            let idx = pnum.saturating_sub(1) as usize;
            let cleaned = normalize_extracted_text(&logical_raw);
            if !cleaned.is_empty()
                && let Some(slot) = page_texts.get_mut(idx)
            {
                *slot = truncate_chars(&cleaned, MAX_TOTAL_TEXT_CHARS);
            }
        }
    }

    // Count form & signature fields
    let mut form_field_count = 0usize;
    let mut signature_field_count = 0usize;
    for obj in doc.objects.values() {
        let dict = match obj {
            Object::Dictionary(d) => d,
            Object::Stream(s) => &s.dict,
            _ => continue,
        };
        if dict.has(b"FT") {
            form_field_count += 1;
        }
        if dict.has(b"ByteRange")
            || dict
                .get(b"FT")
                .and_then(Object::as_name)
                .is_ok_and(|n| n == b"Sig")
        {
            signature_field_count += 1;
        }
    }

    // Extract embedded files (Factur-X / ZUGFeRD / hybrid XML / attachments)
    let embedded_files = extract_embedded_files(doc);

    PdfInspection {
        version: doc.version.clone(),
        page_count,
        encrypted,
        decrypted,
        pdfa_conformance: xmp_parsed.pdfa,
        language,
        title: info_str(b"Title").or(xmp_parsed.title),
        author: info_str(b"Author").or(xmp_parsed.author),
        subject: info_str(b"Subject").or(xmp_parsed.subject),
        creator: info_str(b"Creator").or(xmp_parsed.creator),
        producer: info_str(b"Producer").or(xmp_parsed.producer),
        creation_date: info_str(b"CreationDate")
            .map(|s| format_pdf_date(&s))
            .or(xmp_parsed.creation_date),
        mod_date: info_str(b"ModDate")
            .map(|s| format_pdf_date(&s))
            .or(xmp_parsed.mod_date),
        xmp_metadata_xml,
        output_intents,
        outlines,
        page_labels,
        is_tagged,
        structure_tree,
        page_sizes_mm,
        page_texts,
        embedded_files,
        form_field_count,
        signature_field_count,
        has_dss,
        diagnostics,
    }
}

/// Render up to `max_pages` (capped at 64) of a PDF document into standalone Strict-CSP-safe SVGs.
///
/// Encrypted PDFs with an empty user password (owner-password-only restrictions) are unlocked
/// automatically.
pub fn render_pdf_pages_svg(
    bytes: &[u8],
    max_pages: usize,
) -> Result<Vec<PdfRenderedPage>, PdfError> {
    let loaded = load_pdf_bounded(bytes, None)?;
    Ok(render::render_document_pages_svg(&loaded.doc, max_pages))
}

/// Render up to `max_pages` (capped at 64) of a password-protected PDF document into standalone
/// Strict-CSP-safe SVGs.
pub fn render_pdf_pages_svg_with_password(
    bytes: &[u8],
    max_pages: usize,
    password: &str,
) -> Result<Vec<PdfRenderedPage>, PdfError> {
    let loaded = load_pdf_bounded(bytes, Some(password))?;
    Ok(render::render_document_pages_svg(&loaded.doc, max_pages))
}

/// Render a single 1-based PDF page into a standalone Strict-CSP-safe SVG.
pub fn render_pdf_page_svg(bytes: &[u8], page_number: u32) -> Result<PdfRenderedPage, PdfError> {
    let loaded = load_pdf_bounded(bytes, None)?;
    render_single_page_from_doc(&loaded.doc, page_number)
}

/// Render a single 1-based page of a password-protected PDF document into a standalone
/// Strict-CSP-safe SVG.
pub fn render_pdf_page_svg_with_password(
    bytes: &[u8],
    page_number: u32,
    password: &str,
) -> Result<PdfRenderedPage, PdfError> {
    let loaded = load_pdf_bounded(bytes, Some(password))?;
    render_single_page_from_doc(&loaded.doc, page_number)
}

fn render_single_page_from_doc(
    doc: &Document,
    page_number: u32,
) -> Result<PdfRenderedPage, PdfError> {
    let pages = doc.get_pages();
    let Some(&page_id) = pages.get(&page_number) else {
        return Err(PdfError::InvalidPdf(format!(
            "PDF page {page_number} not found (document has {} page(s))",
            pages.len()
        )));
    };
    render::render_single_page(doc, page_number, page_id)
        .ok_or_else(|| PdfError::InvalidPdf(format!("failed to render PDF page {page_number}")))
}

/// Render a standalone Strict-CSP-safe HTML document containing all pure-Rust SVG pages
/// followed by structured metadata, bookmarks, associated files, and extracted text (works on
/// 100% of browsers regardless of native PDF plugin support).
pub fn render_pdf_pages_html(info: &PdfInspection, pages: &[PdfRenderedPage]) -> String {
    let title = info
        .title
        .as_deref()
        .unwrap_or("PDF 文書（純 Rust ページ描画）");
    let html_lang = info
        .language
        .as_deref()
        .and_then(sanitize_html_lang)
        .unwrap_or("ja");
    let mut html = String::with_capacity(pages.iter().map(|p| p.svg.len()).sum::<usize>() + 2560);
    let _ = writeln!(
        html,
        r#"<!doctype html><html lang="{html_lang}"><head><meta charset="utf-8"><title>{}</title><style>
body{{margin:0;padding:18px;background:#e2e8f0;color:#0f172a;font-family:"Bunsen Mincho","Hiragino Sans","Yu Gothic",sans-serif;}}
.pdf-toolbar{{max-width:900px;margin:0 auto 14px;padding:10px 14px;background:#fff;border:1px solid #cbd5e1;border-radius:8px;font-size:13px;display:flex;flex-wrap:wrap;gap:10px;justify-content:space-between;align-items:center;}}
.pdf-badge{{display:inline-block;padding:2px 8px;border-radius:999px;background:#e0f2fe;color:#0369a1;font-weight:600;font-size:12px;margin-left:6px;}}
.pdf-outlines,.pdf-meta{{max-width:900px;margin:0 auto 18px;background:#fff;border:1px solid #cbd5e1;border-radius:8px;padding:14px 16px;font-size:13px;}}
.pdf-outlines h2,.pdf-meta h2{{margin:0 0 8px;font-size:15px;}}
.pdf-outlines ul{{margin:4px 0;padding-left:18px;}}
.pdf-outlines a{{color:#0369a1;text-decoration:none;}}
.pdf-outlines a:hover{{text-decoration:underline;}}
.pdf-page-sheet{{max-width:900px;margin:0 auto 18px;background:#fff;border:1px solid #cbd5e1;border-radius:6px;box-shadow:0 2px 8px rgba(15,23,42,.08);overflow:hidden;}}
.pdf-page-cap{{padding:6px 12px;background:#f8fafc;border-bottom:1px solid #e2e8f0;font-size:12px;color:#475569;display:flex;justify-content:space-between;}}
.pdf-page-svg svg{{display:block;width:100%;height:auto;}}
.pdf-meta pre{{white-space:pre-wrap;word-break:break-word;background:#f8fafc;padding:10px;border-radius:6px;border:1px solid #e2e8f0;max-height:240px;overflow:auto;font-size:12px;}}
.bm-multiply{{mix-blend-mode:multiply;}}.bm-screen{{mix-blend-mode:screen;}}.bm-overlay{{mix-blend-mode:overlay;}}.bm-darken{{mix-blend-mode:darken;}}.bm-lighten{{mix-blend-mode:lighten;}}.bm-color-dodge{{mix-blend-mode:color-dodge;}}.bm-color-burn{{mix-blend-mode:color-burn;}}.bm-hard-light{{mix-blend-mode:hard-light;}}.bm-soft-light{{mix-blend-mode:soft-light;}}.bm-difference{{mix-blend-mode:difference;}}.bm-exclusion{{mix-blend-mode:exclusion;}}.bm-hue{{mix-blend-mode:hue;}}.bm-saturation{{mix-blend-mode:saturation;}}.bm-color{{mix-blend-mode:color;}}.bm-luminosity{{mix-blend-mode:luminosity;}}.iso-isolate{{isolation:isolate;}}.mask-alpha{{mask-type:alpha;}}
@media print{{body{{background:#fff;padding:0;}}.pdf-toolbar,.pdf-outlines,.pdf-page-cap,.pdf-meta{{display:none;}}.pdf-page-sheet{{box-shadow:none;border:none;margin:0;page-break-after:always;}}}}
</style></head><body>"#,
        escape_xml(title)
    );
    let pdfa_badge = info
        .pdfa_conformance
        .as_ref()
        .map(|p| format!(r#"<span class="pdf-badge">{}</span>"#, escape_xml(&p.label)))
        .unwrap_or_default();
    let _ = writeln!(
        html,
        r#"<div class="pdf-toolbar"><div><strong>{}</strong>{pdfa_badge}</div><span>PDF {} · 全 {} ページ（純 Rust ベクター/SVG 描画{}）</span></div>"#,
        escape_xml(title),
        escape_xml(&info.version),
        info.page_count,
        if info.page_count > pages.len() {
            if pages.len() == 1 {
                format!(
                    " · ページ {} / {} 表示",
                    pages[0].page_number, info.page_count
                )
            } else {
                format!(" · 先頭 {} ページ表示", pages.len())
            }
        } else {
            String::new()
        }
    );

    if !info.outlines.is_empty() {
        html.push_str(
            r#"<nav class="pdf-outlines" aria-label="Document Outlines"><h2>目次（しおり）</h2>"#,
        );
        render_outline_list_html(&mut html, &info.outlines);
        html.push_str("</nav>\n");
    }

    for page in pages {
        let w_mm = page.width_pt * PT_TO_MM;
        let h_mm = page.height_pt * PT_TO_MM;
        let diag_note = if page.diagnostics.is_empty() {
            String::new()
        } else {
            format!(" · {}", escape_xml(&page.diagnostics.join(" / ")))
        };
        let label_note = info
            .page_labels
            .get(page.page_number.saturating_sub(1) as usize)
            .filter(|l| !l.is_empty() && l.as_str() != page.page_number.to_string())
            .map(|l| format!(" ({})", escape_xml(l)))
            .unwrap_or_default();
        let _ = writeln!(
            html,
            r#"<section id="pdf-page-{}" class="pdf-page-sheet"><div class="pdf-page-cap"><span>ページ {}{label_note} / {}</span><span>{w_mm:.0}×{h_mm:.0} mm{diag_note}</span></div><div class="pdf-page-svg">{}</div></section>"#,
            page.page_number, page.page_number, info.page_count, page.svg
        );
    }

    if !info.embedded_files.is_empty() {
        html.push_str(
            r#"<section class="pdf-meta"><h2>関連ファイル / 添付ファイル (/AF)</h2><ul>"#,
        );
        for ef in &info.embedded_files {
            let rel = ef
                .af_relationship
                .as_deref()
                .map(|r| format!(" [{}]", escape_xml(r)))
                .unwrap_or_default();
            let mime = ef
                .mime_type
                .as_deref()
                .map(|m| format!(" · {}", escape_xml(m)))
                .unwrap_or_default();
            let _ = writeln!(
                html,
                r#"<li><strong>{}</strong>{rel}{mime} · {} bytes</li>"#,
                escape_xml(&ef.name),
                ef.size_bytes
            );
        }
        html.push_str("</ul></section>");
    }

    // Append extracted text summary section for accessibility, search, and fallback reading
    let non_empty_texts: Vec<(usize, &str)> = info
        .page_texts
        .iter()
        .enumerate()
        .filter_map(|(i, t)| {
            let tr = t.trim();
            (!tr.is_empty()).then_some((i + 1, tr))
        })
        .collect();
    if !non_empty_texts.is_empty() {
        html.push_str(r#"<section class="pdf-meta"><h2>抽出テキスト（検索・コピー用）</h2>"#);
        for (pnum, text) in non_empty_texts {
            let _ = writeln!(
                html,
                r#"<details><summary>ページ {pnum}（{} 文字）</summary><pre>{}</pre></details>"#,
                text.chars().count(),
                escape_xml(text)
            );
        }
        html.push_str("</section>");
    }

    html.push_str("</body></html>");
    html
}

fn sanitize_html_lang(raw: &str) -> Option<&str> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 35 {
        return None;
    }
    trimmed
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        .then_some(trimmed)
}

fn render_outline_list_html(out: &mut String, items: &[PdfOutlineItem]) {
    if items.is_empty() {
        return;
    }
    out.push_str("<ul>");
    for item in items {
        out.push_str("<li>");
        if let Some(pnum) = item.page_number {
            let _ = write!(
                out,
                r##"<a href="#pdf-page-{pnum}">{} (p.{pnum})</a>"##,
                escape_xml(&item.title)
            );
        } else {
            out.push_str(&escape_xml(&item.title));
        }
        render_outline_list_html(out, &item.children);
        out.push_str("</li>");
    }
    out.push_str("</ul>");
}

#[derive(Clone, Debug)]
struct PageLabelRange {
    style: Option<u8>,
    prefix: String,
    start: u32,
}

fn extract_page_labels(doc: &Document, catalog: &Dictionary, page_count: usize) -> Vec<String> {
    if page_count == 0 {
        return Vec::new();
    }
    let Ok(pl_dict) = catalog
        .get_deref(b"PageLabels", doc)
        .and_then(Object::as_dict)
    else {
        return Vec::new();
    };
    let mut ranges: BTreeMap<usize, PageLabelRange> = BTreeMap::new();
    collect_page_label_tree(doc, pl_dict, &mut ranges, 0);
    if ranges.is_empty() {
        return Vec::new();
    }
    let cap = page_count.min(256);
    let mut labels = Vec::with_capacity(cap);
    for idx in 0..cap {
        let Some((&range_start, range)) = ranges.range(..=idx).next_back() else {
            labels.push((idx + 1).to_string());
            continue;
        };
        let n = range.start.saturating_add((idx - range_start) as u32);
        let num_str = match range.style {
            Some(b'D') => n.to_string(),
            Some(b'R') => format_roman(n, true),
            Some(b'r') => format_roman(n, false),
            Some(b'A') => format_alpha(n, true),
            Some(b'a') => format_alpha(n, false),
            _ => String::new(),
        };
        labels.push(format!("{}{num_str}", range.prefix));
    }
    labels
}

fn collect_page_label_tree(
    doc: &Document,
    node: &Dictionary,
    out: &mut BTreeMap<usize, PageLabelRange>,
    depth: usize,
) {
    if depth > 12 || out.len() >= 256 {
        return;
    }
    if let Ok(nums) = node.get_deref(b"Nums", doc).and_then(Object::as_array) {
        for pair in nums.as_chunks::<2>().0 {
            let Ok(idx) = pair[0].as_i64() else { continue };
            if idx < 0 {
                continue;
            }
            let Ok((_, Object::Dictionary(d))) = doc.dereference(&pair[1]) else {
                continue;
            };
            let style = d
                .get_deref(b"S", doc)
                .and_then(Object::as_name)
                .ok()
                .and_then(|n| n.first().copied());
            let prefix = d
                .get_deref(b"P", doc)
                .ok()
                .and_then(decode_pdf_text_string)
                .unwrap_or_default();
            let start = d
                .get_deref(b"St", doc)
                .and_then(Object::as_i64)
                .ok()
                .filter(|&v| v >= 1)
                .map_or(1, |v| v as u32);
            out.insert(
                idx as usize,
                PageLabelRange {
                    style,
                    prefix,
                    start,
                },
            );
        }
    }
    if let Ok(kids) = node.get_deref(b"Kids", doc).and_then(Object::as_array) {
        for kid in kids.iter().take(64) {
            if let Ok((_, Object::Dictionary(kd))) = doc.dereference(kid) {
                collect_page_label_tree(doc, kd, out, depth + 1);
            }
        }
    }
}

fn format_roman(mut n: u32, upper: bool) -> String {
    if n == 0 || n > 3999 {
        return n.to_string();
    }
    const TABLE: &[(u32, &str)] = &[
        (1000, "M"),
        (900, "CM"),
        (500, "D"),
        (400, "CD"),
        (100, "C"),
        (90, "XC"),
        (50, "L"),
        (40, "XL"),
        (10, "X"),
        (9, "IX"),
        (5, "V"),
        (4, "IV"),
        (1, "I"),
    ];
    let mut s = String::new();
    for &(val, sym) in TABLE {
        while n >= val {
            s.push_str(sym);
            n -= val;
        }
    }
    if upper { s } else { s.to_ascii_lowercase() }
}

fn format_alpha(n: u32, upper: bool) -> String {
    if n == 0 {
        return String::new();
    }
    let idx = ((n - 1) % 26) as u8;
    let repeat = (((n - 1) / 26) + 1).min(8) as usize;
    let ch = (if upper { b'A' } else { b'a' } + idx) as char;
    std::iter::repeat_n(ch, repeat).collect()
}

fn extract_output_intents(doc: &Document, catalog: &Dictionary) -> Vec<String> {
    let Ok(arr) = catalog
        .get_deref(b"OutputIntents", doc)
        .and_then(Object::as_array)
    else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for item in arr.iter().take(16) {
        let Ok((_, Object::Dictionary(dict))) = doc.dereference(item) else {
            continue;
        };
        let subtype = dict
            .get_deref(b"S", doc)
            .and_then(Object::as_name)
            .ok()
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .unwrap_or_else(|| "OutputIntent".to_owned());
        let info = dict
            .get_deref(b"OutputConditionIdentifier", doc)
            .or_else(|_| dict.get_deref(b"Info", doc))
            .or_else(|_| dict.get_deref(b"OutputCondition", doc))
            .ok()
            .and_then(decode_pdf_text_string)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        match info {
            Some(label) => out.push(format!("{subtype} ({label})")),
            None => out.push(subtype),
        }
    }
    out
}

fn extract_structure_tree(
    doc: &Document,
    catalog: &Dictionary,
    page_id_to_num: &BTreeMap<ObjectId, u32>,
    page_mcid_maps: &BTreeMap<u32, BTreeMap<i64, String>>,
) -> Vec<PdfStructureNode> {
    let Ok(root) = catalog
        .get_deref(b"StructTreeRoot", doc)
        .and_then(Object::as_dict)
    else {
        return Vec::new();
    };
    let mut role_map: BTreeMap<String, String> = BTreeMap::new();
    if let Ok(rm) = root.get_deref(b"RoleMap", doc).and_then(Object::as_dict) {
        for (k, v) in rm.iter() {
            if let Ok(target) = v.as_name() {
                role_map.insert(
                    String::from_utf8_lossy(k).into_owned(),
                    String::from_utf8_lossy(target).into_owned(),
                );
            }
        }
    }
    let Ok(k_obj) = root.get_deref(b"K", doc) else {
        return Vec::new();
    };
    let mut visited = BTreeSet::new();
    let mut count = 0usize;
    let mut out = Vec::new();
    match k_obj {
        Object::Array(arr) => {
            for item in arr {
                if count >= MAX_STRUCT_NODES {
                    break;
                }
                if let Some(node) = parse_struct_elem(
                    doc,
                    item,
                    None,
                    &role_map,
                    page_id_to_num,
                    page_mcid_maps,
                    &mut visited,
                    &mut count,
                    0,
                ) {
                    out.push(node);
                }
            }
        }
        other => {
            if let Some(node) = parse_struct_elem(
                doc,
                other,
                None,
                &role_map,
                page_id_to_num,
                page_mcid_maps,
                &mut visited,
                &mut count,
                0,
            ) {
                out.push(node);
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)]
fn parse_struct_elem(
    doc: &Document,
    obj: &Object,
    inherited_page: Option<u32>,
    role_map: &BTreeMap<String, String>,
    page_id_to_num: &BTreeMap<ObjectId, u32>,
    page_mcid_maps: &BTreeMap<u32, BTreeMap<i64, String>>,
    visited: &mut BTreeSet<ObjectId>,
    count: &mut usize,
    depth: usize,
) -> Option<PdfStructureNode> {
    if depth > MAX_STRUCT_DEPTH || *count >= MAX_STRUCT_NODES {
        return None;
    }
    let dict = match obj {
        Object::Reference(id) => {
            if !visited.insert(*id) {
                return None;
            }
            doc.get_dictionary(*id).ok()?
        }
        Object::Dictionary(d) => d,
        _ => return None,
    };
    let raw_role = dict
        .get_deref(b"S", doc)
        .and_then(Object::as_name)
        .ok()
        .map(|n| String::from_utf8_lossy(n).into_owned())?;
    let role = role_map.get(&raw_role).cloned().unwrap_or(raw_role);
    *count += 1;

    let namespace = dict
        .get_deref(b"NS", doc)
        .and_then(Object::as_dict)
        .ok()
        .and_then(|ns| ns.get_deref(b"NS", doc).ok())
        .and_then(decode_pdf_text_string)
        .filter(|s| !s.is_empty());
    let lang = dict
        .get_deref(b"Lang", doc)
        .ok()
        .and_then(decode_pdf_text_string)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let alt = dict
        .get_deref(b"Alt", doc)
        .ok()
        .and_then(decode_pdf_text_string)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let actual_text = dict
        .get_deref(b"ActualText", doc)
        .ok()
        .and_then(decode_pdf_text_string)
        .map(|s| s.trim().to_owned())
        .filter(|s| !s.is_empty());
    let page_number = dict
        .get(b"Pg")
        .and_then(Object::as_reference)
        .ok()
        .and_then(|pid| page_id_to_num.get(&pid).copied())
        .or(inherited_page);

    let mut own_text = String::new();
    let mut children = Vec::new();
    if let Ok(k_obj) = dict.get_deref(b"K", doc) {
        let items: Vec<&Object> = match k_obj {
            Object::Array(arr) => arr.iter().take(MAX_STRUCT_K_ITEMS).collect(),
            single => vec![single],
        };
        let append_mcid_text = |own_text: &mut String, t: &str| {
            if own_text.len() >= MAX_STRUCT_OWN_TEXT_BYTES {
                return;
            }
            if !own_text.is_empty() && !own_text.ends_with(' ') && !t.starts_with(' ') {
                own_text.push(' ');
            }
            let remaining = MAX_STRUCT_OWN_TEXT_BYTES.saturating_sub(own_text.len());
            if t.len() <= remaining {
                own_text.push_str(t);
            } else {
                let mut cut = remaining;
                while cut > 0 && !t.is_char_boundary(cut) {
                    cut -= 1;
                }
                own_text.push_str(&t[..cut]);
            }
        };
        for item in items {
            if *count >= MAX_STRUCT_NODES {
                break;
            }
            match item {
                Object::Integer(mcid) => {
                    if own_text.len() < MAX_STRUCT_OWN_TEXT_BYTES
                        && let Some(pnum) = page_number
                        && let Some(t) = page_mcid_maps.get(&pnum).and_then(|m| m.get(mcid))
                    {
                        append_mcid_text(&mut own_text, t);
                    }
                }
                _ => {
                    let resolved = match item {
                        Object::Reference(id) => doc.get_object(*id).ok(),
                        other => Some(other),
                    };
                    if let Some(Object::Dictionary(d)) = resolved
                        && d.get_deref(b"Type", doc)
                            .and_then(Object::as_name)
                            .is_ok_and(|t| t == b"MCR")
                    {
                        let mcr_page = d
                            .get(b"Pg")
                            .and_then(Object::as_reference)
                            .ok()
                            .and_then(|pid| page_id_to_num.get(&pid).copied())
                            .or(page_number);
                        if own_text.len() < MAX_STRUCT_OWN_TEXT_BYTES
                            && let Some(pnum) = mcr_page
                            && let Ok(mcid) = d.get_deref(b"MCID", doc).and_then(Object::as_i64)
                            && let Some(t) = page_mcid_maps.get(&pnum).and_then(|m| m.get(&mcid))
                        {
                            append_mcid_text(&mut own_text, t);
                        }
                    } else if let Some(child) = parse_struct_elem(
                        doc,
                        item,
                        page_number,
                        role_map,
                        page_id_to_num,
                        page_mcid_maps,
                        visited,
                        count,
                        depth + 1,
                    ) {
                        children.push(child);
                    }
                }
            }
        }
    }

    let text = if own_text.trim().is_empty() {
        None
    } else {
        Some(truncate_chars(own_text.trim(), 8192))
    };

    Some(PdfStructureNode {
        role,
        namespace,
        lang,
        alt,
        actual_text,
        page_number,
        text,
        children,
    })
}

fn collect_logical_text_by_page(nodes: &[PdfStructureNode], by_page: &mut BTreeMap<u32, String>) {
    for node in nodes {
        let is_block = matches!(
            node.role.as_str(),
            "P" | "H"
                | "H1"
                | "H2"
                | "H3"
                | "H4"
                | "H5"
                | "H6"
                | "LI"
                | "LBody"
                | "TR"
                | "Caption"
                | "Div"
                | "Sect"
                | "Art"
                | "Part"
                | "BlockQuote"
                | "Figure"
        );
        if let Some(pnum) = node.page_number {
            let chunk = node
                .actual_text
                .as_deref()
                .or(node.text.as_deref())
                .or_else(|| {
                    (node.role == "Figure")
                        .then_some(node.alt.as_deref())
                        .flatten()
                });
            if let Some(t) = chunk
                && !t.trim().is_empty()
            {
                let entry = by_page.entry(pnum).or_default();
                if !entry.is_empty() && !entry.ends_with('\n') {
                    entry.push(if is_block { '\n' } else { ' ' });
                }
                entry.push_str(t.trim());
                if is_block {
                    entry.push('\n');
                }
            }
        }
        collect_logical_text_by_page(&node.children, by_page);
    }
}

fn extract_outlines(
    doc: &Document,
    catalog: &Dictionary,
    page_id_to_num: &BTreeMap<ObjectId, u32>,
) -> Vec<PdfOutlineItem> {
    let Ok(outlines_dict) = catalog
        .get_deref(b"Outlines", doc)
        .and_then(Object::as_dict)
    else {
        return Vec::new();
    };
    let Ok(first_ref) = outlines_dict.get(b"First").and_then(Object::as_reference) else {
        return Vec::new();
    };
    let mut visited = BTreeSet::new();
    let mut count = 0usize;
    walk_outline_siblings(doc, first_ref, page_id_to_num, 0, &mut visited, &mut count)
}

fn walk_outline_siblings(
    doc: &Document,
    first_id: ObjectId,
    page_id_to_num: &BTreeMap<ObjectId, u32>,
    depth: usize,
    visited: &mut BTreeSet<ObjectId>,
    count: &mut usize,
) -> Vec<PdfOutlineItem> {
    if depth > MAX_OUTLINE_DEPTH || *count >= MAX_OUTLINE_ITEMS {
        return Vec::new();
    }
    let mut out = Vec::new();
    let mut current = Some(first_id);
    while let Some(id) = current {
        if *count >= MAX_OUTLINE_ITEMS || !visited.insert(id) {
            break;
        }
        let Ok(dict) = doc.get_dictionary(id) else {
            break;
        };
        let title = dict
            .get_deref(b"Title", doc)
            .ok()
            .and_then(decode_pdf_text_string)
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let page_number = resolve_outline_page_number(doc, dict, page_id_to_num);
        let children = dict
            .get(b"First")
            .and_then(Object::as_reference)
            .ok()
            .map(|child_id| {
                walk_outline_siblings(doc, child_id, page_id_to_num, depth + 1, visited, count)
            })
            .unwrap_or_default();
        if let Some(title) = title {
            *count += 1;
            out.push(PdfOutlineItem {
                title,
                page_number,
                children,
            });
        }
        current = dict.get(b"Next").and_then(Object::as_reference).ok();
    }
    out
}

fn resolve_outline_page_number(
    doc: &Document,
    outline_dict: &Dictionary,
    page_id_to_num: &BTreeMap<ObjectId, u32>,
) -> Option<u32> {
    let dest_obj = outline_dict.get_deref(b"Dest", doc).ok().or_else(|| {
        let action = outline_dict
            .get_deref(b"A", doc)
            .and_then(Object::as_dict)
            .ok()?;
        let is_goto = action
            .get_deref(b"S", doc)
            .and_then(Object::as_name)
            .is_ok_and(|s| s == b"GoTo");
        if is_goto {
            action.get_deref(b"D", doc).ok()
        } else {
            None
        }
    })?;
    let arr = dest_obj.as_array().ok()?;
    let page_ref = arr.first()?.as_reference().ok()?;
    page_id_to_num.get(&page_ref).copied()
}

fn extract_embedded_files(doc: &Document) -> Vec<PdfEmbeddedFile> {
    let mut out = Vec::new();
    let mut seen_names = BTreeSet::new();
    for obj in doc.objects.values() {
        if out.len() >= MAX_EMBEDDED_FILES {
            break;
        }
        let dict = match obj {
            Object::Dictionary(d) => d,
            _ => continue,
        };
        if !dict.has(b"EF") {
            continue;
        }
        let Ok(ef_dict) = dict.get_deref(b"EF", doc).and_then(Object::as_dict) else {
            continue;
        };
        let Ok(stream) = ef_dict
            .get_deref(b"UF", doc)
            .or_else(|_| ef_dict.get_deref(b"F", doc))
            .and_then(Object::as_stream)
        else {
            continue;
        };
        let name = dict
            .get_deref(b"UF", doc)
            .or_else(|_| dict.get_deref(b"F", doc))
            .ok()
            .and_then(|o| lopdf::decode_text_string(o).ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("embedded-{}.bin", out.len() + 1));
        if !seen_names.insert(name.clone()) {
            continue;
        }
        let description = dict
            .get_deref(b"Desc", doc)
            .ok()
            .and_then(|o| lopdf::decode_text_string(o).ok())
            .map(|s| s.trim().to_owned())
            .filter(|s| !s.is_empty());
        let af_relationship = dict
            .get_deref(b"AFRelationship", doc)
            .and_then(Object::as_name)
            .ok()
            .map(|n| String::from_utf8_lossy(n).into_owned())
            .filter(|s| !s.is_empty());
        let mime_type = stream
            .dict
            .get_deref(b"Subtype", doc)
            .and_then(Object::as_name)
            .ok()
            .map(|n| {
                String::from_utf8_lossy(n)
                    .replace("#2F", "/")
                    .replace("#2f", "/")
            });
        let Ok(raw) = stream.decompressed_content_with_limit(MAX_PDF_STREAM_BYTES) else {
            continue;
        };
        let is_xml = name.to_ascii_lowercase().ends_with(".xml")
            || mime_type
                .as_deref()
                .is_some_and(|m| m.to_ascii_lowercase().contains("xml"))
            || looks_like_xml(&raw);
        let size_bytes = raw.len();
        let sha256 = sorane_trust::sha256_hex(&raw);
        let artifact_kind = classify_embedded_artifact(&name, mime_type.as_deref(), is_xml, &raw)
            .map(str::to_owned);
        out.push(PdfEmbeddedFile {
            name,
            mime_type,
            description,
            af_relationship,
            size_bytes,
            is_xml,
            sha256,
            artifact_kind,
            bytes: raw,
        });
    }
    out
}

fn classify_embedded_artifact(
    name: &str,
    mime_type: Option<&str>,
    is_xml: bool,
    raw: &[u8],
) -> Option<&'static str> {
    let lower_name = name.trim().to_ascii_lowercase();
    let lower_mime = mime_type.map(|m| m.trim().to_ascii_lowercase());
    let head = std::str::from_utf8(&raw[..raw.len().min(4096)]).unwrap_or("");

    if lower_name.ends_with(".abnf") || lower_mime.as_deref() == Some("text/abnf") {
        return Some("abnf-grammar");
    }
    if lower_name.ends_with(".cddl") || lower_mime.as_deref() == Some("text/cddl") {
        return Some("cddl-schema");
    }
    if lower_name.ends_with(".ebnf") {
        return Some("ebnf-grammar");
    }
    if lower_name.ends_with(".cdx.json")
        || lower_name.contains("cyclonedx")
        || head.contains("\"bomFormat\"") && head.contains("CycloneDX")
    {
        return Some("cyclonedx-sbom");
    }
    if lower_name.ends_with(".spdx.json")
        || lower_name.contains("spdx")
        || head.contains("\"spdxVersion\"")
    {
        return Some("spdx-sbom");
    }
    if lower_name.ends_with(".schema.json")
        || lower_mime.as_deref() == Some("application/schema+json")
        || (head.contains("\"$schema\"") && head.contains("json-schema.org"))
    {
        return Some("json-schema");
    }
    if lower_name.ends_with(".specs.json") || head.contains("\"sorane-mark/specs/") {
        return Some("spec-ir");
    }
    if lower_name.ends_with(".json") || lower_mime.as_deref().is_some_and(|m| m.contains("json")) {
        return Some("json");
    }
    if lower_name.ends_with(".yaml") || lower_name.ends_with(".yml") {
        return Some("yaml");
    }
    if is_xml {
        if lower_name.contains("factur-x")
            || lower_name.contains("zugferd")
            || head.contains("CrossIndustryInvoice")
        {
            return Some("facturx-xml");
        }
        return Some("xml");
    }
    None
}

fn normalize_extracted_text(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let mut prev_blank = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            if !prev_blank && !out.is_empty() {
                out.push('\n');
                prev_blank = true;
            }
        } else {
            if !out.is_empty() {
                out.push('\n');
            }
            out.push_str(trimmed);
            prev_blank = false;
        }
    }
    out
}

fn format_pdf_date(raw: &str) -> String {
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
        if tz == "Z" {
            return format!("{base}Z");
        }
        let clean_tz = tz.replace('\'', "");
        let tz_bytes = clean_tz.as_bytes();
        if tz_bytes.len() >= 5
            && matches!(tz_bytes[0], b'+' | b'-')
            && tz_bytes[1..5].iter().all(u8::is_ascii_digit)
        {
            return format!("{base} {}:{}", &clean_tz[0..3], &clean_tz[3..5]);
        }
        return format!("{base} {clean_tz}");
    }
    trimmed.to_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_spec_and_sbom_embedded_artifacts() {
        assert_eq!(
            classify_embedded_artifact(
                "options.schema.json",
                Some("application/schema+json"),
                false,
                br#"{"$schema":"https://json-schema.org/draft/2020-12/schema"}"#,
            ),
            Some("json-schema")
        );
        assert_eq!(
            classify_embedded_artifact(
                "spec.specs.json",
                Some("application/json"),
                false,
                br#"{"schema_version":"sorane-mark/specs/v1","specs":[]}"#,
            ),
            Some("spec-ir")
        );
        assert_eq!(
            classify_embedded_artifact(
                "bom.cdx.json",
                Some("application/vnd.cyclonedx+json"),
                false,
                br#"{"bomFormat":"CycloneDX","specVersion":"1.6"}"#,
            ),
            Some("cyclonedx-sbom")
        );
        assert_eq!(
            classify_embedded_artifact("grammar.abnf", Some("text/plain"), false, b"rule = %x41"),
            Some("abnf-grammar")
        );
        assert_eq!(
            classify_embedded_artifact("types.cddl", None, false, b"root = { id: tstr }"),
            Some("cddl-schema")
        );
        assert_eq!(
            classify_embedded_artifact(
                "factur-x.xml",
                Some("text/xml"),
                true,
                b"<rsm:CrossIndustryInvoice/>",
            ),
            Some("facturx-xml")
        );
    }

    #[test]
    fn format_pdf_date_handles_multibyte_utf8_without_panicking() {
        assert_eq!(format_pdf_date("D:2026年12月31日"), "D:2026年12月31日");
        assert_eq!(
            format_pdf_date("D:20261231235959+あいう"),
            "2026-12-31 23:59:59 +あいう"
        );
        assert_eq!(
            format_pdf_date("D:20261231235959+09'00'"),
            "2026-12-31 23:59:59 +09:00"
        );
    }

    #[test]
    fn sanitize_attachment_filename_strips_traversal_controls_and_preserves_utf8() {
        assert_eq!(sanitize_attachment_filename("../../etc/passwd"), "passwd");
        assert_eq!(
            sanitize_attachment_filename(r"C:\Windows\win.ini"),
            "win.ini"
        );
        assert_eq!(sanitize_attachment_filename("C:secret.txt"), "secret.txt");
        assert_eq!(sanitize_attachment_filename("C:"), "attachment");
        assert_eq!(sanitize_attachment_filename(r"C:\"), "attachment");
        assert_eq!(sanitize_attachment_filename(".."), "attachment");
        assert_eq!(sanitize_attachment_filename("."), "attachment");
        assert_eq!(sanitize_attachment_filename(".bashrc"), "attachment");
        assert_eq!(sanitize_attachment_filename("dir/.env"), "attachment");
        assert_eq!(sanitize_attachment_filename(""), "attachment");
        assert_eq!(sanitize_attachment_filename("   \t\r\n  "), "attachment");
        assert_eq!(
            sanitize_attachment_filename("inv\x00oice\x07\x1f\x7f.xml"),
            "invoice.xml"
        );
        assert_eq!(sanitize_attachment_filename("\x00\x01\x7f"), "attachment");
        assert_eq!(
            sanitize_attachment_filename("  請求書_2026年12月.pdf  "),
            "請求書_2026年12月.pdf"
        );
        assert_eq!(
            sanitize_attachment_filename("/path/to/納品書_日本語.xml"),
            "納品書_日本語.xml"
        );

        let embedded = PdfEmbeddedFile {
            name: "../../etc/passwd".into(),
            mime_type: None,
            description: None,
            af_relationship: None,
            size_bytes: 0,
            is_xml: false,
            sha256: String::new(),
            artifact_kind: None,
            bytes: Vec::new(),
        };
        assert_eq!(embedded.safe_filename(), "passwd");
    }
}
