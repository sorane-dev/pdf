// SPDX-License-Identifier: MIT OR Apache-2.0

//! Static security auditing for untrusted PDF documents.
//!
//! Detects embedded JavaScript (`/JavaScript`, `/JS`), automatic/active actions
//! (`/OpenAction`, `/AA`, `/Launch`, `/SubmitForm`, `/ImportData`, `/GoToR`, `/GoToE`,
//! `/RichMedia`), dynamic `/XFA` forms, external stream file specifications (`/F`,
//! `/FFilter`, `/FDecodeParms`), external `/URI` links, embedded file attachments,
//! encryption dictionaries, and suspicious post-signature incremental updates (PDF Shadow Attacks).

use std::collections::BTreeSet;

use lopdf::{Document, Object, ObjectId};
use serde::{Deserialize, Serialize};

use crate::util::{
    DEFAULT_MAX_PDF_BYTES, DEFAULT_MAX_PDF_STREAM_BYTES, MAX_PDF_NESTED_ARRAY_ITEMS,
    MAX_PDF_NESTED_DICT_ENTRIES, MAX_PDF_NESTING_DEPTH, MAX_PDF_OBJECTS,
    decode_pdf_text_string_lossy, detect_unsafe_xmp_construct, load_pdf_mem_bounded,
    looks_like_xml,
};

mod shadow;

pub(crate) use shadow::classify_post_signature_update;
pub use shadow::{PostUpdateKind, classify_post_signature_bytes};

const MAX_PDF_AUDIT_BYTES: usize = DEFAULT_MAX_PDF_BYTES;
const MAX_PDF_STREAM_BYTES: usize = DEFAULT_MAX_PDF_STREAM_BYTES;
const MAX_TOTAL_XML_PAYLOAD_BYTES: usize = DEFAULT_MAX_PDF_STREAM_BYTES;
const MAX_FINDINGS: usize = 128;
const MAX_NESTED_DEPTH: usize = MAX_PDF_NESTING_DEPTH;
const MAX_NESTED_DICTS_PER_OBJ: usize = MAX_PDF_NESTED_DICT_ENTRIES;
const MAX_ARRAY_SCAN_ITEMS: usize = MAX_PDF_NESTED_ARRAY_ITEMS;

/// Classification of a decoded PDF `/URI` string by scheme without heap allocations.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UriKind {
    DangerousScheme,
    NetworkPath,
    Http,
    Other,
}

/// Classify a PDF `/URI` string after trimming whitespace and stripping ASCII control chars.
pub(crate) fn classify_uri_scheme(uri: &str) -> UriKind {
    let mut prefix = [0u8; 12];
    let mut len = 0usize;
    for ch in uri.trim().chars() {
        if ch.is_ascii_control() {
            continue;
        }
        if !ch.is_ascii() {
            return UriKind::Other;
        }
        prefix[len] = (ch as u8).to_ascii_lowercase();
        len += 1;
        if len == prefix.len() {
            break;
        }
    }
    let head = &prefix[..len];
    if head.starts_with(b"javascript:")
        || head.starts_with(b"file:")
        || head.starts_with(b"data:")
        || head.starts_with(b"vbscript:")
    {
        UriKind::DangerousScheme
    } else if head.starts_with(b"\\\\") || head.starts_with(b"//") {
        UriKind::NetworkPath
    } else if head.starts_with(b"http://") || head.starts_with(b"https://") {
        UriKind::Http
    } else {
        UriKind::Other
    }
}

/// Action `/S` subtypes considered active/dangerous across both security audit and CDR.
pub(crate) fn is_dangerous_action_subtype(name: &[u8]) -> bool {
    matches!(
        name,
        b"Launch" | b"SubmitForm" | b"ImportData" | b"GoToR" | b"GoToE" | b"Rendition"
    )
}

/// Severity rating of a [`PdfSecurityFinding`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PdfAuditSeverity {
    /// Informational or minor hardening issue.
    Low,
    /// Potential attack surface or bypass risk that should be reviewed.
    Medium,
    /// High-risk construct such as active actions, XFA, or Shadow Attack updates.
    High,
    /// Critical attack vector such as embedded JavaScript or executable attachments.
    Critical,
}

/// Machine-readable category of a PDF security audit finding.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PdfFindingCode {
    /// Input exceeded configured byte size budget.
    InputSizeLimitExceeded,
    /// Embedded PDF `/JavaScript` or `/JS` script action.
    PdfJavaScript,
    /// Active PDF action (`/OpenAction`, `/AA`, `/Launch`, `/SubmitForm`, `/ImportData`, `/GoToR`, `/GoToE`, `/RichMedia`).
    PdfActiveAction,
    /// Dynamic PDF `/XFA` XML form stream.
    PdfXfaForm,
    /// Unsafe XML/XXE/XInclude/encoding construct detected inside a PDF `/Metadata` (XMP) stream.
    PdfUnsafeXmpMetadata,
    /// External PDF stream file specification (`/F`, `/FFilter`, or `/FDecodeParms`, ISO 32000-1 §7.3.8.2 Table 5).
    PdfExternalStream,
    /// External `/URI` link action inside a PDF.
    PdfExternalUri,
    /// Embedded file attachment (`/EmbeddedFiles` / `/FileAttachment`) inside a PDF.
    PdfEmbeddedFile,
    /// PDF encryption dictionary (`/Encrypt`) detected.
    PdfEncrypted,
    /// Post-signature incremental PDF update modifies non-DSS/non-DocTimeStamp objects (Shadow Attack risk).
    PdfShadowUpdateRisk,
    /// Malformed, truncated, or unparseable PDF structure.
    MalformedPdf,
}

impl PdfFindingCode {
    /// Default severity associated with this finding code.
    pub const fn severity(self) -> PdfAuditSeverity {
        match self {
            Self::PdfJavaScript => PdfAuditSeverity::Critical,
            Self::InputSizeLimitExceeded
            | Self::PdfActiveAction
            | Self::PdfXfaForm
            | Self::PdfUnsafeXmpMetadata
            | Self::PdfExternalStream
            | Self::PdfShadowUpdateRisk
            | Self::MalformedPdf => PdfAuditSeverity::High,
            Self::PdfExternalUri | Self::PdfEmbeddedFile | Self::PdfEncrypted => {
                PdfAuditSeverity::Medium
            }
        }
    }
}

/// One finding emitted by [`audit_pdf_security`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfSecurityFinding {
    /// Machine-readable finding code.
    pub code: PdfFindingCode,
    /// Severity level for this finding instance.
    pub severity: PdfAuditSeverity,
    /// Human-readable description.
    pub message: String,
    /// Optional PDF object or byte offset location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Optional short snippet (for example, URI or embedded filename).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
}

/// Resource limits controlling [`audit_pdf_security_with_options`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdfAuditOptions {
    /// Maximum input PDF size accepted in bytes.
    pub max_bytes: usize,
}

impl Default for PdfAuditOptions {
    fn default() -> Self {
        Self {
            max_bytes: MAX_PDF_AUDIT_BYTES,
        }
    }
}

/// Source kind of an extracted embedded XML payload discovered during PDF auditing.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PdfXmlPayloadKind {
    /// Dynamic `/XFA` form XML stream.
    Xfa,
    /// Embedded `.xml` file attachment (`/EF`).
    EmbeddedFile,
    /// PDF `/Metadata` XMP XML packet stream.
    XmpMetadata,
}

/// Decompressed XML payload extracted from `/XFA`, `/Metadata` (XMP), or an embedded `.xml` file
/// so downstream XML security auditors can inspect it without coupling `sorane-pdf` to an XML parser.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PdfXmlPayload {
    /// Whether the payload originated from `/XFA`, `/Metadata` (XMP), or an embedded file attachment.
    pub kind: PdfXmlPayloadKind,
    /// Display label prefix for downstream finding locations (e.g. `"pdf:/XFA"`, `"pdf:obj 5 0 R:/Metadata"`, or `"embedded:invoice.xml"`).
    pub location_prefix: String,
    /// Raw decompressed XML bytes.
    pub bytes: Vec<u8>,
}

/// Structured result of [`audit_pdf_security`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfSecurityAuditReport {
    /// `true` when parsing succeeded and no `High`/`Critical` PDF findings were emitted.
    pub safe: bool,
    /// `true` when strict structural parsing or size limits blocked inspection.
    pub blocked_by_strict_parser: bool,
    /// Total input size in bytes.
    pub input_bytes: usize,
    /// PDF security findings.
    pub findings: Vec<PdfSecurityFinding>,
    /// Extracted `/XFA` and embedded `.xml` payloads available for downstream XML security auditing.
    #[serde(skip)]
    pub xml_payloads: Vec<PdfXmlPayload>,
}

/// Return `true` when raw bytes start with a PDF header (`%PDF-` within the first 1024 bytes,
/// before any XML `<` tag).
///
/// ```
/// use sorane_pdf::is_pdf_bytes;
///
/// assert!(is_pdf_bytes(b"%PDF-1.7\n"));
/// assert!(!is_pdf_bytes(b"<?xml version=\"1.0\"?><!-- %PDF-1.7 -->"));
/// ```
pub fn is_pdf_bytes(bytes: &[u8]) -> bool {
    let window = &bytes[..bytes.len().min(1024)];
    for i in 0..window.len() {
        if window[i] == b'<' {
            return false;
        }
        if window[i..].starts_with(b"%PDF-") {
            return true;
        }
    }
    false
}

/// Statically audit raw PDF bytes for active content, JavaScript, XFA, external actions,
/// embedded files, encryption, and post-signature Shadow Attack updates.
pub fn audit_pdf_security(bytes: &[u8]) -> PdfSecurityAuditReport {
    audit_pdf_security_with_options(bytes, &PdfAuditOptions::default())
}

/// Statically audit raw PDF bytes with explicit resource limits.
pub fn audit_pdf_security_with_options(
    bytes: &[u8],
    options: &PdfAuditOptions,
) -> PdfSecurityAuditReport {
    let max_bytes = options.max_bytes.clamp(1024, MAX_PDF_AUDIT_BYTES);
    let mut findings: Vec<PdfSecurityFinding> = Vec::new();
    let push_finding = |findings: &mut Vec<PdfSecurityFinding>, finding: PdfSecurityFinding| {
        if findings.len() < MAX_FINDINGS {
            findings.push(finding);
        }
    };

    if bytes.len() > max_bytes {
        push_finding(
            &mut findings,
            PdfSecurityFinding {
                code: PdfFindingCode::InputSizeLimitExceeded,
                severity: PdfFindingCode::InputSizeLimitExceeded.severity(),
                message: format!(
                    "PDF size ({} bytes) exceeds audit limit ({max_bytes} bytes).",
                    bytes.len()
                ),
                location: None,
                snippet: None,
            },
        );
        return finalize_report(bytes.len(), true, findings, Vec::new());
    }

    if !is_pdf_bytes(bytes) {
        push_finding(
            &mut findings,
            PdfSecurityFinding {
                code: PdfFindingCode::MalformedPdf,
                severity: PdfFindingCode::MalformedPdf.severity(),
                message: "Input does not carry a valid %PDF- header.".into(),
                location: None,
                snippet: None,
            },
        );
        return finalize_report(bytes.len(), true, findings, Vec::new());
    }

    let doc = match load_pdf_mem_bounded(bytes, None, MAX_PDF_STREAM_BYTES) {
        Ok(d) => d,
        Err(err) => {
            push_finding(
                &mut findings,
                PdfSecurityFinding {
                    code: PdfFindingCode::MalformedPdf,
                    severity: PdfFindingCode::MalformedPdf.severity(),
                    message: format!("PDF structure failed to parse: {err}"),
                    location: None,
                    snippet: None,
                },
            );
            return finalize_report(bytes.len(), true, findings, Vec::new());
        }
    };

    audit_loaded_document(bytes, &doc)
}

/// Statically audit an already-parsed PDF document (reused by CDR to avoid parsing input twice).
pub(crate) fn audit_loaded_document(bytes: &[u8], doc: &Document) -> PdfSecurityAuditReport {
    let mut findings: Vec<PdfSecurityFinding> = Vec::new();
    let mut xml_payloads: Vec<PdfXmlPayload> = Vec::new();
    let mut total_xml_bytes = 0usize;
    let push_finding = |findings: &mut Vec<PdfSecurityFinding>, finding: PdfSecurityFinding| {
        if findings.len() < MAX_FINDINGS {
            findings.push(finding);
        }
    };

    let mut limit_exceeded = false;
    if doc.objects.len() > MAX_PDF_OBJECTS {
        limit_exceeded = true;
        push_finding(
            &mut findings,
            PdfSecurityFinding {
                code: PdfFindingCode::MalformedPdf,
                severity: PdfAuditSeverity::High,
                message: format!(
                    "PDF object count ({}) exceeds security audit limit ({MAX_PDF_OBJECTS}); failing closed.",
                    doc.objects.len()
                ),
                location: None,
                snippet: None,
            },
        );
    }

    if doc.is_encrypted() || doc.trailer.has(b"Encrypt") {
        push_finding(
            &mut findings,
            PdfSecurityFinding {
                code: PdfFindingCode::PdfEncrypted,
                severity: PdfFindingCode::PdfEncrypted.severity(),
                message: "PDF contains an /Encrypt dictionary.".into(),
                location: Some("trailer:/Encrypt".into()),
                snippet: None,
            },
        );
    }

    let mut js_hits = 0usize;
    let mut uri_hits = 0usize;
    let mut xfa_hits = 0usize;
    let mut xmp_hits = 0usize;
    let mut xmp_streams_scanned = 0usize;
    let mut external_stream_hits = 0usize;
    let mut nesting_limit_reported = false;
    let mut sig_byte_range_ends: BTreeSet<usize> = BTreeSet::new();
    let mut seen_metadata_ids: BTreeSet<ObjectId> = BTreeSet::new();
    let mut nested_dicts: Vec<(&lopdf::Dictionary, bool)> = Vec::new();
    let is_encrypted = doc.is_encrypted() || doc.trailer.has(b"Encrypt");

    for (&obj_id, obj) in doc.objects.iter().take(MAX_PDF_OBJECTS) {
        let loc = || format!("obj {} {} R", obj_id.0, obj_id.1);
        nested_dicts.clear();
        let mut truncated = false;
        collect_nested_dicts(obj, 0, &mut nested_dicts, &mut truncated);
        if truncated && !nesting_limit_reported {
            nesting_limit_reported = true;
            limit_exceeded = true;
            push_finding(
                &mut findings,
                PdfSecurityFinding {
                    code: PdfFindingCode::MalformedPdf,
                    severity: PdfAuditSeverity::High,
                    message: "PDF object nesting or container count exceeded audit safety limit; failing closed.".into(),
                    location: Some(loc()),
                    snippet: None,
                },
            );
        }
        for &(dict, is_stream) in &nested_dicts {
            // External stream file specification (ISO 32000-1 §7.3.8.2 Table 5: /F, /FFilter, /FDecodeParms)
            if is_stream && (dict.has(b"F") || dict.has(b"FFilter") || dict.has(b"FDecodeParms")) {
                external_stream_hits += 1;
                if external_stream_hits <= 8 {
                    let key_label = if dict.has(b"F") {
                        "/F"
                    } else if dict.has(b"FFilter") {
                        "/FFilter"
                    } else {
                        "/FDecodeParms"
                    };
                    let snippet = dict
                        .get_deref(b"F", doc)
                        .ok()
                        .and_then(|f_obj| {
                            decode_pdf_text_string_lossy(f_obj).or_else(|| {
                                f_obj.as_dict().ok().and_then(|fs| {
                                    fs.get_deref(b"UF", doc)
                                        .or_else(|_| fs.get_deref(b"F", doc))
                                        .ok()
                                        .and_then(decode_pdf_text_string_lossy)
                                })
                            })
                        })
                        .map(|s| s.chars().take(120).collect());
                    push_finding(
                        &mut findings,
                        PdfSecurityFinding {
                            code: PdfFindingCode::PdfExternalStream,
                            severity: PdfAuditSeverity::High,
                            message: format!(
                                "External PDF stream reference ({key_label}) detected (potential SSRF / local file read)."
                            ),
                            location: Some(format!("{}:{key_label}", loc())),
                            snippet,
                        },
                    );
                }
            }
            // Track ByteRange ends for Shadow Attack check (deduplicated)
            if let Some([_, _, off2, len2]) = crate::util::parse_byte_range(doc, dict)
                && len2 > 0
                && let Some(end) = off2.checked_add(len2)
                && end < bytes.len()
            {
                sig_byte_range_ends.insert(end);
            }

            let action_subtype = dict.get_deref(b"S", doc).and_then(Object::as_name).ok();

            // JavaScript / JS actions
            if dict.has(b"JavaScript") || dict.has(b"JS") || action_subtype == Some(b"JavaScript") {
                js_hits += 1;
                if js_hits <= 8 {
                    push_finding(
                        &mut findings,
                        PdfSecurityFinding {
                            code: PdfFindingCode::PdfJavaScript,
                            severity: PdfAuditSeverity::Critical,
                            message: "Embedded PDF JavaScript (/JavaScript or /JS) detected."
                                .into(),
                            location: Some(loc()),
                            snippet: None,
                        },
                    );
                }
            }

            // Active / automatic actions
            for &(key, label) in &[
                (b"OpenAction".as_slice(), "/OpenAction"),
                (b"AA".as_slice(), "/AA (Additional Actions)"),
                (b"RichMedia".as_slice(), "/RichMedia"),
                (b"Launch".as_slice(), "/Launch"),
                (b"SubmitForm".as_slice(), "/SubmitForm"),
                (b"ImportData".as_slice(), "/ImportData"),
            ] {
                if dict.has(key) {
                    push_finding(
                        &mut findings,
                        PdfSecurityFinding {
                            code: PdfFindingCode::PdfActiveAction,
                            severity: PdfAuditSeverity::High,
                            message: format!("Active PDF trigger/action {label} detected."),
                            location: Some(format!("{}:{label}", loc())),
                            snippet: None,
                        },
                    );
                }
            }
            if let Some(action_type) = action_subtype
                && is_dangerous_action_subtype(action_type)
            {
                let name = String::from_utf8_lossy(action_type);
                push_finding(
                    &mut findings,
                    PdfSecurityFinding {
                        code: PdfFindingCode::PdfActiveAction,
                        severity: PdfAuditSeverity::High,
                        message: format!("Active PDF action subtype /{name} detected."),
                        location: Some(format!("{}:/{name}", loc())),
                        snippet: None,
                    },
                );
            }

            // External /URI links (dereference indirect string and decode UTF-16BE/UTF-8/PDFDocEncoding)
            if let Ok(uri_obj) = dict.get_deref(b"URI", doc)
                && let Some(uri) = decode_pdf_text_string_lossy(uri_obj)
            {
                let sev = match classify_uri_scheme(&uri) {
                    UriKind::DangerousScheme => Some(PdfAuditSeverity::Critical),
                    UriKind::NetworkPath => Some(PdfAuditSeverity::High),
                    UriKind::Http => Some(PdfAuditSeverity::Medium),
                    UriKind::Other => None,
                };
                if let Some(sev) = sev {
                    uri_hits += 1;
                    if uri_hits <= 8 {
                        push_finding(
                            &mut findings,
                            PdfSecurityFinding {
                                code: PdfFindingCode::PdfExternalUri,
                                severity: sev,
                                message: "External /URI action detected in PDF.".into(),
                                location: Some(loc()),
                                snippet: Some(uri.chars().take(120).collect()),
                            },
                        );
                    }
                }
            }

            // XFA dynamic XML forms (extract all XFA payloads without early-stopping after first dict)
            if dict.has(b"XFA") {
                xfa_hits += 1;
                if xfa_hits <= 8 {
                    push_finding(
                        &mut findings,
                        PdfSecurityFinding {
                            code: PdfFindingCode::PdfXfaForm,
                            severity: PdfAuditSeverity::High,
                            message:
                                "Dynamic PDF /XFA form stream detected (expanded XML attack surface)."
                                    .into(),
                            location: Some(format!("{}:/XFA", loc())),
                            snippet: None,
                        },
                    );
                }
                if let Ok(xfa_obj) = dict.get_deref(b"XFA", doc) {
                    collect_xfa_payloads(doc, xfa_obj, &mut xml_payloads, &mut total_xml_bytes);
                }
            }

            // Embedded files (/EF or /Filespec)
            if dict.has(b"EF") {
                let fname = dict
                    .get_deref(b"UF", doc)
                    .or_else(|_| dict.get_deref(b"F", doc))
                    .ok()
                    .and_then(decode_pdf_text_string_lossy)
                    .unwrap_or_else(|| "unnamed".to_owned());
                let lower = fname.to_ascii_lowercase();
                let dangerous_ext = [
                    ".exe", ".dll", ".bat", ".cmd", ".ps1", ".vbs", ".js", ".mjs", ".hta", ".scr",
                    ".sh", ".jar", ".msi", ".com", ".pif",
                ]
                .iter()
                .any(|ext| lower.ends_with(ext));

                let ef_stream = dict
                    .get_deref(b"EF", doc)
                    .and_then(Object::as_dict)
                    .ok()
                    .and_then(|ef_dict| {
                        ef_dict
                            .get_deref(b"UF", doc)
                            .or_else(|_| ef_dict.get_deref(b"F", doc))
                            .and_then(Object::as_stream)
                            .ok()
                            .or_else(|| {
                                ef_dict.iter().find_map(|(_, v)| {
                                    doc.dereference(v)
                                        .ok()
                                        .and_then(|(_, o)| o.as_stream().ok())
                                })
                            })
                    });
                let mime_is_xml = ef_stream.is_some_and(|s| {
                    s.dict
                        .get_deref(b"Subtype", doc)
                        .and_then(Object::as_name)
                        .ok()
                        .is_some_and(|m| {
                            let m_lower = String::from_utf8_lossy(m).to_ascii_lowercase();
                            m_lower == "application/xml"
                                || m_lower == "text/xml"
                                || m_lower.ends_with("+xml")
                                || m_lower == "application#2fxml"
                                || m_lower == "text#2fxml"
                        })
                });

                let sev = if dangerous_ext {
                    PdfAuditSeverity::Critical
                } else if lower.ends_with(".xml") || mime_is_xml {
                    PdfAuditSeverity::Low
                } else {
                    PdfAuditSeverity::Medium
                };
                push_finding(
                    &mut findings,
                    PdfSecurityFinding {
                        code: PdfFindingCode::PdfEmbeddedFile,
                        severity: sev,
                        message: if dangerous_ext {
                            format!(
                                "Dangerous executable/script embedded file '{fname}' detected in PDF."
                            )
                        } else {
                            format!("Embedded file '{fname}' detected in PDF.")
                        },
                        location: Some(format!("{}:/EF", loc())),
                        snippet: Some(fname.chars().take(120).collect()),
                    },
                );

                if xml_payloads.len() < 32
                    && let Some(stream) = ef_stream
                {
                    let remaining = MAX_TOTAL_XML_PAYLOAD_BYTES.saturating_sub(total_xml_bytes);
                    let limit = MAX_PDF_STREAM_BYTES.min(remaining);
                    if limit > 0
                        && let Ok(raw_bytes) = stream.decompressed_content_with_limit(limit)
                        && (lower.ends_with(".xml") || mime_is_xml || looks_like_xml(&raw_bytes))
                    {
                        total_xml_bytes = total_xml_bytes.saturating_add(raw_bytes.len());
                        xml_payloads.push(PdfXmlPayload {
                            kind: PdfXmlPayloadKind::EmbeddedFile,
                            location_prefix: format!("embedded:{fname}"),
                            bytes: raw_bytes,
                        });
                    }
                }
            }

            // XMP /Metadata stream reference (ISO 32000-1 §14.3.2)
            if let Ok(meta_obj) = dict.get(b"Metadata")
                && xmp_streams_scanned < 64
            {
                match meta_obj {
                    Object::Reference(meta_id) => {
                        if seen_metadata_ids.insert(*meta_id)
                            && let Ok(Object::Stream(stream)) = doc.get_object(*meta_id)
                        {
                            xmp_streams_scanned += 1;
                            let meta_loc = format!("obj {} {} R:/Metadata", meta_id.0, meta_id.1);
                            inspect_metadata_stream(
                                stream,
                                &meta_loc,
                                is_encrypted,
                                &mut xmp_hits,
                                &mut findings,
                                &mut xml_payloads,
                                &mut total_xml_bytes,
                            );
                        }
                    }
                    Object::Stream(stream) => {
                        xmp_streams_scanned += 1;
                        let meta_loc = format!("{}:/Metadata", loc());
                        inspect_metadata_stream(
                            stream,
                            &meta_loc,
                            is_encrypted,
                            &mut xmp_hits,
                            &mut findings,
                            &mut xml_payloads,
                            &mut total_xml_bytes,
                        );
                    }
                    _ => {}
                }
            }
        }

        // Also catch orphaned /Type /Metadata stream objects not referenced by a /Metadata key
        if xmp_streams_scanned < 64
            && let Object::Stream(stream) = obj
            && stream
                .dict
                .get_deref(b"Type", doc)
                .and_then(Object::as_name)
                .ok()
                == Some(b"Metadata")
            && seen_metadata_ids.insert(obj_id)
        {
            xmp_streams_scanned += 1;
            let meta_loc = format!("{}:/Metadata", loc());
            inspect_metadata_stream(
                stream,
                &meta_loc,
                is_encrypted,
                &mut xmp_hits,
                &mut findings,
                &mut xml_payloads,
                &mut total_xml_bytes,
            );
        }
    }

    // Shadow Attack check: structurally diff any incremental update appended after a signature ByteRange.
    for sig_end in sig_byte_range_ends {
        if classify_post_signature_update(bytes, doc, sig_end) == PostUpdateKind::ContentModified {
            push_finding(
                &mut findings,
                PdfSecurityFinding {
                    code: PdfFindingCode::PdfShadowUpdateRisk,
                    severity: PdfAuditSeverity::High,
                    message: format!(
                        "Incremental PDF update appended after signed byte offset {sig_end} modifies document content or actions (potential PDF Shadow Attack)."
                    ),
                    location: Some(format!("offset:{sig_end}..{}", bytes.len())),
                    snippet: None,
                },
            );
            break;
        }
    }

    finalize_report(bytes.len(), limit_exceeded, findings, xml_payloads)
}

fn collect_xfa_payloads(
    doc: &Document,
    obj: &Object,
    out: &mut Vec<PdfXmlPayload>,
    total_xml_bytes: &mut usize,
) {
    let mut streams = Vec::new();
    match obj {
        Object::Stream(s) => streams.push(s),
        Object::Array(arr) => {
            for item in arr {
                let resolved = match item {
                    Object::Reference(id) => doc.get_object(*id).ok(),
                    other => Some(other),
                };
                if let Some(Object::Stream(s)) = resolved {
                    streams.push(s);
                }
            }
        }
        _ => {}
    }
    for s in streams.into_iter().take(16) {
        if out.len() >= 32 {
            break;
        }
        let remaining = MAX_TOTAL_XML_PAYLOAD_BYTES.saturating_sub(*total_xml_bytes);
        let limit = (2 * 1024 * 1024).min(remaining);
        if limit == 0 {
            break;
        }
        if let Ok(raw) = s.decompressed_content_with_limit(limit) {
            *total_xml_bytes = total_xml_bytes.saturating_add(raw.len());
            out.push(PdfXmlPayload {
                kind: PdfXmlPayloadKind::Xfa,
                location_prefix: "pdf:/XFA".into(),
                bytes: raw,
            });
        }
    }
}

fn inspect_metadata_stream(
    stream: &lopdf::Stream,
    meta_loc: &str,
    is_encrypted: bool,
    xmp_hits: &mut usize,
    findings: &mut Vec<PdfSecurityFinding>,
    xml_payloads: &mut Vec<PdfXmlPayload>,
    total_xml_bytes: &mut usize,
) {
    const MAX_XMP_STREAM_BYTES: usize = 2 * 1024 * 1024;
    let raw_bytes = match stream.decompressed_content_with_limit(MAX_XMP_STREAM_BYTES) {
        Ok(bytes) => bytes,
        Err(_) => {
            if !is_encrypted {
                *xmp_hits += 1;
                if *xmp_hits <= 8 && findings.len() < MAX_FINDINGS {
                    findings.push(PdfSecurityFinding {
                        code: PdfFindingCode::PdfUnsafeXmpMetadata,
                        severity: PdfAuditSeverity::High,
                        message: "PDF /Metadata XMP stream failed bounded decompression (potential decompression bomb or malformed stream).".into(),
                        location: Some(meta_loc.to_owned()),
                        snippet: None,
                    });
                }
            }
            return;
        }
    };

    if let Some(reason) = detect_unsafe_xmp_construct(&raw_bytes) {
        *xmp_hits += 1;
        if *xmp_hits <= 8 && findings.len() < MAX_FINDINGS {
            findings.push(PdfSecurityFinding {
                code: PdfFindingCode::PdfUnsafeXmpMetadata,
                severity: PdfAuditSeverity::High,
                message: format!("Unsafe XML construct in PDF /Metadata stream: {reason}."),
                location: Some(meta_loc.to_owned()),
                snippet: None,
            });
        }
    }

    if !raw_bytes.is_empty() && xml_payloads.len() < 32 {
        let remaining = MAX_TOTAL_XML_PAYLOAD_BYTES.saturating_sub(*total_xml_bytes);
        if raw_bytes.len() <= remaining {
            *total_xml_bytes = total_xml_bytes.saturating_add(raw_bytes.len());
            xml_payloads.push(PdfXmlPayload {
                kind: PdfXmlPayloadKind::XmpMetadata,
                location_prefix: format!("pdf:{meta_loc}"),
                bytes: raw_bytes,
            });
        }
    }
}

pub(super) fn collect_nested_dicts<'a>(
    obj: &'a Object,
    depth: usize,
    out: &mut Vec<(&'a lopdf::Dictionary, bool)>,
    truncated: &mut bool,
) {
    if depth > MAX_NESTED_DEPTH || out.len() >= MAX_NESTED_DICTS_PER_OBJ {
        if matches!(
            obj,
            Object::Dictionary(_) | Object::Stream(_) | Object::Array(_)
        ) {
            *truncated = true;
        }
        return;
    }
    match obj {
        Object::Dictionary(d) => {
            out.push((d, false));
            for (_, val) in d.iter() {
                collect_nested_dicts(val, depth + 1, out, truncated);
            }
        }
        Object::Stream(s) => {
            out.push((&s.dict, true));
            for (_, val) in s.dict.iter() {
                collect_nested_dicts(val, depth + 1, out, truncated);
            }
        }
        Object::Array(arr) => {
            for item in arr.iter().take(MAX_ARRAY_SCAN_ITEMS) {
                collect_nested_dicts(item, depth + 1, out, truncated);
            }
            if arr.len() > MAX_ARRAY_SCAN_ITEMS
                && arr[MAX_ARRAY_SCAN_ITEMS..].iter().any(|item| {
                    matches!(
                        item,
                        Object::Dictionary(_) | Object::Stream(_) | Object::Array(_)
                    )
                })
            {
                *truncated = true;
            }
        }
        _ => {}
    }
}

fn finalize_report(
    input_bytes: usize,
    blocked_by_strict_parser: bool,
    findings: Vec<PdfSecurityFinding>,
    xml_payloads: Vec<PdfXmlPayload>,
) -> PdfSecurityAuditReport {
    let safe = !blocked_by_strict_parser
        && !findings.iter().any(|f| {
            matches!(
                f.severity,
                PdfAuditSeverity::Critical | PdfAuditSeverity::High
            )
        });
    PdfSecurityAuditReport {
        safe,
        blocked_by_strict_parser,
        input_bytes,
        findings,
        xml_payloads,
    }
}
