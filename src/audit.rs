// SPDX-License-Identifier: MIT OR Apache-2.0

//! Static security auditing for untrusted PDF documents.
//!
//! Detects embedded JavaScript (`/JavaScript`, `/JS`), automatic/active actions
//! (`/OpenAction`, `/AA`, `/Launch`, `/SubmitForm`, `/ImportData`, `/GoToR`, `/GoToE`,
//! `/RichMedia`), dynamic `/XFA` forms, external stream file specifications (`/F`,
//! `/FFilter`, `/FDecodeParms`), external `/URI` links, embedded file attachments,
//! encryption dictionaries, and suspicious post-signature incremental updates (PDF Shadow Attacks).

use std::collections::BTreeSet;

use lopdf::{Dictionary, Document, Object, ObjectId};
use serde::{Deserialize, Serialize};

use crate::util::{
    DEFAULT_MAX_PDF_BYTES, DEFAULT_MAX_PDF_STREAM_BYTES, MAX_PDF_NESTED_ARRAY_ITEMS,
    MAX_PDF_NESTED_DICT_ENTRIES, MAX_PDF_NESTING_DEPTH, MAX_PDF_OBJECTS,
    decode_pdf_text_string_lossy, detect_unsafe_xmp_construct, hex_nibble, is_pdf_whitespace,
    load_pdf_mem_bounded, looks_like_xml, read_f64_array,
};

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

/// Classification of raw incremental PDF bytes appended after a signature's ByteRange end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PostUpdateKind {
    /// Only whitespace or zero padding follows the signature.
    Empty,
    /// Trailing bytes appear to contain only LTV/DSS, DocTimeStamp, or signature structures.
    LtvOnly,
    /// Trailing bytes touch page content, geometry, resources, actions, or other non-LTV objects.
    ContentModified,
}

/// Structurally diff a signed PDF prefix (`&full_pdf[..sig_end]`) against the full parsed
/// document `full_doc` to detect PDF Shadow Attacks (including objects packed inside `/ObjStm`
/// or disguised with `#XX` name escapes).
///
/// Returns [`PostUpdateKind::LtvOnly`] ONLY when every newly added or modified indirect object
/// belongs strictly to an allowed PAdES-LT / PAdES-LTA update (`/DSS`, `/VRI`, `/Certs`, `/CRLs`,
/// `/OCSPs`, append-only `/AcroForm` `/Fields` referencing a zero-area/invisible `/DocTimeStamp`
/// or `/Sig` field and dictionary, and clean XRef/trailer metadata). Any failure to parse or any
/// modification to pages, content streams, resources, annotations, `/OCProperties`, actions,
/// scripts, or unknown objects fails closed to [`PostUpdateKind::ContentModified`].
struct LtvDiffContext<'a> {
    prefix_doc: &'a Document,
    full_doc: &'a Document,
    added_ids: BTreeSet<ObjectId>,
    modified_ids: BTreeSet<ObjectId>,
    allowed_ids: BTreeSet<ObjectId>,
}

impl<'a> LtvDiffContext<'a> {
    fn new(prefix_doc: &'a Document, full_doc: &'a Document) -> Self {
        let mut added_ids = BTreeSet::new();
        let mut modified_ids = BTreeSet::new();
        for (&id, new_obj) in &full_doc.objects {
            match prefix_doc.objects.get(&id) {
                None => {
                    added_ids.insert(id);
                }
                Some(old_obj) if old_obj != new_obj => {
                    modified_ids.insert(id);
                }
                Some(_) => {}
            }
        }
        Self {
            prefix_doc,
            full_doc,
            added_ids,
            modified_ids,
            allowed_ids: BTreeSet::new(),
        }
    }

    /// Validate that an indirect object referenced by `new_val` was not hijacked from an unrelated
    /// pre-signature object, and allowlist its `ObjectId`.
    fn allow_indirect_ref(
        &mut self,
        old_parent: Option<&Dictionary>,
        key: &[u8],
        new_val: &Object,
    ) -> bool {
        if let Ok(id) = new_val.as_reference() {
            let old_ref = old_parent
                .and_then(|d| d.get(key).ok())
                .and_then(|o| o.as_reference().ok());
            if self.modified_ids.contains(&id) && old_ref != Some(id) {
                return false;
            }
            self.allowed_ids.insert(id);
        }
        true
    }

    fn validate_stream_array(
        &mut self,
        old_parent: Option<&Dictionary>,
        new_parent: &Dictionary,
        key: &[u8],
    ) -> bool {
        let Ok(new_val) = new_parent.get(key) else {
            return old_parent.is_none_or(|d| !d.has(key));
        };
        if !self.allow_indirect_ref(old_parent, key, new_val) {
            return false;
        }
        let Ok(new_arr) = new_parent
            .get_deref(key, self.full_doc)
            .and_then(Object::as_array)
        else {
            return false;
        };
        if let Some(old_arr) = old_parent.and_then(|d| {
            d.get_deref(key, self.prefix_doc)
                .and_then(Object::as_array)
                .ok()
        }) && (new_arr.len() < old_arr.len() || new_arr[..old_arr.len()] != old_arr[..])
        {
            return false;
        }
        for item in new_arr {
            let Ok(stream_id) = item.as_reference() else {
                return false;
            };
            if self.modified_ids.contains(&stream_id)
                || !is_plain_ltv_data_stream(self.full_doc, stream_id)
            {
                return false;
            }
            if self.added_ids.contains(&stream_id) {
                self.allowed_ids.insert(stream_id);
            }
        }
        true
    }

    fn validate_dss_dict(&mut self, old_dss: Option<&Dictionary>, new_dss: &Dictionary) -> bool {
        for (k, v) in new_dss.iter() {
            match k.as_slice() {
                b"Type" => {
                    if v.as_name().ok() != Some(b"DSS") {
                        return false;
                    }
                }
                b"Certs" | b"CRLs" | b"OCSPs" | b"VRI" => {}
                _ => return false,
            }
        }
        for key in [b"Certs".as_slice(), b"CRLs".as_slice(), b"OCSPs".as_slice()] {
            if !self.validate_stream_array(old_dss, new_dss, key) {
                return false;
            }
        }
        if let Ok(vri_val) = new_dss.get(b"VRI") {
            if !self.allow_indirect_ref(old_dss, b"VRI", vri_val) {
                return false;
            }
            let Ok(new_vri) = new_dss
                .get_deref(b"VRI", self.full_doc)
                .and_then(Object::as_dict)
            else {
                return false;
            };
            let old_vri = old_dss.and_then(|d| {
                d.get_deref(b"VRI", self.prefix_doc)
                    .and_then(Object::as_dict)
                    .ok()
            });
            for (entry_key, entry_val) in new_vri.iter() {
                if !self.allow_indirect_ref(old_vri, entry_key, entry_val) {
                    return false;
                }
                let Ok(entry_dict) = new_vri
                    .get_deref(entry_key, self.full_doc)
                    .and_then(Object::as_dict)
                else {
                    return false;
                };
                let old_entry = old_vri.and_then(|d| {
                    d.get_deref(entry_key, self.prefix_doc)
                        .and_then(Object::as_dict)
                        .ok()
                });
                for (ek, ev) in entry_dict.iter() {
                    match ek.as_slice() {
                        b"Type" => {
                            if ev.as_name().ok() != Some(b"VRI") {
                                return false;
                            }
                        }
                        b"Cert" | b"CRL" | b"OCSP" => {}
                        b"TU" => {
                            if ev.as_str().is_err() {
                                return false;
                            }
                        }
                        b"TS" => {
                            let Ok(ts_stream_id) = ev.as_reference() else {
                                return false;
                            };
                            if self.modified_ids.contains(&ts_stream_id)
                                || !is_plain_ltv_data_stream(self.full_doc, ts_stream_id)
                            {
                                return false;
                            }
                            if self.added_ids.contains(&ts_stream_id) {
                                self.allowed_ids.insert(ts_stream_id);
                            }
                        }
                        _ => return false,
                    }
                }
                for sub_key in [b"Cert".as_slice(), b"CRL".as_slice(), b"OCSP".as_slice()] {
                    if !self.validate_stream_array(old_entry, entry_dict, sub_key) {
                        return false;
                    }
                }
            }
        }
        true
    }

    fn validate_acroform(&mut self, old_acro: Option<&Dictionary>, new_acro: &Dictionary) -> bool {
        if let Some(old) = old_acro
            && !dicts_equal_except(old, new_acro, &[b"Fields", b"SigFlags"])
        {
            return false;
        }
        if old_acro.is_none()
            && new_acro
                .iter()
                .any(|(k, _)| !matches!(k.as_slice(), b"Fields" | b"SigFlags"))
        {
            return false;
        }
        if let Ok(sig_flags) = new_acro.get(b"SigFlags")
            && sig_flags.as_i64().is_err()
        {
            return false;
        }

        let Ok(new_fields_val) = new_acro.get(b"Fields") else {
            return false;
        };
        if !self.allow_indirect_ref(old_acro, b"Fields", new_fields_val) {
            return false;
        }
        let Ok(new_fields) = new_acro
            .get_deref(b"Fields", self.full_doc)
            .and_then(Object::as_array)
        else {
            return false;
        };
        let old_fields: &[Object] = old_acro
            .and_then(|d| {
                d.get_deref(b"Fields", self.prefix_doc)
                    .and_then(Object::as_array)
                    .ok()
            })
            .map_or(&[], Vec::as_slice);
        if new_fields.len() < old_fields.len() || new_fields[..old_fields.len()] != old_fields[..] {
            return false;
        }

        for added_field in &new_fields[old_fields.len()..] {
            let Ok(field_id) = added_field.as_reference() else {
                return false;
            };
            if !self.added_ids.contains(&field_id) {
                return false;
            }
            let Ok(field_dict) = self.full_doc.get_dictionary(field_id) else {
                return false;
            };
            if !self.validate_sig_field(field_dict) {
                return false;
            }
            self.allowed_ids.insert(field_id);
        }
        true
    }

    fn validate_sig_field(&mut self, field_dict: &Dictionary) -> bool {
        if field_dict
            .get_deref(b"FT", self.full_doc)
            .and_then(Object::as_name)
            .ok()
            != Some(b"Sig")
        {
            return false;
        }
        let mut has_rect = false;
        let mut zero_area_rect = false;
        let mut hidden_flag = false;
        for (k, v) in field_dict.iter() {
            match k.as_slice() {
                b"FT" | b"T" | b"V" | b"Ff" | b"TU" | b"TM" | b"P" => {}
                b"Type" => {
                    if v.as_name().ok() != Some(b"Annot") {
                        return false;
                    }
                }
                b"Subtype" => {
                    if v.as_name().ok() != Some(b"Widget") {
                        return false;
                    }
                }
                b"F" | b"Flags" => {
                    let Ok(flags) = v.as_i64() else {
                        return false;
                    };
                    // PDF annotation flags: Hidden (bit 2) or NoView (bit 32)
                    if (flags & 0x22) != 0 {
                        hidden_flag = true;
                    }
                }
                b"Rect" => {
                    has_rect = true;
                    let Some(c) = read_f64_array::<4>(self.full_doc, field_dict, b"Rect") else {
                        return false;
                    };
                    if (c[2] - c[0]).abs() <= f64::EPSILON || (c[3] - c[1]).abs() <= f64::EPSILON {
                        zero_area_rect = true;
                    }
                }
                // Disallow /AP, /AA, /A, /JavaScript, /JS, /Kids, /MK, /DA, /DR, etc.
                _ => return false,
            }
        }
        if has_rect && !zero_area_rect && !hidden_flag {
            return false;
        }

        let Ok(sig_id) = field_dict.get(b"V").and_then(Object::as_reference) else {
            return false;
        };
        if !self.added_ids.contains(&sig_id) {
            return false;
        }
        let Ok(sig_dict) = self.full_doc.get_dictionary(sig_id) else {
            return false;
        };
        if !validate_ltv_sig_dict(self.full_doc, sig_dict) {
            return false;
        }
        self.allowed_ids.insert(sig_id);
        true
    }
}

fn dicts_equal_except(old: &Dictionary, new: &Dictionary, allowed_keys: &[&[u8]]) -> bool {
    let is_allowed = |k: &[u8]| allowed_keys.contains(&k);
    old.iter()
        .all(|(k, v)| is_allowed(k.as_slice()) || new.get(k).ok() == Some(v))
        && new
            .iter()
            .all(|(k, v)| is_allowed(k.as_slice()) || old.get(k).ok() == Some(v))
}

pub(crate) fn classify_post_signature_update(
    full_pdf: &[u8],
    full_doc: &Document,
    sig_end: usize,
) -> PostUpdateKind {
    let Some(tail) = full_pdf.get(sig_end..) else {
        return PostUpdateKind::ContentModified;
    };
    if tail.iter().all(|&b| is_pdf_whitespace(b)) {
        return PostUpdateKind::Empty;
    }
    if full_doc.objects.len() > MAX_PDF_OBJECTS {
        return PostUpdateKind::ContentModified;
    }

    let Ok(prefix_doc) = load_pdf_mem_bounded(&full_pdf[..sig_end], None, MAX_PDF_STREAM_BYTES)
    else {
        return PostUpdateKind::ContentModified;
    };
    if prefix_doc.objects.len() > MAX_PDF_OBJECTS {
        return PostUpdateKind::ContentModified;
    }

    // Verify trailer invariants: /Root cannot be swapped, /Info and /Encrypt cannot change.
    let Ok(prefix_root_id) = prefix_doc
        .trailer
        .get(b"Root")
        .and_then(Object::as_reference)
    else {
        return PostUpdateKind::ContentModified;
    };
    let Ok(full_root_id) = full_doc.trailer.get(b"Root").and_then(Object::as_reference) else {
        return PostUpdateKind::ContentModified;
    };
    if prefix_root_id != full_root_id {
        return PostUpdateKind::ContentModified;
    }
    if prefix_doc.trailer.get(b"Info").ok() != full_doc.trailer.get(b"Info").ok()
        || prefix_doc.trailer.get(b"Encrypt").ok() != full_doc.trailer.get(b"Encrypt").ok()
    {
        return PostUpdateKind::ContentModified;
    }
    for (k, v) in full_doc.trailer.iter() {
        let is_xref_meta = matches!(
            k.as_slice(),
            b"Size"
                | b"Prev"
                | b"XRefStm"
                | b"ID"
                | b"Root"
                | b"Info"
                | b"Encrypt"
                | b"W"
                | b"Index"
                | b"Length"
                | b"Filter"
                | b"DecodeParms"
                | b"Type"
        );
        if !is_xref_meta && prefix_doc.trailer.get(k).ok() != Some(v) {
            return PostUpdateKind::ContentModified;
        }
    }

    // Reject if any pre-signature object was deleted.
    if prefix_doc
        .objects
        .keys()
        .any(|id| !full_doc.objects.contains_key(id))
    {
        return PostUpdateKind::ContentModified;
    }

    let mut ctx = LtvDiffContext::new(&prefix_doc, full_doc);

    // Non-whitespace trailing bytes that produced no recognized object diff fail closed.
    if ctx.added_ids.is_empty() && ctx.modified_ids.is_empty() {
        return PostUpdateKind::ContentModified;
    }

    let Ok(old_cat) = prefix_doc.get_dictionary(prefix_root_id) else {
        return PostUpdateKind::ContentModified;
    };
    let Ok(new_cat) = full_doc.get_dictionary(full_root_id) else {
        return PostUpdateKind::ContentModified;
    };

    // 1. Catalog changes must be strictly limited to /DSS, /AcroForm, and standard /Extensions.
    if ctx.modified_ids.contains(&full_root_id) {
        if !dicts_equal_except(old_cat, new_cat, &[b"DSS", b"AcroForm", b"Extensions"]) {
            return PostUpdateKind::ContentModified;
        }
        if new_cat.get(b"Extensions").ok() != old_cat.get(b"Extensions").ok() {
            let Ok(ext_obj) = new_cat.get(b"Extensions") else {
                return PostUpdateKind::ContentModified;
            };
            if !ctx.allow_indirect_ref(Some(old_cat), b"Extensions", ext_obj) {
                return PostUpdateKind::ContentModified;
            }
            let Ok(ext_dict) = new_cat
                .get_deref(b"Extensions", full_doc)
                .and_then(Object::as_dict)
            else {
                return PostUpdateKind::ContentModified;
            };
            if !validate_ltv_extensions_dict(ext_dict) {
                return PostUpdateKind::ContentModified;
            }
        }
        ctx.allowed_ids.insert(full_root_id);
    }

    // 1b. Allow updating /ModDate (and only /ModDate, as a plain string) on the existing /Info dict.
    if let (Ok(old_info_id), Ok(new_info_id)) = (
        prefix_doc
            .trailer
            .get(b"Info")
            .and_then(Object::as_reference),
        full_doc.trailer.get(b"Info").and_then(Object::as_reference),
    ) && old_info_id == new_info_id
        && ctx.modified_ids.contains(&new_info_id)
    {
        let (Ok(old_info), Ok(new_info)) = (
            prefix_doc.get_dictionary(old_info_id),
            full_doc.get_dictionary(new_info_id),
        ) else {
            return PostUpdateKind::ContentModified;
        };
        if !validate_ltv_info_moddate_only(old_info, new_info) {
            return PostUpdateKind::ContentModified;
        }
        ctx.allowed_ids.insert(new_info_id);
    }

    // 2. Validate /DSS subtree if added or modified.
    let new_dss_ref = new_cat.get(b"DSS").ok().and_then(|o| o.as_reference().ok());
    let dss_changed = new_cat.get(b"DSS").ok() != old_cat.get(b"DSS").ok()
        || new_dss_ref
            .is_some_and(|id| ctx.modified_ids.contains(&id) || ctx.added_ids.contains(&id));
    if dss_changed {
        if let Ok(dss_val) = new_cat.get(b"DSS")
            && !ctx.allow_indirect_ref(Some(old_cat), b"DSS", dss_val)
        {
            return PostUpdateKind::ContentModified;
        }
        let Ok(new_dss) = new_cat
            .get_deref(b"DSS", full_doc)
            .and_then(Object::as_dict)
        else {
            return PostUpdateKind::ContentModified;
        };
        let old_dss = old_cat
            .get_deref(b"DSS", &prefix_doc)
            .and_then(Object::as_dict)
            .ok();
        if !ctx.validate_dss_dict(old_dss, new_dss) {
            return PostUpdateKind::ContentModified;
        }
    }

    // 3. Validate /AcroForm subtree if added or modified.
    let new_acro_ref = new_cat
        .get(b"AcroForm")
        .ok()
        .and_then(|o| o.as_reference().ok());
    let acro_changed = new_cat.get(b"AcroForm").ok() != old_cat.get(b"AcroForm").ok()
        || new_acro_ref
            .is_some_and(|id| ctx.modified_ids.contains(&id) || ctx.added_ids.contains(&id));
    if acro_changed {
        if let Ok(acro_val) = new_cat.get(b"AcroForm")
            && !ctx.allow_indirect_ref(Some(old_cat), b"AcroForm", acro_val)
        {
            return PostUpdateKind::ContentModified;
        }
        let Ok(new_acro) = new_cat
            .get_deref(b"AcroForm", full_doc)
            .and_then(Object::as_dict)
        else {
            return PostUpdateKind::ContentModified;
        };
        let old_acro = old_cat
            .get_deref(b"AcroForm", &prefix_doc)
            .and_then(Object::as_dict)
            .ok();
        if !ctx.validate_acroform(old_acro, new_acro) {
            return PostUpdateKind::ContentModified;
        }
    }

    // 4. Allow newly added pure /XRef streams (matching /Root) if present in doc.objects.
    for &id in &ctx.added_ids {
        if ctx.allowed_ids.contains(&id) {
            continue;
        }
        if let Ok(Object::Stream(s)) = full_doc.get_object(id)
            && s.dict
                .get(b"Type")
                .and_then(Object::as_name)
                .is_ok_and(|t| t == b"XRef")
            && s.dict.get(b"Root").and_then(Object::as_reference).ok() == Some(full_root_id)
            && s.dict.iter().all(|(k, _)| {
                matches!(
                    k.as_slice(),
                    b"Type"
                        | b"Size"
                        | b"Prev"
                        | b"Root"
                        | b"Info"
                        | b"ID"
                        | b"W"
                        | b"Index"
                        | b"Length"
                        | b"Filter"
                        | b"DecodeParms"
                        | b"Encrypt"
                        | b"XRefStm"
                )
            })
        {
            ctx.allowed_ids.insert(id);
        }
    }

    // 5. Every modified or newly added object must be explicitly allowlisted.
    if ctx
        .modified_ids
        .iter()
        .any(|id| !ctx.allowed_ids.contains(id))
        || ctx.added_ids.iter().any(|id| !ctx.allowed_ids.contains(id))
    {
        return PostUpdateKind::ContentModified;
    }

    PostUpdateKind::LtvOnly
}

fn is_plain_ltv_data_stream(doc: &Document, id: ObjectId) -> bool {
    let Ok(Object::Stream(s)) = doc.get_object(id) else {
        return false;
    };
    s.dict
        .iter()
        .all(|(k, _)| matches!(k.as_slice(), b"Length" | b"Filter" | b"DecodeParms" | b"DL"))
}

fn validate_ltv_extensions_dict(ext_dict: &Dictionary) -> bool {
    if ext_dict.is_empty() || ext_dict.len() > 16 {
        return false;
    }
    for (k, v) in ext_dict.iter() {
        if k.as_slice() == b"Type" {
            if v.as_name().ok() != Some(b"Extensions") {
                return false;
            }
            continue;
        }
        let Ok(entry) = v.as_dict() else {
            return false;
        };
        let mut has_base = false;
        let mut has_level = false;
        for (ek, ev) in entry.iter() {
            match ek.as_slice() {
                b"Type" => {
                    if ev.as_name().ok() != Some(b"DeveloperExtensions") {
                        return false;
                    }
                }
                b"BaseVersion" => {
                    if ev.as_name().is_err() {
                        return false;
                    }
                    has_base = true;
                }
                b"ExtensionLevel" => {
                    if ev.as_i64().is_err() {
                        return false;
                    }
                    has_level = true;
                }
                _ => return false,
            }
        }
        if !has_base || !has_level {
            return false;
        }
    }
    true
}

fn validate_ltv_info_moddate_only(old_info: &Dictionary, new_info: &Dictionary) -> bool {
    if !dicts_equal_except(old_info, new_info, &[b"ModDate"]) {
        return false;
    }
    new_info
        .get(b"ModDate")
        .ok()
        .is_none_or(|v| matches!(v, Object::String(_, _)))
}

fn validate_ltv_sig_dict(full_doc: &Document, sig_dict: &Dictionary) -> bool {
    let sig_type = sig_dict
        .get_deref(b"Type", full_doc)
        .and_then(Object::as_name)
        .ok();
    if !matches!(sig_type, Some(b"DocTimeStamp" | b"Sig")) {
        return false;
    }
    let sub_filter = sig_dict
        .get_deref(b"SubFilter", full_doc)
        .and_then(Object::as_name)
        .ok();
    if !matches!(
        sub_filter,
        Some(
            b"ETSI.RFC3161" | b"ETSI.CAdES.detached" | b"adbe.pkcs7.detached" | b"adbe.pkcs7.sha1"
        )
    ) {
        return false;
    }
    if !sig_dict.has(b"ByteRange") || !sig_dict.has(b"Contents") {
        return false;
    }
    for (k, _) in sig_dict.iter() {
        if !matches!(
            k.as_slice(),
            b"Type"
                | b"Filter"
                | b"SubFilter"
                | b"ByteRange"
                | b"Contents"
                | b"Name"
                | b"M"
                | b"Location"
                | b"Reason"
                | b"ContactInfo"
                | b"Reference"
                | b"Prop_Build"
                | b"Cert"
                | b"Changes"
                | b"V"
                | b"R"
        ) {
            return false;
        }
    }
    let mut nested = vec![(sig_dict, false)];
    let mut truncated = false;
    for (_, val) in sig_dict.iter() {
        collect_nested_dicts(val, 1, &mut nested, &mut truncated);
    }
    if truncated {
        return false;
    }
    for (d, is_stream) in nested {
        if is_stream && (d.has(b"F") || d.has(b"FFilter") || d.has(b"FDecodeParms")) {
            return false;
        }
        for forbidden in [
            b"JavaScript".as_slice(),
            b"JS".as_slice(),
            b"OpenAction".as_slice(),
            b"AA".as_slice(),
            b"Launch".as_slice(),
            b"URI".as_slice(),
            b"XFA".as_slice(),
            b"RichMedia".as_slice(),
            b"SubmitForm".as_slice(),
            b"ImportData".as_slice(),
        ] {
            if d.has(forbidden) {
                return false;
            }
        }
    }
    true
}

/// Classify raw PDF incremental update bytes appended after a signature's ByteRange end.
///
/// Safe PAdES-LT / PAdES-LTA updates only add `/DSS`, `/VRI`, `/Certs`, `/CRLs`, `/OCSPs`,
/// `/DocTimeStamp`, `/Sig` fields, and cross-reference/trailer structures. Updates touching
/// `/Page`, `/Pages`, `/Contents`, `/Resources`, `/XObject`, `/Font`, `/ObjStm`, `/OCProperties`,
/// `/JavaScript`, `/OpenAction`, `/AA`, `/Launch`, or `/Annots` are flagged as content-modifying.
pub fn classify_post_signature_bytes(tail: &[u8]) -> PostUpdateKind {
    if tail
        .iter()
        .all(|b| matches!(b, 0 | b'\t' | b'\n' | b'\x0c' | b'\r' | b' '))
    {
        return PostUpdateKind::Empty;
    }
    let raw_text = String::from_utf8_lossy(tail);
    let text = decode_pdf_name_escapes(&raw_text);
    let forbidden_tokens = [
        "/JavaScript",
        "/JS",
        "/OpenAction",
        "/AA",
        "/Launch",
        "/URI",
        "/XFA",
        "/RichMedia",
        "/SubmitForm",
        "/ImportData",
        "/GoToR",
        "/GoToE",
        "/Rendition",
        "/ObjStm",
        "/OCProperties",
        "/Annots",
        "/AP",
        "/EmbeddedFiles",
        "/EF",
        "/AF",
        "/Kids",
        "/MediaBox",
        "/CropBox",
        "/Resources",
        "/XObject",
        "/Font",
    ];
    if forbidden_tokens
        .iter()
        .any(|tok| contains_pdf_name_token(&text, tok))
        || contains_pdf_type_name(&text, "Pages")
        || contains_pdf_type_name(&text, "Page")
        || contains_non_hex_contents_entry(&text)
    {
        return PostUpdateKind::ContentModified;
    }

    let ltv_tokens = [
        "/DSS",
        "/VRI",
        "/Certs",
        "/CRLs",
        "/OCSPs",
        "/DocTimeStamp",
        "/ETSI.RFC3161",
        "/ETSI.CAdES.detached",
        "/adbe.pkcs7.detached",
    ];
    let has_ltv = ltv_tokens
        .iter()
        .any(|tok| contains_pdf_name_token(&text, tok));

    if has_ltv
        || contains_pdf_name_token(&text, "/ByteRange")
        || contains_pdf_name_token(&text, "/Sig")
    {
        PostUpdateKind::LtvOnly
    } else {
        PostUpdateKind::ContentModified
    }
}

fn contains_pdf_name_token(text: &str, token: &str) -> bool {
    let bytes = text.as_bytes();
    let mut pos = 0usize;
    while let Some(rel) = text[pos..].find(token) {
        let start = pos + rel;
        let end = start + token.len();
        let next = bytes.get(end).copied();
        if next.is_none_or(|b| is_pdf_whitespace(b) || is_pdf_delimiter(b)) {
            return true;
        }
        pos = end;
    }
    false
}

fn decode_pdf_name_escapes(text: &str) -> String {
    if !text.contains('#') {
        return text.to_owned();
    }
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'#'
            && i + 2 < bytes.len()
            && let (Some(hi), Some(lo)) = (hex_nibble(bytes[i + 1]), hex_nibble(bytes[i + 2]))
        {
            out.push((hi << 4) | lo);
            i += 3;
            continue;
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn is_pdf_delimiter(b: u8) -> bool {
    matches!(
        b,
        b'(' | b')' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' | b'/' | b'%'
    )
}

fn contains_pdf_type_name(text: &str, name: &str) -> bool {
    let bytes = text.as_bytes();
    let needle = b"/Type";
    let target = name.as_bytes();
    let mut pos = 0;
    while let Some(rel) = bytes[pos..].windows(needle.len()).position(|w| w == needle) {
        let mut cursor = pos + rel + needle.len();
        pos = cursor;
        if let Some(&b) = bytes.get(cursor)
            && !is_pdf_whitespace(b)
            && !is_pdf_delimiter(b)
        {
            continue;
        }
        while let Some(&b) = bytes.get(cursor)
            && is_pdf_whitespace(b)
        {
            cursor += 1;
        }
        if bytes.get(cursor) != Some(&b'/') {
            continue;
        }
        cursor += 1;
        if bytes.get(cursor..cursor + target.len()) != Some(target) {
            continue;
        }
        let after = cursor + target.len();
        if bytes
            .get(after)
            .is_none_or(|&b| is_pdf_whitespace(b) || is_pdf_delimiter(b))
        {
            return true;
        }
    }
    false
}

fn contains_non_hex_contents_entry(text: &str) -> bool {
    let bytes = text.as_bytes();
    let needle = b"/Contents";
    let mut pos = 0;
    while let Some(rel) = bytes[pos..].windows(needle.len()).position(|w| w == needle) {
        let mut cursor = pos + rel + needle.len();
        pos = cursor;
        if let Some(&b) = bytes.get(cursor)
            && !is_pdf_whitespace(b)
            && !is_pdf_delimiter(b)
        {
            continue;
        }
        while let Some(&b) = bytes.get(cursor)
            && is_pdf_whitespace(b)
        {
            cursor += 1;
        }
        if bytes.get(cursor) != Some(&b'<') {
            return true;
        }
    }
    false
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

fn collect_nested_dicts<'a>(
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
