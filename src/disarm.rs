// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust Content Disarm and Reconstruction (CDR) for untrusted PDF documents.
//!
//! Strips active PDF attack vectors (`/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`,
//! `/RichMedia`, `/XFA`, `/SubmitForm`, `/ImportData`, `/GoToR`, `/GoToE`, external stream
//! `/F` / `/FFilter` / `/FDecodeParms`, and in `Strict` mode external `/URI` actions and
//! `/EmbeddedFiles`), re-serializes the PDF via `lopdf`, and emits a cryptographically bound
//! [`PdfDisarmReport`] with before/after SHA-256 hashes.

use std::collections::{BTreeMap, BTreeSet};

use lopdf::{Document, LoadOptions, Object, ObjectId};
use serde::{Deserialize, Serialize};
use sorane_trust::sha256_hex;

use crate::{
    audit::{PdfSecurityAuditReport, audit_pdf_security, is_pdf_bytes},
    error::PdfError,
    util::{decode_pdf_text_string, detect_unsafe_xmp_construct},
};

const MAX_PDF_DISARM_BYTES: usize = 32 * 1024 * 1024;
const MAX_PDF_STREAM_BYTES: usize = 16 * 1024 * 1024;
const MAX_PDF_OBJECTS: usize = 65_536;
const MAX_DISARM_DEPTH: usize = 16;
const MAX_DISARM_CONTAINERS_PER_OBJ: usize = 256;
const MAX_DISARM_ARRAY_SCAN: usize = 4096;

/// Policy options controlling PDF Content Disarm and Reconstruction.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PdfDisarmOptions {
    /// When `true`, also strips external `/URI` actions and `/EmbeddedFiles` attachments.
    pub strict: bool,
}

impl PdfDisarmOptions {
    /// Standard viewing profile (preserves benign external URIs and embedded attachments while stripping active threats).
    pub fn standard() -> Self {
        Self { strict: false }
    }

    /// Strict zero-trust profile (strips all external `/URI` actions and `/EmbeddedFiles` attachments).
    pub fn strict() -> Self {
        Self { strict: true }
    }
}

/// Kind of transformation recorded during PDF CDR.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PdfDisarmActionKind {
    /// Active or disallowed construct was stripped.
    Stripped,
    /// Structure was cleanly rebuilt/normalized.
    Normalized,
}

/// Individual transformation entry recorded in [`PdfDisarmReport`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfDisarmAction {
    /// Action category.
    pub kind: PdfDisarmActionKind,
    /// Stable rule identifier (e.g. `"CDR-PDF-JS"`, `"CDR-PDF-ACTION"`).
    pub rule_id: String,
    /// Optional PDF object location.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub location: Option<String>,
    /// Human-readable description of the change.
    pub detail: String,
}

/// Cryptographic CDR manifest produced by [`disarm_pdf`].
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PdfDisarmReport {
    /// Engine version string.
    pub engine_version: String,
    /// Input PDF size in bytes.
    pub input_bytes: usize,
    /// Output PDF size in bytes.
    pub output_bytes: usize,
    /// Lowercase hex SHA-256 of the input PDF.
    pub input_sha256: String,
    /// Lowercase hex SHA-256 of the reconstructed PDF.
    pub output_sha256: String,
    /// Static security audit of the original input PDF.
    pub input_audit: PdfSecurityAuditReport,
    /// Static security audit of the reconstructed PDF.
    pub output_audit: PdfSecurityAuditReport,
    /// Whether the reconstructed PDF passed security audit with no high/critical findings.
    pub output_safe: bool,
    /// Whether any PDF signature field was detected in the input.
    pub signature_present: bool,
    /// Whether reconstructing the PDF invalidated an existing signature.
    pub signature_invalidated: bool,
    /// Ordered list of CDR actions performed.
    pub actions: Vec<PdfDisarmAction>,
    /// Total count of stripped items.
    pub stripped_count: usize,
    /// Number of rewritten documents (`0` or `1`).
    pub rewritten_count: usize,
}

/// Output of [`disarm_pdf`] containing sanitized PDF bytes and the cryptographic CDR manifest.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisarmedPdf {
    /// Reconstructed, disarmed PDF bytes.
    pub bytes: Vec<u8>,
    /// Cryptographic CDR manifest summarizing before/after digests and all stripped items.
    pub report: PdfDisarmReport,
}

/// Disarm active content in a PDF document according to `options` and rebuild clean PDF bytes.
pub fn disarm_pdf(bytes: &[u8], options: &PdfDisarmOptions) -> Result<DisarmedPdf, PdfError> {
    if bytes.len() > MAX_PDF_DISARM_BYTES {
        return Err(PdfError::SizeLimit(format!(
            "PDF input ({} bytes) exceeds CDR limit ({MAX_PDF_DISARM_BYTES} bytes)",
            bytes.len()
        )));
    }
    if !is_pdf_bytes(bytes) {
        return Err(PdfError::InvalidPdf(
            "input does not carry a valid %PDF- header".into(),
        ));
    }

    let input_sha256 = sha256_hex(bytes);
    let input_audit = audit_pdf_security(bytes);

    let load = |strict| {
        Document::load_mem_with_options(
            bytes,
            LoadOptions {
                strict,
                max_decompressed_size: Some(MAX_PDF_STREAM_BYTES),
                ..LoadOptions::default()
            },
        )
    };
    let mut doc = load(true)
        .or_else(|_| load(false))
        .map_err(|e| PdfError::InvalidPdf(format!("failed to parse PDF for CDR: {e}")))?;

    if doc.is_encrypted() {
        return Err(PdfError::Unsupported(
            "password-encrypted PDF cannot be disarmed without decrypting first".into(),
        ));
    }

    if doc.objects.len() > MAX_PDF_OBJECTS {
        return Err(PdfError::SizeLimit(format!(
            "PDF object count ({}) exceeds CDR limit ({MAX_PDF_OBJECTS})",
            doc.objects.len()
        )));
    }

    let indirect_names: BTreeMap<ObjectId, Vec<u8>> = doc
        .objects
        .iter()
        .filter_map(|(&id, obj)| obj.as_name().ok().map(|n| (id, n.to_vec())))
        .collect();
    let indirect_strings: BTreeMap<ObjectId, String> = doc
        .objects
        .iter()
        .filter_map(|(&id, obj)| {
            decode_pdf_text_string(obj)
                .or_else(|| {
                    obj.as_str()
                        .ok()
                        .map(|b| String::from_utf8_lossy(b).into_owned())
                })
                .map(|s| (id, s))
        })
        .collect();

    let unsafe_metadata_ids = collect_unsafe_metadata_ids(&doc, &indirect_names);
    let mut stripped_metadata_ids: BTreeSet<ObjectId> = BTreeSet::new();

    let strict = options.strict;
    let mut actions: Vec<PdfDisarmAction> = Vec::new();
    let mut stripped_count: usize = 0;
    let mut signature_present = false;

    let obj_ids: Vec<ObjectId> = doc.objects.keys().copied().collect();
    for id in obj_ids {
        let Some(obj) = doc.objects.get_mut(&id) else {
            continue;
        };
        let loc = format!("obj {} {} R", id.0, id.1);
        let mut containers_seen = 0usize;
        disarm_object_mut(
            obj,
            &loc,
            strict,
            0,
            &mut containers_seen,
            &indirect_names,
            &indirect_strings,
            &unsafe_metadata_ids,
            &mut stripped_metadata_ids,
            &mut actions,
            &mut stripped_count,
            &mut signature_present,
        )?;
    }

    for meta_id in &unsafe_metadata_ids {
        doc.objects.remove(meta_id);
        if !stripped_metadata_ids.contains(meta_id) {
            stripped_count += 1;
            actions.push(PdfDisarmAction {
                kind: PdfDisarmActionKind::Stripped,
                rule_id: "CDR-PDF-XMP".into(),
                location: Some(format!("obj {} {} R", meta_id.0, meta_id.1)),
                detail: "Stripped orphaned unsafe /Metadata XMP stream object".into(),
            });
        }
    }

    let mut out_bytes = Vec::with_capacity(bytes.len());
    doc.save_to(&mut out_bytes)
        .map_err(|e| PdfError::InvalidPdf(format!("failed to save disarmed PDF: {e}")))?;

    let output_sha256 = sha256_hex(&out_bytes);
    let output_audit = audit_pdf_security(&out_bytes);
    let output_safe = output_audit.safe;
    let rewritten_count = usize::from(output_sha256 != input_sha256);
    if rewritten_count > 0 && stripped_count == 0 {
        actions.push(PdfDisarmAction {
            kind: PdfDisarmActionKind::Normalized,
            rule_id: "CDR-PDF-REBUILD".into(),
            location: None,
            detail: "Rebuilt PDF structure and cross-reference table cleanly".into(),
        });
    }

    let report = PdfDisarmReport {
        engine_version: env!("CARGO_PKG_VERSION").to_owned(),
        input_bytes: bytes.len(),
        output_bytes: out_bytes.len(),
        input_sha256,
        output_sha256,
        input_audit,
        output_audit,
        output_safe,
        signature_present,
        signature_invalidated: signature_present && rewritten_count > 0,
        actions,
        stripped_count,
        rewritten_count,
    };

    Ok(DisarmedPdf {
        bytes: out_bytes,
        report,
    })
}

fn resolve_name<'a>(
    obj: &'a Object,
    indirect_names: &'a BTreeMap<ObjectId, Vec<u8>>,
) -> Option<&'a [u8]> {
    match obj {
        Object::Name(n) => Some(n.as_slice()),
        Object::Reference(id) => indirect_names.get(id).map(Vec::as_slice),
        _ => None,
    }
}

fn resolve_text(obj: &Object, indirect_strings: &BTreeMap<ObjectId, String>) -> Option<String> {
    match obj {
        Object::Reference(id) => indirect_strings.get(id).cloned(),
        other => decode_pdf_text_string(other).or_else(|| {
            other
                .as_str()
                .ok()
                .map(|b| String::from_utf8_lossy(b).into_owned())
        }),
    }
}

fn is_unsafe_metadata_stream(stream: &lopdf::Stream) -> bool {
    const MAX_XMP_STREAM_BYTES: usize = 2 * 1024 * 1024;
    match stream.decompressed_content_with_limit(MAX_XMP_STREAM_BYTES) {
        Ok(raw) => detect_unsafe_xmp_construct(&raw).is_some(),
        Err(_) => true,
    }
}

fn collect_metadata_ref_ids(
    obj: &Object,
    depth: usize,
    containers_seen: &mut usize,
    out: &mut BTreeSet<ObjectId>,
) {
    if depth > MAX_DISARM_DEPTH || *containers_seen >= MAX_DISARM_CONTAINERS_PER_OBJ {
        return;
    }
    match obj {
        Object::Dictionary(d) => {
            *containers_seen += 1;
            if let Ok(Object::Reference(id)) = d.get(b"Metadata") {
                out.insert(*id);
            }
            for (_, v) in d.iter() {
                collect_metadata_ref_ids(v, depth + 1, containers_seen, out);
            }
        }
        Object::Stream(s) => {
            *containers_seen += 1;
            if let Ok(Object::Reference(id)) = s.dict.get(b"Metadata") {
                out.insert(*id);
            }
            for (_, v) in s.dict.iter() {
                collect_metadata_ref_ids(v, depth + 1, containers_seen, out);
            }
        }
        Object::Array(arr) => {
            *containers_seen += 1;
            for item in arr.iter().take(MAX_DISARM_ARRAY_SCAN) {
                collect_metadata_ref_ids(item, depth + 1, containers_seen, out);
            }
        }
        _ => {}
    }
}

fn collect_unsafe_metadata_ids(
    doc: &Document,
    indirect_names: &BTreeMap<ObjectId, Vec<u8>>,
) -> BTreeSet<ObjectId> {
    let mut candidate_ids: BTreeSet<ObjectId> = BTreeSet::new();
    for (&obj_id, obj) in doc.objects.iter().take(MAX_PDF_OBJECTS) {
        let mut seen = 0usize;
        collect_metadata_ref_ids(obj, 0, &mut seen, &mut candidate_ids);
        if let Object::Stream(s) = obj
            && s.dict
                .get(b"Type")
                .ok()
                .and_then(|o| resolve_name(o, indirect_names))
                == Some(b"Metadata")
        {
            candidate_ids.insert(obj_id);
        }
    }
    let mut unsafe_ids = BTreeSet::new();
    for id in candidate_ids {
        if let Some(Object::Stream(stream)) = doc.objects.get(&id)
            && is_unsafe_metadata_stream(stream)
        {
            unsafe_ids.insert(id);
        }
    }
    unsafe_ids
}

#[allow(clippy::too_many_arguments)]
fn disarm_object_mut(
    obj: &mut Object,
    loc: &str,
    strict: bool,
    depth: usize,
    containers_seen: &mut usize,
    indirect_names: &BTreeMap<ObjectId, Vec<u8>>,
    indirect_strings: &BTreeMap<ObjectId, String>,
    unsafe_metadata_ids: &BTreeSet<ObjectId>,
    stripped_metadata_ids: &mut BTreeSet<ObjectId>,
    actions: &mut Vec<PdfDisarmAction>,
    stripped_count: &mut usize,
    signature_present: &mut bool,
) -> Result<(), PdfError> {
    let is_container = matches!(
        obj,
        Object::Dictionary(_) | Object::Stream(_) | Object::Array(_)
    );
    if !is_container {
        return Ok(());
    }
    if depth > MAX_DISARM_DEPTH {
        return Err(PdfError::SizeLimit(format!(
            "PDF nesting depth at {loc} exceeds CDR limit ({MAX_DISARM_DEPTH})"
        )));
    }
    *containers_seen += 1;
    if *containers_seen > MAX_DISARM_CONTAINERS_PER_OBJ {
        return Err(PdfError::SizeLimit(format!(
            "PDF nested container count at {loc} exceeds CDR limit ({MAX_DISARM_CONTAINERS_PER_OBJ})"
        )));
    }

    let (dict, is_stream) = match obj {
        Object::Dictionary(d) => (d, false),
        Object::Stream(s) => (&mut s.dict, true),
        Object::Array(arr) => {
            if arr.len() > MAX_DISARM_ARRAY_SCAN
                && arr[MAX_DISARM_ARRAY_SCAN..].iter().any(|item| {
                    matches!(
                        item,
                        Object::Dictionary(_) | Object::Stream(_) | Object::Array(_)
                    )
                })
            {
                return Err(PdfError::SizeLimit(format!(
                    "PDF array at {loc} exceeds CDR scan limit ({MAX_DISARM_ARRAY_SCAN})"
                )));
            }
            for item in arr.iter_mut().take(MAX_DISARM_ARRAY_SCAN) {
                disarm_object_mut(
                    item,
                    loc,
                    strict,
                    depth + 1,
                    containers_seen,
                    indirect_names,
                    indirect_strings,
                    unsafe_metadata_ids,
                    stripped_metadata_ids,
                    actions,
                    stripped_count,
                    signature_present,
                )?;
            }
            return Ok(());
        }
        _ => return Ok(()),
    };

    if is_stream {
        for &(key, detail) in &[
            (b"F".as_slice(), "Stripped external stream /F reference"),
            (
                b"FFilter".as_slice(),
                "Stripped external stream /FFilter entry",
            ),
            (
                b"FDecodeParms".as_slice(),
                "Stripped external stream /FDecodeParms entry",
            ),
        ] {
            if dict.remove(key).is_some() {
                *stripped_count += 1;
                actions.push(PdfDisarmAction {
                    kind: PdfDisarmActionKind::Stripped,
                    rule_id: "CDR-PDF-EXT-STREAM".into(),
                    location: Some(loc.to_owned()),
                    detail: detail.into(),
                });
            }
        }
    }

    if dict.has(b"ByteRange")
        || dict
            .get(b"FT")
            .ok()
            .and_then(|o| resolve_name(o, indirect_names))
            == Some(b"Sig")
    {
        *signature_present = true;
    }

    let active_keys: &[(&[u8], &str, &str)] = &[
        (b"JavaScript", "CDR-PDF-JS", "Stripped /JavaScript entry"),
        (b"JS", "CDR-PDF-JS", "Stripped /JS script entry"),
        (
            b"OpenAction",
            "CDR-PDF-ACTION",
            "Stripped /OpenAction auto-trigger",
        ),
        (
            b"AA",
            "CDR-PDF-ACTION",
            "Stripped /AA additional actions dictionary",
        ),
        (b"Launch", "CDR-PDF-ACTION", "Stripped /Launch action"),
        (
            b"RichMedia",
            "CDR-PDF-MEDIA",
            "Stripped /RichMedia embedded media",
        ),
        (b"XFA", "CDR-PDF-XFA", "Stripped dynamic /XFA XML form"),
        (
            b"SubmitForm",
            "CDR-PDF-ACTION",
            "Stripped /SubmitForm action",
        ),
        (
            b"ImportData",
            "CDR-PDF-ACTION",
            "Stripped /ImportData action",
        ),
    ];
    for &(key, rule_id, detail) in active_keys {
        if dict.remove(key).is_some() {
            *stripped_count += 1;
            actions.push(PdfDisarmAction {
                kind: PdfDisarmActionKind::Stripped,
                rule_id: rule_id.into(),
                location: Some(loc.to_owned()),
                detail: detail.into(),
            });
        }
    }

    let dangerous_subtype = dict
        .get(b"S")
        .ok()
        .and_then(|o| resolve_name(o, indirect_names))
        .filter(|&name| {
            matches!(
                name,
                b"JavaScript"
                    | b"Launch"
                    | b"SubmitForm"
                    | b"ImportData"
                    | b"GoToR"
                    | b"GoToE"
                    | b"Rendition"
            ) || (strict && name == b"URI")
        })
        .map(|n| String::from_utf8_lossy(n).into_owned());

    if let Some(subtype) = dangerous_subtype {
        dict.remove(b"S");
        dict.remove(b"F");
        dict.remove(b"D");
        dict.remove(b"URI");
        dict.remove(b"Win");
        dict.remove(b"Mac");
        dict.remove(b"Unix");
        *stripped_count += 1;
        actions.push(PdfDisarmAction {
            kind: PdfDisarmActionKind::Stripped,
            rule_id: if subtype == "JavaScript" {
                "CDR-PDF-JS".into()
            } else if subtype == "URI" {
                "CDR-PDF-URI".into()
            } else {
                "CDR-PDF-ACTION".into()
            },
            location: Some(loc.to_owned()),
            detail: format!("Neutralized /{subtype} action dictionary"),
        });
    }

    let strip_uri = dict.get(b"URI").ok().is_some_and(|uri_obj| {
        if strict {
            return true;
        }
        resolve_text(uri_obj, indirect_strings).is_some_and(|decoded| {
            let normalized: String = decoded
                .trim()
                .chars()
                .filter(|c| !c.is_ascii_control())
                .collect::<String>()
                .to_ascii_lowercase();
            normalized.starts_with("javascript:")
                || normalized.starts_with("file:")
                || normalized.starts_with("data:")
                || normalized.starts_with("vbscript:")
                || normalized.starts_with("\\\\")
                || normalized.starts_with("//")
        })
    });
    if strip_uri && dict.remove(b"URI").is_some() {
        *stripped_count += 1;
        actions.push(PdfDisarmAction {
            kind: PdfDisarmActionKind::Stripped,
            rule_id: "CDR-PDF-URI".into(),
            location: Some(loc.to_owned()),
            detail: "Stripped external or unsafe /URI action".into(),
        });
    }

    if strict {
        for &(key, detail) in &[
            (b"EmbeddedFiles".as_slice(), "Stripped /EmbeddedFiles tree"),
            (b"EF".as_slice(), "Stripped /EF embedded file stream link"),
            (b"AF".as_slice(), "Stripped /AF associated files array"),
        ] {
            if dict.remove(key).is_some() {
                *stripped_count += 1;
                actions.push(PdfDisarmAction {
                    kind: PdfDisarmActionKind::Stripped,
                    rule_id: "CDR-PDF-EMBEDDED".into(),
                    location: Some(loc.to_owned()),
                    detail: detail.into(),
                });
            }
        }
        if dict
            .get(b"Subtype")
            .ok()
            .and_then(|o| resolve_name(o, indirect_names))
            == Some(b"FileAttachment")
        {
            dict.remove(b"Subtype");
            dict.remove(b"FS");
            dict.remove(b"EF");
            dict.remove(b"AP");
            *stripped_count += 1;
            actions.push(PdfDisarmAction {
                kind: PdfDisarmActionKind::Stripped,
                rule_id: "CDR-PDF-EMBEDDED".into(),
                location: Some(loc.to_owned()),
                detail: "Neutralized /FileAttachment annotation".into(),
            });
        }
    }

    let strip_metadata_ref = match dict.get(b"Metadata") {
        Ok(Object::Reference(meta_id)) if unsafe_metadata_ids.contains(meta_id) => {
            Some(Some(*meta_id))
        }
        Ok(Object::Stream(stream)) if is_unsafe_metadata_stream(stream) => Some(None),
        _ => None,
    };
    if let Some(maybe_id) = strip_metadata_ref
        && dict.remove(b"Metadata").is_some()
    {
        if let Some(meta_id) = maybe_id {
            stripped_metadata_ids.insert(meta_id);
        }
        *stripped_count += 1;
        actions.push(PdfDisarmAction {
            kind: PdfDisarmActionKind::Stripped,
            rule_id: "CDR-PDF-XMP".into(),
            location: Some(loc.to_owned()),
            detail: "Stripped unsafe /Metadata XMP stream".into(),
        });
    }

    for (_, val) in dict.iter_mut() {
        disarm_object_mut(
            val,
            loc,
            strict,
            depth + 1,
            containers_seen,
            indirect_names,
            indirect_strings,
            unsafe_metadata_ids,
            stripped_metadata_ids,
            actions,
            stripped_count,
            signature_present,
        )?;
    }
    Ok(())
}
