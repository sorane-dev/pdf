// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust Content Disarm and Reconstruction (CDR) for untrusted PDF documents.
//!
//! Strips active PDF attack vectors (`/JavaScript`, `/JS`, `/OpenAction`, `/AA`, `/Launch`,
//! `/RichMedia`, `/XFA`, `/SubmitForm`, `/ImportData`, `/GoToR`, `/GoToE`, external stream
//! `/F` / `/FFilter` / `/FDecodeParms`, unsafe `/Metadata` XMP streams, and in `Strict` mode
//! external `/URI` actions and `/EmbeddedFiles`), re-serializes the PDF via `lopdf`, and emits
//! a cryptographically bound [`PdfDisarmReport`] with before/after SHA-256 hashes.

use std::collections::{BTreeMap, BTreeSet};

use lopdf::{Document, Object, ObjectId};
use serde::{Deserialize, Serialize};
use sorane_trust::sha256_hex;

use crate::{
    audit::{
        PdfSecurityAuditReport, UriKind, audit_loaded_document, audit_pdf_security,
        classify_uri_scheme, is_dangerous_action_subtype, is_pdf_bytes,
    },
    error::PdfError,
    util::{
        DEFAULT_MAX_PDF_BYTES, DEFAULT_MAX_PDF_STREAM_BYTES, MAX_PDF_NESTED_ARRAY_ITEMS,
        MAX_PDF_NESTED_DICT_ENTRIES, MAX_PDF_NESTING_DEPTH, MAX_PDF_OBJECTS,
        decode_pdf_text_string_lossy, detect_unsafe_xmp_construct, load_pdf_mem_bounded,
    },
};

const MAX_PDF_DISARM_BYTES: usize = DEFAULT_MAX_PDF_BYTES;
const MAX_PDF_STREAM_BYTES: usize = DEFAULT_MAX_PDF_STREAM_BYTES;
const MAX_DISARM_DEPTH: usize = MAX_PDF_NESTING_DEPTH;
const MAX_DISARM_CONTAINERS_PER_OBJ: usize = MAX_PDF_NESTED_DICT_ENTRIES;
const MAX_DISARM_ARRAY_SCAN: usize = MAX_PDF_NESTED_ARRAY_ITEMS;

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

struct DisarmCtx {
    strict: bool,
    indirect_names: BTreeMap<ObjectId, Vec<u8>>,
    indirect_uri_strings: BTreeMap<ObjectId, String>,
    unsafe_metadata_ids: BTreeSet<ObjectId>,
    stripped_metadata_ids: BTreeSet<ObjectId>,
    actions: Vec<PdfDisarmAction>,
    stripped_count: usize,
    signature_present: bool,
}

impl DisarmCtx {
    fn record_strip(&mut self, obj_id: ObjectId, rule_id: &str, detail: impl Into<String>) {
        self.stripped_count += 1;
        self.actions.push(PdfDisarmAction {
            kind: PdfDisarmActionKind::Stripped,
            rule_id: rule_id.to_owned(),
            location: Some(format!("obj {} {} R", obj_id.0, obj_id.1)),
            detail: detail.into(),
        });
    }

    fn resolve_name<'a>(&'a self, obj: &'a Object) -> Option<&'a [u8]> {
        resolve_indirect_name(obj, &self.indirect_names)
    }

    fn resolve_uri_text(&self, obj: &Object) -> Option<String> {
        match obj {
            Object::Reference(id) => self.indirect_uri_strings.get(id).cloned(),
            other => decode_pdf_text_string_lossy(other),
        }
    }

    fn disarm_object_mut(
        &mut self,
        obj_id: ObjectId,
        obj: &mut Object,
        depth: usize,
        containers_seen: &mut usize,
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
                "PDF nesting depth at obj {} {} R exceeds CDR limit ({MAX_DISARM_DEPTH})",
                obj_id.0, obj_id.1
            )));
        }
        *containers_seen += 1;
        if *containers_seen > MAX_DISARM_CONTAINERS_PER_OBJ {
            return Err(PdfError::SizeLimit(format!(
                "PDF nested container count at obj {} {} R exceeds CDR limit ({MAX_DISARM_CONTAINERS_PER_OBJ})",
                obj_id.0, obj_id.1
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
                        "PDF array at obj {} {} R exceeds CDR scan limit ({MAX_DISARM_ARRAY_SCAN})",
                        obj_id.0, obj_id.1
                    )));
                }
                for item in arr.iter_mut().take(MAX_DISARM_ARRAY_SCAN) {
                    self.disarm_object_mut(obj_id, item, depth + 1, containers_seen)?;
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
                    self.record_strip(obj_id, "CDR-PDF-EXT-STREAM", detail);
                }
            }
        }

        if dict.has(b"ByteRange")
            || dict.get(b"FT").ok().and_then(|o| self.resolve_name(o)) == Some(b"Sig")
        {
            self.signature_present = true;
        }

        const ACTIVE_KEYS: &[(&[u8], &str, &str)] = &[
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
        for &(key, rule_id, detail) in ACTIVE_KEYS {
            if dict.remove(key).is_some() {
                self.record_strip(obj_id, rule_id, detail);
            }
        }

        let dangerous_subtype = dict
            .get(b"S")
            .ok()
            .and_then(|o| self.resolve_name(o))
            .filter(|&name| {
                name == b"JavaScript"
                    || is_dangerous_action_subtype(name)
                    || (self.strict && name == b"URI")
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
            let rule_id = if subtype == "JavaScript" {
                "CDR-PDF-JS"
            } else if subtype == "URI" {
                "CDR-PDF-URI"
            } else {
                "CDR-PDF-ACTION"
            };
            self.record_strip(
                obj_id,
                rule_id,
                format!("Neutralized /{subtype} action dictionary"),
            );
        }

        let strip_uri = dict.get(b"URI").ok().is_some_and(|uri_obj| {
            self.strict
                || self.resolve_uri_text(uri_obj).is_some_and(|decoded| {
                    matches!(
                        classify_uri_scheme(&decoded),
                        UriKind::DangerousScheme | UriKind::NetworkPath
                    )
                })
        });
        if strip_uri && dict.remove(b"URI").is_some() {
            self.record_strip(
                obj_id,
                "CDR-PDF-URI",
                "Stripped external or unsafe /URI action",
            );
        }

        if self.strict {
            for &(key, detail) in &[
                (b"EmbeddedFiles".as_slice(), "Stripped /EmbeddedFiles tree"),
                (b"EF".as_slice(), "Stripped /EF embedded file stream link"),
                (b"AF".as_slice(), "Stripped /AF associated files array"),
            ] {
                if dict.remove(key).is_some() {
                    self.record_strip(obj_id, "CDR-PDF-EMBEDDED", detail);
                }
            }
            if dict.get(b"Subtype").ok().and_then(|o| self.resolve_name(o))
                == Some(b"FileAttachment")
            {
                dict.remove(b"Subtype");
                dict.remove(b"FS");
                dict.remove(b"EF");
                dict.remove(b"AP");
                self.record_strip(
                    obj_id,
                    "CDR-PDF-EMBEDDED",
                    "Neutralized /FileAttachment annotation",
                );
            }
        }

        let strip_metadata_ref = match dict.get(b"Metadata") {
            Ok(Object::Reference(meta_id)) if self.unsafe_metadata_ids.contains(meta_id) => {
                Some(Some(*meta_id))
            }
            Ok(Object::Stream(stream)) if is_unsafe_metadata_stream(stream) => Some(None),
            _ => None,
        };
        if let Some(maybe_id) = strip_metadata_ref
            && dict.remove(b"Metadata").is_some()
        {
            if let Some(meta_id) = maybe_id {
                self.stripped_metadata_ids.insert(meta_id);
            }
            self.record_strip(
                obj_id,
                "CDR-PDF-XMP",
                "Stripped unsafe /Metadata XMP stream",
            );
        }

        for (_, val) in dict.iter_mut() {
            self.disarm_object_mut(obj_id, val, depth + 1, containers_seen)?;
        }
        Ok(())
    }
}

fn resolve_indirect_name<'a>(
    obj: &'a Object,
    indirect_names: &'a BTreeMap<ObjectId, Vec<u8>>,
) -> Option<&'a [u8]> {
    match obj {
        Object::Name(n) => Some(n.as_slice()),
        Object::Reference(id) => indirect_names.get(id).map(Vec::as_slice),
        _ => None,
    }
}

fn is_unsafe_metadata_stream(stream: &lopdf::Stream) -> bool {
    const MAX_XMP_STREAM_BYTES: usize = 2 * 1024 * 1024;
    match stream.decompressed_content_with_limit(MAX_XMP_STREAM_BYTES) {
        Ok(raw) => detect_unsafe_xmp_construct(&raw).is_some(),
        Err(_) => true,
    }
}

/// Collect indirect `ObjectId`s referenced by `/URI` or `/Metadata` dictionary entries
/// in a single bounded pass before mutating `doc.objects`.
fn collect_referenced_ids(
    obj: &Object,
    depth: usize,
    containers_seen: &mut usize,
    collect_uris: bool,
    uri_ids: &mut BTreeSet<ObjectId>,
    metadata_ids: &mut BTreeSet<ObjectId>,
) {
    if depth > MAX_DISARM_DEPTH || *containers_seen >= MAX_DISARM_CONTAINERS_PER_OBJ {
        return;
    }
    match obj {
        Object::Dictionary(d) => {
            *containers_seen += 1;
            if collect_uris && let Ok(Object::Reference(id)) = d.get(b"URI") {
                uri_ids.insert(*id);
            }
            if let Ok(Object::Reference(id)) = d.get(b"Metadata") {
                metadata_ids.insert(*id);
            }
            for (_, v) in d.iter() {
                collect_referenced_ids(
                    v,
                    depth + 1,
                    containers_seen,
                    collect_uris,
                    uri_ids,
                    metadata_ids,
                );
            }
        }
        Object::Stream(s) => {
            *containers_seen += 1;
            if collect_uris && let Ok(Object::Reference(id)) = s.dict.get(b"URI") {
                uri_ids.insert(*id);
            }
            if let Ok(Object::Reference(id)) = s.dict.get(b"Metadata") {
                metadata_ids.insert(*id);
            }
            for (_, v) in s.dict.iter() {
                collect_referenced_ids(
                    v,
                    depth + 1,
                    containers_seen,
                    collect_uris,
                    uri_ids,
                    metadata_ids,
                );
            }
        }
        Object::Array(arr) => {
            *containers_seen += 1;
            for item in arr.iter().take(MAX_DISARM_ARRAY_SCAN) {
                collect_referenced_ids(
                    item,
                    depth + 1,
                    containers_seen,
                    collect_uris,
                    uri_ids,
                    metadata_ids,
                );
            }
        }
        _ => {}
    }
}

fn collect_pre_scan_refs(
    doc: &Document,
    indirect_names: &BTreeMap<ObjectId, Vec<u8>>,
    collect_uris: bool,
) -> (BTreeMap<ObjectId, String>, BTreeSet<ObjectId>) {
    let mut uri_ref_ids = BTreeSet::new();
    let mut metadata_candidates = BTreeSet::new();
    for (&obj_id, obj) in doc.objects.iter().take(MAX_PDF_OBJECTS) {
        let mut seen = 0usize;
        collect_referenced_ids(
            obj,
            0,
            &mut seen,
            collect_uris,
            &mut uri_ref_ids,
            &mut metadata_candidates,
        );
        if let Object::Stream(s) = obj
            && s.dict
                .get(b"Type")
                .ok()
                .and_then(|o| resolve_indirect_name(o, indirect_names))
                == Some(b"Metadata")
        {
            metadata_candidates.insert(obj_id);
        }
    }

    let mut indirect_uri_strings = BTreeMap::new();
    for id in uri_ref_ids {
        if let Some(obj) = doc.objects.get(&id)
            && let Some(decoded) = decode_pdf_text_string_lossy(obj)
        {
            indirect_uri_strings.insert(id, decoded);
        }
    }

    let mut unsafe_metadata_ids = BTreeSet::new();
    for id in metadata_candidates {
        if let Some(Object::Stream(stream)) = doc.objects.get(&id)
            && is_unsafe_metadata_stream(stream)
        {
            unsafe_metadata_ids.insert(id);
        }
    }

    (indirect_uri_strings, unsafe_metadata_ids)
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

    let mut doc = load_pdf_mem_bounded(bytes, None, MAX_PDF_STREAM_BYTES)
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

    let input_audit = audit_loaded_document(bytes, &doc);

    let indirect_names: BTreeMap<ObjectId, Vec<u8>> = doc
        .objects
        .iter()
        .filter_map(|(&id, obj)| obj.as_name().ok().map(|n| (id, n.to_vec())))
        .collect();

    let (indirect_uri_strings, unsafe_metadata_ids) =
        collect_pre_scan_refs(&doc, &indirect_names, !options.strict);

    let mut ctx = DisarmCtx {
        strict: options.strict,
        indirect_names,
        indirect_uri_strings,
        unsafe_metadata_ids,
        stripped_metadata_ids: BTreeSet::new(),
        actions: Vec::new(),
        stripped_count: 0,
        signature_present: false,
    };

    for (&id, obj) in &mut doc.objects {
        let mut containers_seen = 0usize;
        ctx.disarm_object_mut(id, obj, 0, &mut containers_seen)?;
    }

    let orphan_meta_ids: Vec<ObjectId> = ctx.unsafe_metadata_ids.iter().copied().collect();
    for meta_id in orphan_meta_ids {
        doc.objects.remove(&meta_id);
        if !ctx.stripped_metadata_ids.contains(&meta_id) {
            ctx.record_strip(
                meta_id,
                "CDR-PDF-XMP",
                "Stripped orphaned unsafe /Metadata XMP stream object",
            );
        }
    }

    let mut out_bytes = Vec::with_capacity(bytes.len());
    doc.save_to(&mut out_bytes)
        .map_err(|e| PdfError::InvalidPdf(format!("failed to save disarmed PDF: {e}")))?;

    let output_sha256 = sha256_hex(&out_bytes);
    let output_audit = audit_pdf_security(&out_bytes);
    let output_safe = output_audit.safe;
    let rewritten_count = usize::from(output_sha256 != input_sha256);
    if rewritten_count > 0 && ctx.stripped_count == 0 {
        ctx.actions.push(PdfDisarmAction {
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
        signature_present: ctx.signature_present,
        signature_invalidated: ctx.signature_present && rewritten_count > 0,
        actions: ctx.actions,
        stripped_count: ctx.stripped_count,
        rewritten_count,
    };

    Ok(DisarmedPdf {
        bytes: out_bytes,
        report,
    })
}
