// SPDX-License-Identifier: MIT OR Apache-2.0

//! Post-signature incremental PDF update classification (Shadow Attack defense).

use std::collections::BTreeSet;

use lopdf::{Dictionary, Document, Object, ObjectId};

use super::{MAX_PDF_STREAM_BYTES, collect_nested_dicts};
use crate::util::{
    MAX_PDF_OBJECTS, hex_nibble, is_pdf_whitespace, load_pdf_mem_bounded, read_f64_array,
};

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
