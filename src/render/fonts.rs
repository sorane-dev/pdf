// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

/// Parsed embedded font program supporting CFF 1.0 (`/FontFile3`), TrueType (`/FontFile2`),
/// OpenType (`/FontFile3 /OpenType`), and Adobe Type 1 (`/FontFile` PFB/PFA).
pub(super) enum EmbeddedFont<'a> {
    Cff(Box<CffFont<'a>>),
    Ttf(TtfFont<'a>),
    Type1(Box<Type1Font>),
}

/// Parsed Type 3 font (`/Subtype /Type3`, ISO 32000-1 §9.6.5) glyph procedure dictionary.
pub(super) struct Type3FontInfo<'a> {
    pub(super) font_matrix: Mat,
    pub(super) char_procs: BTreeMap<String, ObjectId>,
    pub(super) resources: Option<&'a Dictionary>,
}

pub(super) struct FontInfo<'a> {
    pub(super) decoder: FontTextDecoder<'a>,
    pub(super) css_family: &'static str,
    pub(super) bold: bool,
    pub(super) italic: bool,
    pub(super) is_cid: bool,
    pub(super) is_vertical: bool,
    pub(super) embedded_font_id: Option<ObjectId>,
    pub(super) cid_to_gid_map: Option<Vec<u16>>,
    pub(super) encoding_names: BTreeMap<u8, String>,
    pub(super) type3: Option<Type3FontInfo<'a>>,
    pub(super) has_explicit_widths: bool,
    pub(super) default_w0: f64,
    pub(super) w0: BTreeMap<u16, f64>,
    pub(super) default_vy: f64,
    pub(super) default_w1: f64,
    pub(super) w2: BTreeMap<u16, (f64, f64, f64)>,
}

impl FontInfo<'_> {
    pub(super) fn horiz_width(&self, code: u16, glyph_width: Option<f64>) -> f64 {
        if let Some(&w) = self.w0.get(&code) {
            w
        } else if let Some(w) = glyph_width
            && w > 0.0
        {
            w
        } else {
            self.default_w0
        }
    }

    pub(super) fn vert_metrics(&self, code: u16, glyph_width: Option<f64>) -> (f64, f64, f64) {
        if let Some(&(w1, vx, vy)) = self.w2.get(&code) {
            (w1, vx, vy)
        } else {
            let w0 = self.horiz_width(code, glyph_width);
            (self.default_w1, w0 * 0.5, self.default_vy)
        }
    }

    /// Measure exact text run advance in text-space units using `/Widths` or `/W`/`/DW` when present.
    pub(super) fn measure_run_advance(
        &self,
        bytes: &[u8],
        font_size: f64,
        h_scale: f64,
        char_spacing: f64,
        word_spacing: f64,
    ) -> Option<f64> {
        if !self.has_explicit_widths {
            return None;
        }
        let mut total = 0.0;
        for_each_char_code(bytes, self.is_cid, |code| {
            let ws = if code == 32 { word_spacing } else { 0.0 };
            if self.is_vertical {
                let (w1, _, _) = self.vert_metrics(code, None);
                total += w1.abs() * 0.001 * font_size + char_spacing + ws;
            } else {
                let w0 = self.horiz_width(code, None);
                total += (w0 * 0.001 * font_size + char_spacing + ws) * h_scale;
            }
        });
        Some(total)
    }
}

/// Iterate character codes from a PDF string as 2-byte big-endian CIDs (when `two_byte` and even
/// length) or 1-byte simple font codes without heap allocation.
pub(super) fn for_each_char_code(bytes: &[u8], two_byte: bool, mut f: impl FnMut(u16)) {
    if two_byte && bytes.len() >= 2 && bytes.len().is_multiple_of(2) {
        for &chunk in bytes.as_chunks::<2>().0 {
            f(u16::from_be_bytes(chunk));
        }
    } else {
        for &b in bytes {
            f(u16::from(b));
        }
    }
}

pub(super) fn load_embedded_font_buffers_for_pages(
    doc: &Document,
    pages: &[(u32, ObjectId)],
    page_fonts: &[BTreeMap<Vec<u8>, FontInfo<'_>>],
) -> BTreeMap<ObjectId, Vec<u8>> {
    let mut font_ids = BTreeSet::new();
    for map in page_fonts {
        for fi in map.values() {
            if let Some(id) = fi.embedded_font_id {
                font_ids.insert(id);
            }
        }
    }
    let mut visited_streams = BTreeSet::new();
    for &(_, page_id) in pages {
        if let Ok((res_opt, res_ids)) = doc.get_page_resources(page_id) {
            if let Some(res) = res_opt {
                collect_embedded_font_ids_from_resources(
                    doc,
                    res,
                    0,
                    &mut visited_streams,
                    &mut font_ids,
                );
            }
            for id in res_ids {
                if let Ok(res) = doc.get_dictionary(id) {
                    collect_embedded_font_ids_from_resources(
                        doc,
                        res,
                        0,
                        &mut visited_streams,
                        &mut font_ids,
                    );
                }
            }
        }
        collect_embedded_font_ids_from_annotations(
            doc,
            page_id,
            &mut visited_streams,
            &mut font_ids,
        );
    }

    let mut buffers = BTreeMap::new();
    let mut total_font_bytes = 0usize;
    for id in font_ids {
        let remaining = MAX_TOTAL_EMBEDDED_FONT_BYTES.saturating_sub(total_font_bytes);
        if remaining == 0 {
            break;
        }
        let limit = MAX_EMBEDDED_FONT_BYTES.min(remaining);
        if let Ok(Object::Stream(s)) = doc.get_object(id)
            && let Ok(bytes) = s.decompressed_content_with_limit(limit)
        {
            total_font_bytes = total_font_bytes.saturating_add(bytes.len());
            buffers.insert(id, bytes);
        }
    }
    buffers
}

pub(super) fn collect_embedded_font_ids_from_resources(
    doc: &Document,
    res: &Dictionary,
    depth: usize,
    visited_streams: &mut BTreeSet<ObjectId>,
    out_ids: &mut BTreeSet<ObjectId>,
) {
    if depth > MAX_FORM_DEPTH {
        return;
    }
    if let Ok(font_dict) = res.get_deref(b"Font", doc).and_then(Object::as_dict) {
        for val in font_dict.iter().map(|(_, v)| v) {
            let resolved = match val {
                Object::Reference(id) => doc.get_dictionary(*id).ok(),
                Object::Dictionary(d) => Some(d),
                _ => None,
            };
            if let Some(d) = resolved
                && let Some(id) = resolve_font_embedded_id(doc, d)
            {
                out_ids.insert(id);
            }
        }
    }
    if let Ok(xobjs) = res.get_deref(b"XObject", doc).and_then(Object::as_dict) {
        for val in xobjs.iter().map(|(_, v)| v) {
            let (opt_id, stream) = match val {
                Object::Reference(id) => (
                    Some(*id),
                    doc.get_object(*id).and_then(Object::as_stream).ok(),
                ),
                Object::Stream(s) => (None, Some(s)),
                _ => (None, None),
            };
            if let Some(id) = opt_id
                && !visited_streams.insert(id)
            {
                continue;
            }
            if let Some(s) = stream
                && s.dict
                    .get_deref(b"Subtype", doc)
                    .and_then(Object::as_name)
                    .is_ok_and(|sub| sub == b"Form")
                && let Ok(form_res) = s
                    .dict
                    .get_deref(b"Resources", doc)
                    .and_then(Object::as_dict)
            {
                collect_embedded_font_ids_from_resources(
                    doc,
                    form_res,
                    depth + 1,
                    visited_streams,
                    out_ids,
                );
            }
        }
    }
}

pub(super) fn collect_embedded_font_ids_from_annotations(
    doc: &Document,
    page_id: ObjectId,
    visited_streams: &mut BTreeSet<ObjectId>,
    out_ids: &mut BTreeSet<ObjectId>,
) {
    let Ok(page_dict) = doc.get_dictionary(page_id) else {
        return;
    };
    let Ok(annots) = page_dict
        .get_deref(b"Annots", doc)
        .and_then(Object::as_array)
    else {
        return;
    };
    for annot_ref in annots.iter().take(MAX_ANNOTS_PER_PAGE) {
        let Ok(annot_dict) = doc.dereference(annot_ref).and_then(|(_, o)| o.as_dict()) else {
            continue;
        };
        let Ok(ap_dict) = annot_dict.get_deref(b"AP", doc).and_then(Object::as_dict) else {
            continue;
        };
        let Ok(normal_ap) = ap_dict.get_deref(b"N", doc) else {
            continue;
        };
        let mut ap_streams: Vec<&Stream> = Vec::new();
        match normal_ap {
            Object::Stream(s) => ap_streams.push(s),
            Object::Dictionary(sub) => {
                for (_, val) in sub.iter() {
                    if let Ok((_, Object::Stream(s))) = doc.dereference(val) {
                        ap_streams.push(s);
                    }
                }
            }
            _ => {}
        }
        for s in ap_streams {
            if let Ok(ap_res) = s
                .dict
                .get_deref(b"Resources", doc)
                .and_then(Object::as_dict)
            {
                collect_embedded_font_ids_from_resources(doc, ap_res, 1, visited_streams, out_ids);
            }
        }
    }
}

pub(super) fn resolve_font_embedded_id(doc: &Document, dict: &Dictionary) -> Option<ObjectId> {
    let is_cid = dict
        .get_deref(b"Subtype", doc)
        .and_then(Object::as_name)
        .is_ok_and(|s| s == b"Type0");
    if is_cid
        && let Ok(Object::Array(desc_arr)) = dict.get_deref(b"DescendantFonts", doc)
        && let Some(first) = desc_arr.first()
    {
        let desc_dict = match first {
            Object::Reference(id) => doc.get_dictionary(*id).ok(),
            Object::Dictionary(d) => Some(d),
            _ => None,
        };
        if let Some(dd) = desc_dict {
            return resolve_font_descriptor_stream(doc, dd);
        }
    }
    resolve_font_descriptor_stream(doc, dict)
}

pub(super) fn parse_embedded_fonts<'c>(
    buffers: &'c BTreeMap<ObjectId, Vec<u8>>,
) -> BTreeMap<ObjectId, EmbeddedFont<'c>> {
    let mut fonts = BTreeMap::new();
    for (&id, bytes) in buffers {
        match bytes.get(0..4) {
            // 1. OpenType CFF / CFF2 container (`OTTO`)
            Some(b"OTTO") => {
                if let Some(cff_slice) = extract_opentype_cff(bytes)
                    && let Some(cff) = CffFont::parse(cff_slice)
                {
                    fonts.insert(id, EmbeddedFont::Cff(Box::new(cff)));
                } else if let Some(otf2) = extract_opentype_cff2(bytes)
                    && let Some(cff2) =
                        CffFont::parse_cff2(otf2.cff2, otf2.units_per_em, otf2.hmtx_widths)
                {
                    fonts.insert(id, EmbeddedFont::Cff(Box::new(cff2)));
                }
            }
            // 2. TrueType SFNT (`glyf` + `loca`)
            Some([0x00, 0x01, 0x00, 0x00] | b"true" | b"typ1") => {
                if let Some(ttf) = TtfFont::parse(bytes) {
                    fonts.insert(id, EmbeddedFont::Ttf(ttf));
                }
            }
            // 3. Raw CFF 1.0 (`/FontFile3 /CIDFontType0C` or `/Type1C`) or Adobe Type 1 (`/FontFile`)
            _ => {
                if let Some(cff) = CffFont::parse(bytes) {
                    fonts.insert(id, EmbeddedFont::Cff(Box::new(cff)));
                } else if let Some(t1) = Type1Font::parse(bytes) {
                    fonts.insert(id, EmbeddedFont::Type1(Box::new(t1)));
                }
            }
        }
    }
    fonts
}

pub(super) fn resolve_embedded_gid(
    embedded: &EmbeddedFont<'_>,
    font: &FontInfo<'_>,
    code: u16,
) -> Option<usize> {
    match embedded {
        EmbeddedFont::Cff(cff) => cff.resolve_gid(code),
        EmbeddedFont::Ttf(ttf) => {
            if font.is_cid {
                if let Some(ref map) = font.cid_to_gid_map {
                    map.get(usize::from(code)).copied().map(usize::from)
                } else {
                    Some(usize::from(code))
                }
            } else {
                let byte = code as u8;
                let decoded = font.decoder.decode_to_string(&[byte]);
                if let Some(ch) = decoded.chars().next()
                    && let Some(gid) = ttf.lookup_unicode_gid(ch)
                {
                    return Some(gid);
                }
                ttf.lookup_simple_code_gid(byte)
            }
        }
        EmbeddedFont::Type1(t1) => {
            let pdf_name = u8::try_from(code)
                .ok()
                .and_then(|b| font.encoding_names.get(&b).map(String::as_str));
            t1.resolve_gid(code, pdf_name)
        }
    }
}

pub(super) fn build_font_map_for_page<'a>(
    doc: &'a Document,
    page_id: ObjectId,
) -> BTreeMap<Vec<u8>, FontInfo<'a>> {
    let mut map = BTreeMap::new();
    if let Ok(page_fonts) = doc.get_page_fonts(page_id) {
        for (name, dict) in page_fonts {
            map.insert(name, classify_font(doc, dict));
        }
    }
    map
}

pub(super) fn build_font_map<'a>(
    doc: &'a Document,
    resources: Option<&'a Dictionary>,
) -> BTreeMap<Vec<u8>, FontInfo<'a>> {
    let mut map = BTreeMap::new();
    let Some(res) = resources else {
        return map;
    };
    let Ok(font_dict) = res.get_deref(b"Font", doc).and_then(Object::as_dict) else {
        return map;
    };
    for (name, val) in font_dict.iter() {
        let resolved = match val {
            Object::Reference(id) => doc.get_dictionary(*id).ok(),
            Object::Dictionary(d) => Some(d),
            _ => None,
        };
        if let Some(d) = resolved {
            map.insert(name.clone(), classify_font(doc, d));
        }
    }
    map
}

pub(super) fn classify_font<'a>(doc: &'a Document, dict: &'a Dictionary) -> FontInfo<'a> {
    let base = dict
        .get_deref(b"BaseFont", doc)
        .and_then(Object::as_name)
        .map(|b| String::from_utf8_lossy(b).to_ascii_lowercase())
        .unwrap_or_default();
    let subtype = dict
        .get_deref(b"Subtype", doc)
        .and_then(Object::as_name)
        .unwrap_or_default();
    let is_cid = subtype == b"Type0";
    let enc_name = dict
        .get_deref(b"Encoding", doc)
        .and_then(Object::as_name)
        .map(|b| String::from_utf8_lossy(b).into_owned())
        .unwrap_or_default();
    let is_vertical =
        enc_name.ends_with("-V") || base.ends_with("-v") || base.ends_with("-identity-v");
    let bold = base.contains("bold") || base.contains("black") || base.contains("heavy");
    let italic = base.contains("italic") || base.contains("oblique");
    let css_family = if base.contains("courier") || base.contains("mono") {
        r#""SFMono-Regular", ui-monospace, Consolas, monospace"#
    } else if base.contains("helvetica")
        || base.contains("arial")
        || base.contains("gothic")
        || base.contains("sans")
        || base.contains("meiryo")
        || base.contains("hirakaku")
    {
        r#""Noto Sans JP", "Hiragino Sans", "Yu Gothic", sans-serif"#
    } else {
        r#""Bunsen Mincho", "Hiragino Mincho ProN", "Yu Mincho", Georgia, serif"#
    };
    let decoder = FontTextDecoder::from_font_dict(doc, dict, MAX_PAGE_CONTENT_BYTES);

    let mut default_w0 = if is_cid { 1000.0 } else { 500.0 };
    let mut w0 = BTreeMap::new();
    let mut default_vy = 880.0;
    let mut default_w1 = -1000.0;
    let mut w2 = BTreeMap::new();
    let mut cid_to_gid_map: Option<Vec<u16>> = None;
    let mut has_explicit_widths = false;

    let embedded_font_id = if is_cid
        && let Ok(Object::Array(desc_arr)) = dict.get_deref(b"DescendantFonts", doc)
        && let Some(first) = desc_arr.first()
        && let Some(desc_dict) = match first {
            Object::Reference(id) => doc.get_dictionary(*id).ok(),
            Object::Dictionary(d) => Some(d),
            _ => None,
        } {
        if let Ok(dw) = desc_dict.get_deref(b"DW", doc)
            && let Some(v) = obj_f64(dw)
        {
            default_w0 = v;
            has_explicit_widths = true;
        }
        if let Ok(Object::Array(w_arr)) = desc_dict.get_deref(b"W", doc) {
            parse_cid_widths(doc, w_arr, &mut w0);
            if !w0.is_empty() {
                has_explicit_widths = true;
            }
        }
        if let Ok(Object::Array(dw2_arr)) = desc_dict.get_deref(b"DW2", doc)
            && dw2_arr.len() >= 2
            && let (Some(vy), Some(w1)) = (obj_f64(&dw2_arr[0]), obj_f64(&dw2_arr[1]))
        {
            default_vy = vy;
            default_w1 = w1;
        }
        if let Ok(Object::Array(w2_arr)) = desc_dict.get_deref(b"W2", doc) {
            parse_cid_widths_v(doc, w2_arr, &mut w2);
        }
        // Parse optional CIDFontType2 /CIDToGIDMap stream (2-byte big-endian GIDs)
        if let Ok(Object::Stream(map_stream)) = desc_dict.get_deref(b"CIDToGIDMap", doc)
            && let Ok(raw) = map_stream.decompressed_content_with_limit(MAX_CID_TO_GID_BYTES)
            && raw.len() >= 2
        {
            cid_to_gid_map = Some(
                raw.as_chunks::<2>()
                    .0
                    .iter()
                    .map(|&pair| u16::from_be_bytes(pair))
                    .collect(),
            );
        }
        resolve_font_descriptor_stream(doc, desc_dict)
    } else {
        // Simple font (TrueType / Type1): honor /FirstChar + /Widths and /FontDescriptor /MissingWidth
        if let Ok(fd) = dict
            .get_deref(b"FontDescriptor", doc)
            .and_then(Object::as_dict)
            && let Ok(mw) = fd.get_deref(b"MissingWidth", doc)
            && let Some(v) = obj_f64(mw)
            && v > 0.0
        {
            default_w0 = v;
        }
        if let Ok(first_char) = dict.get_deref(b"FirstChar", doc).and_then(Object::as_i64)
            && let Ok(widths_arr) = dict.get_deref(b"Widths", doc).and_then(Object::as_array)
        {
            for (offset, w_obj) in widths_arr.iter().take(256).enumerate() {
                if let Some(w) = obj_f64(w_obj)
                    && let Some(sum) = first_char.checked_add(offset as i64)
                    && let Ok(code) = u16::try_from(sum)
                {
                    w0.insert(code, w);
                }
            }
            if !w0.is_empty() {
                has_explicit_widths = true;
            }
        }
        resolve_font_descriptor_stream(doc, dict)
    };

    let encoding_names = parse_font_encoding_differences(doc, dict);
    let type3 = if dict
        .get_deref(b"Subtype", doc)
        .and_then(Object::as_name)
        .is_ok_and(|s| s == b"Type3")
    {
        let font_matrix = dict
            .get_deref(b"FontMatrix", doc)
            .and_then(Object::as_array)
            .ok()
            .and_then(|arr| operands_mat(arr))
            .unwrap_or(Mat([0.001, 0.0, 0.0, 0.001, 0.0, 0.0]));
        let mut char_procs = BTreeMap::new();
        if let Ok(cp_dict) = dict.get_deref(b"CharProcs", doc).and_then(Object::as_dict) {
            for (name, val) in cp_dict.iter() {
                if let Ok(id) = val.as_reference()
                    && let Ok(name_str) = std::str::from_utf8(name)
                {
                    char_procs.insert(name_str.to_owned(), id);
                }
            }
        }
        let resources = dict
            .get_deref(b"Resources", doc)
            .and_then(Object::as_dict)
            .ok();
        (!char_procs.is_empty()).then_some(Type3FontInfo {
            font_matrix,
            char_procs,
            resources,
        })
    } else {
        None
    };

    FontInfo {
        decoder,
        css_family,
        bold,
        italic,
        is_cid,
        is_vertical,
        embedded_font_id,
        cid_to_gid_map,
        encoding_names,
        type3,
        has_explicit_widths,
        default_w0,
        w0,
        default_vy,
        default_w1,
        w2,
    }
}

pub(super) fn parse_font_encoding_differences(
    doc: &Document,
    font_dict: &Dictionary,
) -> BTreeMap<u8, String> {
    let mut map = BTreeMap::new();
    let Ok(enc_dict) = font_dict
        .get_deref(b"Encoding", doc)
        .and_then(Object::as_dict)
    else {
        return map;
    };
    let Ok(diffs) = enc_dict
        .get_deref(b"Differences", doc)
        .and_then(Object::as_array)
    else {
        return map;
    };
    let mut code: u16 = 0;
    for item in diffs {
        match item {
            Object::Integer(n) if (0..=255).contains(n) => {
                code = *n as u16;
            }
            Object::Name(n) => {
                if code <= 255
                    && let Ok(name) = std::str::from_utf8(n)
                {
                    map.insert(code as u8, name.to_owned());
                }
                code = code.saturating_add(1);
            }
            _ => {}
        }
    }
    map
}

pub(super) fn resolve_font_descriptor_stream(
    doc: &Document,
    font_dict: &Dictionary,
) -> Option<ObjectId> {
    let fd = font_dict
        .get_deref(b"FontDescriptor", doc)
        .and_then(Object::as_dict)
        .ok()?;
    // 1. Embedded CFF or OpenType (/FontFile3)
    if let Ok(ff3_id) = fd.get(b"FontFile3").and_then(Object::as_reference)
        && let Ok(stream) = doc.get_object(ff3_id).and_then(Object::as_stream)
        && let Ok(sub) = stream
            .dict
            .get_deref(b"Subtype", doc)
            .and_then(Object::as_name)
        && matches!(sub, b"CIDFontType0C" | b"Type1C" | b"OpenType")
    {
        return Some(ff3_id);
    }
    // 2. Embedded TrueType (/FontFile2)
    if let Ok(ff2_id) = fd.get(b"FontFile2").and_then(Object::as_reference)
        && doc.get_object(ff2_id).and_then(Object::as_stream).is_ok()
    {
        return Some(ff2_id);
    }
    // 3. Embedded Adobe Type 1 (/FontFile PFB/PFA)
    if let Ok(ff1_id) = fd.get(b"FontFile").and_then(Object::as_reference)
        && doc.get_object(ff1_id).and_then(Object::as_stream).is_ok()
    {
        return Some(ff1_id);
    }
    None
}

pub(super) fn parse_cid_widths(doc: &Document, arr: &[Object], out: &mut BTreeMap<u16, f64>) {
    let mut i = 0usize;
    while i + 1 < arr.len() && out.len() < 16_384 {
        let Some(first) = obj_f64(&arr[i]).map(|v| v as i64) else {
            i += 1;
            continue;
        };
        let second = match &arr[i + 1] {
            Object::Reference(id) => doc.get_object(*id).ok(),
            other => Some(other),
        };
        match second {
            Some(Object::Array(widths)) => {
                for (offset, w_obj) in widths.iter().enumerate() {
                    if let Some(w) = obj_f64(w_obj)
                        && let Some(sum) = first.checked_add(offset as i64)
                        && let Ok(cid) = u16::try_from(sum)
                    {
                        out.insert(cid, w);
                    }
                }
                i += 2;
            }
            Some(last_obj) => {
                if let (Some(last), Some(w)) = (
                    obj_f64(last_obj).map(|v| v as i64),
                    arr.get(i + 2).and_then(obj_f64),
                ) {
                    let count = last.saturating_sub(first).saturating_add(1).clamp(0, 4096);
                    for offset in 0..count {
                        if let Some(sum) = first.checked_add(offset)
                            && let Ok(cid) = u16::try_from(sum)
                        {
                            out.insert(cid, w);
                        }
                    }
                }
                i += 3;
            }
            None => {
                i += 2;
            }
        }
    }
}

pub(super) fn parse_cid_widths_v(
    doc: &Document,
    arr: &[Object],
    out: &mut BTreeMap<u16, (f64, f64, f64)>,
) {
    let mut i = 0usize;
    while i + 1 < arr.len() && out.len() < 16_384 {
        let Some(first) = obj_f64(&arr[i]).map(|v| v as i64) else {
            i += 1;
            continue;
        };
        let second = match &arr[i + 1] {
            Object::Reference(id) => doc.get_object(*id).ok(),
            other => Some(other),
        };
        match second {
            Some(Object::Array(vals)) => {
                for (idx, chunk) in vals.as_chunks::<3>().0.iter().enumerate() {
                    if let (Some(w1), Some(vx), Some(vy)) =
                        (obj_f64(&chunk[0]), obj_f64(&chunk[1]), obj_f64(&chunk[2]))
                        && let Some(sum) = first.checked_add(idx as i64)
                        && let Ok(cid) = u16::try_from(sum)
                    {
                        out.insert(cid, (w1, vx, vy));
                    }
                }
                i += 2;
            }
            Some(last_obj) => {
                if let (Some(last), Some(w1), Some(vx), Some(vy)) = (
                    obj_f64(last_obj).map(|v| v as i64),
                    arr.get(i + 2).and_then(obj_f64),
                    arr.get(i + 3).and_then(obj_f64),
                    arr.get(i + 4).and_then(obj_f64),
                ) {
                    let count = last.saturating_sub(first).saturating_add(1).clamp(0, 4096);
                    for offset in 0..count {
                        if let Some(sum) = first.checked_add(offset)
                            && let Ok(cid) = u16::try_from(sum)
                        {
                            out.insert(cid, (w1, vx, vy));
                        }
                    }
                }
                i += 5;
            }
            None => {
                i += 2;
            }
        }
    }
}

pub(super) fn decode_pdf_run(bytes: &[u8], font: Option<&FontInfo<'_>>) -> String {
    if let Some(f) = font {
        let decoded = f.decoder.decode_to_string(bytes);
        if !decoded.is_empty() {
            return strip_control_chars(&decoded);
        }
        if f.is_cid {
            return String::new();
        }
    }
    // Fallback: UTF-16BE with BOM or 2-byte CID UCS-2, else UTF-8 / Latin-1
    if bytes.starts_with(&[0xFE, 0xFF]) && bytes.len() >= 4 {
        let decoded: String = char::decode_utf16(
            bytes[2..]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_be_bytes(c)),
        )
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .filter(|&c| !c.is_control() || c == ' ' || c == '\t')
        .collect();
        return decoded;
    }
    if font.is_some_and(|f| f.is_cid) && bytes.len() >= 2 && bytes.len().is_multiple_of(2) {
        let decoded: String = char::decode_utf16(
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_be_bytes(c)),
        )
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
        if decoded.chars().all(|c| !c.is_control() || c == ' ') {
            return strip_control_chars(&decoded);
        }
    }
    match std::str::from_utf8(bytes) {
        Ok(s) => strip_control_chars(s),
        Err(_) => {
            let s: String = bytes.iter().map(|&b| char::from(b)).collect();
            strip_control_chars(&s)
        }
    }
}

pub(super) fn strip_control_chars(s: &str) -> String {
    s.chars()
        .filter(|&c| !c.is_control() || c == ' ' || c == '\t')
        .collect()
}

pub(super) fn estimate_text_advance(
    text: &str,
    font_size: f64,
    h_scale: f64,
    char_spacing: f64,
) -> f64 {
    let mut adv = 0.0;
    for ch in text.chars() {
        let em = if ch.is_ascii() { 0.54 } else { 1.0 };
        adv += (font_size * em + char_spacing) * h_scale;
    }
    adv
}
