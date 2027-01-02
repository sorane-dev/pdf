// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

/// Resolved PDF page viewport geometry honoring `/MediaBox`, `/CropBox`, `/Rotate`, and `/UserUnit`.
#[derive(Debug, Clone, Copy)]
pub(crate) struct PageGeometry {
    /// Viewport width in default user-space units (after `/Rotate`).
    pub view_width: f64,
    /// Viewport height in default user-space units (after `/Rotate`).
    pub view_height: f64,
    /// Physical page width in PDF points (`view_width * user_unit`).
    pub width_pt: f64,
    /// Physical page height in PDF points (`view_height * user_unit`).
    pub height_pt: f64,
    /// Affine transform from PDF default user space (Y-up) to SVG viewport space (Y-down, rotated).
    pub(super) page_to_svg: Mat,
}

/// Parse font size and fill RGB color from an AcroForm `/DA` (Default Appearance) string
/// (e.g. `"/Helv 11 Tf 0.1 0.2 0.8 rg"` or `"0 g /F1 9 Tf"`).
pub(super) fn parse_da_style(da: &str) -> (Option<f64>, [u8; 3]) {
    let mut font_size: Option<f64> = None;
    let mut rgb = [15u8, 23, 42];
    let tokens: Vec<&str> = da.split_whitespace().collect();
    for (idx, &tok) in tokens.iter().enumerate() {
        match tok {
            "Tf" if idx >= 1 => {
                if let Ok(sz) = tokens[idx - 1].parse::<f64>()
                    && sz.is_finite()
                    && sz >= 0.0
                {
                    font_size = Some(sz);
                }
            }
            "g" if idx >= 1 => {
                if let Ok(g) = tokens[idx - 1].parse::<f64>()
                    && g.is_finite()
                {
                    let v = unit_to_u8(g);
                    rgb = [v, v, v];
                }
            }
            "rg" if idx >= 3 => {
                if let (Ok(r), Ok(g), Ok(b)) = (
                    tokens[idx - 3].parse::<f64>(),
                    tokens[idx - 2].parse::<f64>(),
                    tokens[idx - 1].parse::<f64>(),
                ) && r.is_finite()
                    && g.is_finite()
                    && b.is_finite()
                {
                    rgb = [unit_to_u8(r), unit_to_u8(g), unit_to_u8(b)];
                }
            }
            "k" if idx >= 4 => {
                if let (Ok(c), Ok(m), Ok(y), Ok(k)) = (
                    tokens[idx - 4].parse::<f64>(),
                    tokens[idx - 3].parse::<f64>(),
                    tokens[idx - 2].parse::<f64>(),
                    tokens[idx - 1].parse::<f64>(),
                ) && c.is_finite()
                    && m.is_finite()
                    && y.is_finite()
                    && k.is_finite()
                {
                    rgb = cmyk_to_srgb(c, m, y, k);
                }
            }
            _ => {}
        }
    }
    (font_size, rgb)
}

pub(super) fn sanitize_link_uri(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2048 || trimmed.chars().any(|c| c.is_control()) {
        return None;
    }
    let lower = trimmed.to_ascii_lowercase();
    if lower.starts_with("https://") || lower.starts_with("http://") || lower.starts_with("mailto:")
    {
        Some(trimmed.to_owned())
    } else {
        None
    }
}

pub(super) fn resolve_dest_page_number(
    doc: &Document,
    dest: &Object,
    page_id_to_num: &BTreeMap<ObjectId, u32>,
) -> Option<u32> {
    let arr = match dest {
        Object::Array(a) => a,
        Object::Reference(id) => doc.get_object(*id).ok()?.as_array().ok()?,
        _ => return None,
    };
    let page_ref = arr.first()?.as_reference().ok()?;
    page_id_to_num.get(&page_ref).copied()
}

pub(super) fn extract_quad_points(doc: &Document, annot_dict: &Dictionary) -> Vec<[f64; 8]> {
    let Ok(arr) = annot_dict
        .get_deref(b"QuadPoints", doc)
        .and_then(Object::as_array)
    else {
        return Vec::new();
    };
    let nums: Vec<f64> = arr.iter().filter_map(obj_f64).collect();
    nums.as_chunks::<8>().0.iter().take(64).copied().collect()
}

pub(super) fn is_standard_annot_subtype(sub: &[u8]) -> bool {
    matches!(
        sub,
        b"Text"
            | b"Link"
            | b"FreeText"
            | b"Line"
            | b"Square"
            | b"Circle"
            | b"Polygon"
            | b"PolyLine"
            | b"Highlight"
            | b"Underline"
            | b"Squiggly"
            | b"StrikeOut"
            | b"Stamp"
            | b"Caret"
            | b"Ink"
            | b"Popup"
            | b"FileAttachment"
            | b"Widget"
            | b"Watermark"
            | b"Redact"
    )
}

pub(super) fn inherited_box(
    doc: &Document,
    page_id: ObjectId,
    key: &[u8],
) -> Option<(f64, f64, f64, f64)> {
    let mut current = Some(page_id);
    let mut hops = 0usize;
    while let Some(id) = current {
        if hops >= 16 {
            break;
        }
        hops += 1;
        let dict = doc.get_dictionary(id).ok()?;
        if let Ok(arr) = dict.get_deref(key, doc).and_then(Object::as_array)
            && arr.len() == 4
            && let (Some(x0), Some(y0), Some(x1), Some(y1)) = (
                obj_f64(&arr[0]),
                obj_f64(&arr[1]),
                obj_f64(&arr[2]),
                obj_f64(&arr[3]),
            )
        {
            return Some((x0.min(x1), y0.min(y1), x0.max(x1), y0.max(y1)));
        }
        current = dict.get(b"Parent").and_then(Object::as_reference).ok();
    }
    None
}

pub(super) fn inherited_rotate(doc: &Document, page_id: ObjectId) -> i64 {
    let mut current = Some(page_id);
    let mut hops = 0usize;
    while let Some(id) = current {
        if hops >= 16 {
            break;
        }
        hops += 1;
        let Ok(dict) = doc.get_dictionary(id) else {
            break;
        };
        if let Ok(rot) = dict.get_deref(b"Rotate", doc).and_then(Object::as_i64) {
            let norm = rot.rem_euclid(360);
            return match norm {
                90 | 180 | 270 => norm,
                _ => 0,
            };
        }
        current = dict.get(b"Parent").and_then(Object::as_reference).ok();
    }
    0
}

pub(crate) fn page_geometry(doc: &Document, page_id: ObjectId) -> PageGeometry {
    let media = inherited_box(doc, page_id, b"MediaBox").unwrap_or((0.0, 0.0, 595.28, 841.89));
    // ISO 32000-1 §14.11.2.1: CropBox defaults to MediaBox and is clipped to MediaBox.
    let (x0, y0, x1, y1) = match inherited_box(doc, page_id, b"CropBox") {
        Some((cx0, cy0, cx1, cy1)) => {
            let ix0 = cx0.max(media.0);
            let iy0 = cy0.max(media.1);
            let ix1 = cx1.min(media.2);
            let iy1 = cy1.min(media.3);
            if ix1 - ix0 >= 1.0 && iy1 - iy0 >= 1.0 {
                (ix0, iy0, ix1, iy1)
            } else {
                media
            }
        }
        None => media,
    };
    let bw = (x1 - x0).abs().clamp(36.0, 14_400.0);
    let bh = (y1 - y0).abs().clamp(36.0, 14_400.0);
    let x1_eff = x0 + bw;
    let y1_eff = y0 + bh;

    let rotate = inherited_rotate(doc, page_id);
    let (view_width, view_height, page_to_svg) = match rotate {
        90 => (bh, bw, Mat([0.0, 1.0, 1.0, 0.0, -y0, -x0])),
        180 => (bw, bh, Mat([-1.0, 0.0, 0.0, 1.0, x1_eff, -y0])),
        270 => (bh, bw, Mat([0.0, -1.0, -1.0, 0.0, y1_eff, x1_eff])),
        _ => (bw, bh, Mat([1.0, 0.0, 0.0, -1.0, -x0, y1_eff])),
    };

    let user_unit = doc
        .get_dictionary(page_id)
        .ok()
        .and_then(|d| d.get_deref(b"UserUnit", doc).ok())
        .and_then(obj_f64)
        .filter(|&u| u > 0.0 && u.is_finite())
        .map_or(1.0, |u| u.clamp(0.01, 75_000.0));

    PageGeometry {
        view_width,
        view_height,
        width_pt: view_width * user_unit,
        height_pt: view_height * user_unit,
        page_to_svg,
    }
}

impl<'a> PageRenderer<'a, '_> {
    pub(super) fn render_page_annotations(
        &mut self,
        page_id: ObjectId,
        page_resources: Option<&'a Dictionary>,
        page_fonts: FontScope<'a, '_>,
        page_id_to_num: &BTreeMap<ObjectId, u32>,
    ) {
        let Ok(page_dict) = self.doc.get_dictionary(page_id) else {
            return;
        };
        let Ok(annots) = page_dict
            .get_deref(b"Annots", self.doc)
            .and_then(Object::as_array)
        else {
            return;
        };
        let acroform = self
            .doc
            .catalog()
            .ok()
            .and_then(|c| c.get_deref(b"AcroForm", self.doc).ok())
            .and_then(|o| o.as_dict().ok());
        let acroform_dr = acroform
            .and_then(|af| af.get_deref(b"DR", self.doc).ok())
            .and_then(|o| o.as_dict().ok());
        let mut acroform_fonts_cache: Option<BTreeMap<Vec<u8>, FontInfo<'a>>> = None;

        for annot_ref in annots.iter().take(MAX_ANNOTS_PER_PAGE) {
            let Ok(annot_dict) = self
                .doc
                .dereference(annot_ref)
                .and_then(|(_, o)| o.as_dict())
            else {
                continue;
            };
            if let Ok(oc_obj) = annot_dict.get(b"OC")
                && !self.ocg.is_oc_visible(self.doc, oc_obj)
            {
                continue;
            }
            // Skip Hidden (bit 2 = 0x02) or NoView (bit 6 = 0x20) annotations, and unknown subtypes
            // with Invisible (bit 1 = 0x01) set (ISO 32000-1 Table 165).
            let flags = annot_dict
                .get_deref(b"F", self.doc)
                .and_then(Object::as_i64)
                .unwrap_or(0);
            if (flags & 0x02) != 0 || (flags & 0x20) != 0 {
                continue;
            }
            if (flags & 0x01) != 0 {
                let is_standard = annot_dict
                    .get_deref(b"Subtype", self.doc)
                    .and_then(Object::as_name)
                    .is_ok_and(is_standard_annot_subtype);
                if !is_standard {
                    continue;
                }
            }
            let Ok(rect_arr) = annot_dict
                .get_deref(b"Rect", self.doc)
                .and_then(Object::as_array)
            else {
                continue;
            };
            if rect_arr.len() != 4 {
                continue;
            }
            let (Some(rx0), Some(ry0), Some(rx1), Some(ry1)) = (
                obj_f64(&rect_arr[0]),
                obj_f64(&rect_arr[1]),
                obj_f64(&rect_arr[2]),
                obj_f64(&rect_arr[3]),
            ) else {
                continue;
            };
            let rect_w = (rx1 - rx0).abs();
            let rect_h = (ry1 - ry0).abs();
            if !rect_w.is_finite() || !rect_h.is_finite() || rect_w < 0.01 || rect_h < 0.01 {
                continue;
            }

            let subtype = annot_dict
                .get_deref(b"Subtype", self.doc)
                .and_then(Object::as_name)
                .ok();

            let ap_stream_opt = annot_dict
                .get_deref(b"AP", self.doc)
                .and_then(Object::as_dict)
                .ok()
                .and_then(|ap_dict| ap_dict.get_deref(b"N", self.doc).ok())
                .and_then(|normal_ap| match normal_ap {
                    Object::Stream(s) => Some(s),
                    Object::Dictionary(sub) => {
                        let name = annot_dict
                            .get_deref(b"AS", self.doc)
                            .and_then(Object::as_name)
                            .ok()?;
                        sub.get_deref(name, self.doc)
                            .and_then(Object::as_stream)
                            .ok()
                    }
                    _ => None,
                });

            if let Some(ap_stream) = ap_stream_opt {
                let (bx0, by0, bx1, by1) = ap_stream
                    .dict
                    .get_deref(b"BBox", self.doc)
                    .and_then(Object::as_array)
                    .ok()
                    .filter(|a| a.len() == 4)
                    .and_then(|a| {
                        Some((
                            obj_f64(&a[0])?,
                            obj_f64(&a[1])?,
                            obj_f64(&a[2])?,
                            obj_f64(&a[3])?,
                        ))
                    })
                    .unwrap_or((0.0, 0.0, rect_w, rect_h));
                let ap_matrix = ap_stream
                    .dict
                    .get_deref(b"Matrix", self.doc)
                    .and_then(Object::as_array)
                    .ok()
                    .and_then(|arr| operands_mat(arr))
                    .unwrap_or_else(Mat::identity);

                // ISO 32000-1 §12.5.5: transform /BBox by /Matrix first, then map the transformed
                // bounding box into the annotation /Rect.
                let corners = [
                    ap_matrix.apply(bx0, by0),
                    ap_matrix.apply(bx1, by0),
                    ap_matrix.apply(bx1, by1),
                    ap_matrix.apply(bx0, by1),
                ];
                let mut tx_min = f64::INFINITY;
                let mut tx_max = f64::NEG_INFINITY;
                let mut ty_min = f64::INFINITY;
                let mut ty_max = f64::NEG_INFINITY;
                for (cx, cy) in corners {
                    tx_min = tx_min.min(cx);
                    tx_max = tx_max.max(cx);
                    ty_min = ty_min.min(cy);
                    ty_max = ty_max.max(cy);
                }
                let tbw = (tx_max - tx_min).abs().max(1e-4);
                let tbh = (ty_max - ty_min).abs().max(1e-4);
                let sx = rect_w / tbw;
                let sy = rect_h / tbh;
                let x_min = rx0.min(rx1);
                let y_min = ry0.min(ry1);
                let x_max = rx0.max(rx1);
                let y_max = ry0.max(ry1);

                let saved = self.state.clone();
                self.state = GraphicsState::default();
                // Clip annotation appearance stream to /Rect in page user space.
                self.push_clip_rect(x_min, y_min, x_max, y_max);
                let map_to_rect = Mat([sx, 0.0, 0.0, sy, x_min - tx_min * sx, y_min - ty_min * sy]);
                self.state.ctm = map_to_rect.mul(ap_matrix);
                let own_res = ap_stream
                    .dict
                    .get_deref(b"Resources", self.doc)
                    .and_then(Object::as_dict)
                    .ok();
                let ap_res = own_res.or(acroform_dr).or(page_resources);
                if let Some(bytes) =
                    self.decompress_stream_with_budget(ap_stream, None, MAX_PAGE_CONTENT_BYTES)
                {
                    if let Some(own) = own_res {
                        self.run_stream_with_own_res(&bytes, Some(own), ap_res, page_fonts, 1);
                    } else if let Some(dr) = acroform_dr {
                        let dr_fonts = acroform_fonts_cache
                            .get_or_insert_with(|| build_font_map(self.doc, Some(dr)));
                        if dr_fonts.is_empty() {
                            self.run_stream(&bytes, ap_res, page_fonts, 1);
                        } else {
                            let scope = FontScope::child(dr_fonts, &page_fonts);
                            self.run_stream(&bytes, ap_res, scope, 1);
                        }
                    } else {
                        self.run_stream(&bytes, ap_res, page_fonts, 1);
                    }
                }
                self.state = saved;
            } else if let Some(sub) = subtype {
                self.render_synthesized_annotation(annot_dict, acroform, sub, rx0, ry0, rx1, ry1);
            }

            if subtype == Some(b"Link") {
                self.emit_link_annotation(annot_dict, rx0, ry0, rx1, ry1, page_id_to_num);
            }
        }
    }

    /// Emit a Strict-CSP-safe SVG `<a>` overlay for `/Subtype /Link` (internal `#pdf-page-N`
    /// destinations and allowlisted `https:`/`http:`/`mailto:` URIs only).
    fn emit_link_annotation(
        &mut self,
        annot_dict: &Dictionary,
        rx0: f64,
        ry0: f64,
        rx1: f64,
        ry1: f64,
        page_id_to_num: &BTreeMap<ObjectId, u32>,
    ) {
        let mut internal_page: Option<u32> = None;
        let mut external_uri: Option<String> = None;

        if let Ok(dest) = annot_dict.get_deref(b"Dest", self.doc) {
            internal_page = resolve_dest_page_number(self.doc, dest, page_id_to_num);
        }
        if internal_page.is_none()
            && let Ok(action) = annot_dict
                .get_deref(b"A", self.doc)
                .and_then(Object::as_dict)
        {
            match action
                .get_deref(b"S", self.doc)
                .and_then(Object::as_name)
                .ok()
            {
                Some(b"GoTo") => {
                    if let Ok(d) = action.get_deref(b"D", self.doc) {
                        internal_page = resolve_dest_page_number(self.doc, d, page_id_to_num);
                    }
                }
                Some(b"URI") => {
                    if let Ok(u) = action.get_deref(b"URI", self.doc)
                        && let Some(raw) = decode_pdf_text_string(u)
                    {
                        external_uri = sanitize_link_uri(&raw);
                    }
                }
                _ => {}
            }
        }

        let (p0, p1, p2, p3) = (
            self.geom.page_to_svg.apply(rx0, ry0),
            self.geom.page_to_svg.apply(rx1, ry0),
            self.geom.page_to_svg.apply(rx1, ry1),
            self.geom.page_to_svg.apply(rx0, ry1),
        );

        if let Some(pnum) = internal_page {
            let _ = writeln!(
                self.body,
                r##"<a href="#pdf-page-{pnum}"><polygon points="{:.2},{:.2} {:.2},{:.2} {:.2},{:.2} {:.2},{:.2}" fill="transparent"/></a>"##,
                p0.0, p0.1, p1.0, p1.1, p2.0, p2.1, p3.0, p3.1
            );
        } else if let Some(uri) = external_uri {
            let _ = writeln!(
                self.body,
                r#"<a href="{}" target="_blank" rel="noopener noreferrer"><polygon points="{:.2},{:.2} {:.2},{:.2} {:.2},{:.2} {:.2},{:.2}" fill="transparent"/></a>"#,
                escape_xml(&uri),
                p0.0,
                p0.1,
                p1.0,
                p1.1,
                p2.0,
                p2.1,
                p3.0,
                p3.1
            );
        }
    }

    /// Synthesize a visual representation for standard annotations lacking an `/AP /N` stream
    /// (`/Highlight`, `/Underline`, `/StrikeOut`, `/Square`, `/Circle`, `/FreeText`, `/Widget`).
    #[allow(clippy::too_many_arguments)]
    fn render_synthesized_annotation(
        &mut self,
        annot_dict: &Dictionary,
        acroform: Option<&Dictionary>,
        subtype: &[u8],
        rx0: f64,
        ry0: f64,
        rx1: f64,
        ry1: f64,
    ) {
        let color_rgb = |key: &[u8]| -> Option<[u8; 3]> {
            let arr = annot_dict
                .get_deref(key, self.doc)
                .and_then(Object::as_array)
                .ok()?;
            operands_auto_color(arr)
        };

        let min_x = rx0.min(rx1);
        let max_x = rx0.max(rx1);
        let min_y = ry0.min(ry1);
        let max_y = ry0.max(ry1);

        match subtype {
            b"Highlight" => {
                let [r, g, b] = color_rgb(b"C").unwrap_or([255, 235, 59]);
                let quads = extract_quad_points(self.doc, annot_dict);
                if quads.is_empty() {
                    let (p0, p1, p2, p3) = (
                        self.geom.page_to_svg.apply(min_x, min_y),
                        self.geom.page_to_svg.apply(max_x, min_y),
                        self.geom.page_to_svg.apply(max_x, max_y),
                        self.geom.page_to_svg.apply(min_x, max_y),
                    );
                    let _ = writeln!(
                        self.body,
                        r#"<polygon points="{:.2},{:.2} {:.2},{:.2} {:.2},{:.2} {:.2},{:.2}" fill="rgb({r},{g},{b})" fill-opacity="0.35" class="bm-multiply"/>"#,
                        p0.0, p0.1, p1.0, p1.1, p2.0, p2.1, p3.0, p3.1
                    );
                } else {
                    for q in quads {
                        let p0 = self.geom.page_to_svg.apply(q[0], q[1]);
                        let p1 = self.geom.page_to_svg.apply(q[2], q[3]);
                        let p2 = self.geom.page_to_svg.apply(q[6], q[7]);
                        let p3 = self.geom.page_to_svg.apply(q[4], q[5]);
                        let _ = writeln!(
                            self.body,
                            r#"<polygon points="{:.2},{:.2} {:.2},{:.2} {:.2},{:.2} {:.2},{:.2}" fill="rgb({r},{g},{b})" fill-opacity="0.35" class="bm-multiply"/>"#,
                            p0.0, p0.1, p1.0, p1.1, p2.0, p2.1, p3.0, p3.1
                        );
                    }
                }
            }
            b"Underline" | b"StrikeOut" => {
                let is_strike = subtype == b"StrikeOut";
                let [r, g, b] = color_rgb(b"C").unwrap_or(if is_strike {
                    [220, 38, 38]
                } else {
                    [37, 99, 235]
                });
                let y_line = if is_strike {
                    (min_y + max_y) * 0.5
                } else {
                    min_y + 1.0
                };
                let p0 = self.geom.page_to_svg.apply(min_x, y_line);
                let p1 = self.geom.page_to_svg.apply(max_x, y_line);
                let _ = writeln!(
                    self.body,
                    r#"<line x1="{:.2}" y1="{:.2}" x2="{:.2}" y2="{:.2}" stroke="rgb({r},{g},{b})" stroke-width="1.00"/>"#,
                    p0.0, p0.1, p1.0, p1.1
                );
            }
            b"Square" => {
                let [sr, sg, sb] = color_rgb(b"C").unwrap_or([0, 0, 0]);
                let (p0, p1, p2, p3) = (
                    self.geom.page_to_svg.apply(min_x, min_y),
                    self.geom.page_to_svg.apply(max_x, min_y),
                    self.geom.page_to_svg.apply(max_x, max_y),
                    self.geom.page_to_svg.apply(min_x, max_y),
                );
                let _ = write!(
                    self.body,
                    r#"<polygon points="{:.2},{:.2} {:.2},{:.2} {:.2},{:.2} {:.2},{:.2}" fill=""#,
                    p0.0, p0.1, p1.0, p1.1, p2.0, p2.1, p3.0, p3.1
                );
                if let Some([fr, fg, fb]) = color_rgb(b"IC") {
                    let _ = write!(self.body, "rgb({fr},{fg},{fb})");
                } else {
                    self.body.push_str("none");
                }
                let _ = writeln!(
                    self.body,
                    r#"" stroke="rgb({sr},{sg},{sb})" stroke-width="1.00"/>"#
                );
            }
            b"Circle" => {
                let [sr, sg, sb] = color_rgb(b"C").unwrap_or([0, 0, 0]);
                let c = self
                    .geom
                    .page_to_svg
                    .apply((min_x + max_x) * 0.5, (min_y + max_y) * 0.5);
                let ex = self.geom.page_to_svg.apply(max_x, (min_y + max_y) * 0.5);
                let ey = self.geom.page_to_svg.apply((min_x + max_x) * 0.5, max_y);
                let rx = (ex.0 - c.0).hypot(ex.1 - c.1).max(0.5);
                let ry = (ey.0 - c.0).hypot(ey.1 - c.1).max(0.5);
                let _ = write!(
                    self.body,
                    r#"<ellipse cx="{:.2}" cy="{:.2}" rx="{rx:.2}" ry="{ry:.2}" fill=""#,
                    c.0, c.1
                );
                if let Some([fr, fg, fb]) = color_rgb(b"IC") {
                    let _ = write!(self.body, "rgb({fr},{fg},{fb})");
                } else {
                    self.body.push_str("none");
                }
                let _ = writeln!(
                    self.body,
                    r#"" stroke="rgb({sr},{sg},{sb})" stroke-width="1.00"/>"#
                );
            }
            b"FreeText" => {
                if let Some([r, g, b]) = color_rgb(b"C") {
                    let (p0, p1, p2, p3) = (
                        self.geom.page_to_svg.apply(min_x, min_y),
                        self.geom.page_to_svg.apply(max_x, min_y),
                        self.geom.page_to_svg.apply(max_x, max_y),
                        self.geom.page_to_svg.apply(min_x, max_y),
                    );
                    let _ = writeln!(
                        self.body,
                        r#"<polygon points="{:.2},{:.2} {:.2},{:.2} {:.2},{:.2} {:.2},{:.2}" fill="rgb({r},{g},{b})" stroke="none"/>"#,
                        p0.0, p0.1, p1.0, p1.1, p2.0, p2.1, p3.0, p3.1
                    );
                }
                if let Ok(contents_obj) = annot_dict.get_deref(b"Contents", self.doc)
                    && let Some(text) = decode_pdf_text_string(contents_obj)
                    && !text.trim().is_empty()
                {
                    let fsz = ((max_y - min_y) * 0.65).clamp(7.0, 14.0);
                    let pos = self.geom.page_to_svg.apply(
                        min_x + 2.0,
                        min_y + (max_y - min_y - fsz) * 0.5 + fsz * 0.15,
                    );
                    let _ = writeln!(
                        self.body,
                        r#"<text x="{:.2}" y="{:.2}" font-size="{fsz:.2}" fill="rgb(15,23,42)">{}</text>"#,
                        pos.0,
                        pos.1,
                        escape_xml(text.trim())
                    );
                }
            }
            b"Widget" => {
                let parent = annot_dict
                    .get_deref(b"Parent", self.doc)
                    .and_then(Object::as_dict)
                    .ok();
                let inherited_field = |key: &[u8]| {
                    annot_dict
                        .get_deref(key, self.doc)
                        .ok()
                        .or_else(|| parent.and_then(|p| p.get_deref(key, self.doc).ok()))
                };
                let ft = inherited_field(b"FT").and_then(|o| o.as_name().ok());
                let v_obj = inherited_field(b"V");
                let ff = inherited_field(b"Ff")
                    .and_then(|o| o.as_i64().ok())
                    .unwrap_or(0);
                let quadding = inherited_field(b"Q")
                    .or_else(|| acroform.and_then(|af| af.get_deref(b"Q", self.doc).ok()))
                    .and_then(|o| o.as_i64().ok())
                    .unwrap_or(0);
                let da_str = inherited_field(b"DA")
                    .or_else(|| acroform.and_then(|af| af.get_deref(b"DA", self.doc).ok()))
                    .and_then(decode_pdf_text_string);
                let (da_font_size, da_rgb) = da_str
                    .as_deref()
                    .map(parse_da_style)
                    .unwrap_or((None, [15, 23, 42]));
                let mk = annot_dict
                    .get_deref(b"MK", self.doc)
                    .and_then(Object::as_dict)
                    .ok();
                let bg_rgb = mk
                    .and_then(|m| m.get_deref(b"BG", self.doc).ok())
                    .and_then(|o| o.as_array().ok())
                    .and_then(|a| operands_auto_color(a));
                let bc_rgb = mk
                    .and_then(|m| m.get_deref(b"BC", self.doc).ok())
                    .and_then(|o| o.as_array().ok())
                    .and_then(|a| operands_auto_color(a));
                let border_w = annot_dict
                    .get_deref(b"BS", self.doc)
                    .and_then(Object::as_dict)
                    .ok()
                    .and_then(|bs| bs.get_deref(b"W", self.doc).ok())
                    .and_then(obj_f64)
                    .unwrap_or(1.0)
                    .clamp(0.0, 6.0);

                let is_btn = ft == Some(b"Btn");
                let is_pushbutton = is_btn && (ff & (1 << 16)) != 0;
                let is_radio = is_btn && !is_pushbutton && (ff & (1 << 15)) != 0;

                // Paint /MK background (/BG) & border (/BC)
                if is_radio {
                    let cx = (min_x + max_x) * 0.5;
                    let cy = (min_y + max_y) * 0.5;
                    let rx = ((max_x - min_x) * 0.5).max(1.0);
                    let ry = ((max_y - min_y) * 0.5).max(1.0);
                    let center = self.geom.page_to_svg.apply(cx, cy);
                    let [sr, sg, sb] = bc_rgb.unwrap_or([71, 85, 105]);
                    let sw = border_w.max(0.75);
                    let _ = write!(
                        self.body,
                        r#"<ellipse cx="{:.2}" cy="{:.2}" rx="{rx:.2}" ry="{ry:.2}" fill=""#,
                        center.0, center.1
                    );
                    if let Some([r, g, b]) = bg_rgb {
                        let _ = write!(self.body, "rgb({r},{g},{b})");
                    } else {
                        self.body.push_str("none");
                    }
                    let _ = writeln!(
                        self.body,
                        r#"" stroke="rgb({sr},{sg},{sb})" stroke-width="{sw:.2}"/>"#
                    );
                } else if bg_rgb.is_some() || bc_rgb.is_some() || is_pushbutton {
                    let (p0, p1, p2, p3) = (
                        self.geom.page_to_svg.apply(min_x, min_y),
                        self.geom.page_to_svg.apply(max_x, min_y),
                        self.geom.page_to_svg.apply(max_x, max_y),
                        self.geom.page_to_svg.apply(min_x, max_y),
                    );
                    let eff_bg = bg_rgb.or_else(|| is_pushbutton.then_some([226, 232, 240]));
                    let eff_bc = bc_rgb
                        .or_else(|| is_pushbutton.then_some([100, 116, 139]))
                        .filter(|_| border_w > 0.0);
                    let _ = write!(
                        self.body,
                        r#"<polygon points="{:.2},{:.2} {:.2},{:.2} {:.2},{:.2} {:.2},{:.2}" fill=""#,
                        p0.0, p0.1, p1.0, p1.1, p2.0, p2.1, p3.0, p3.1
                    );
                    if let Some([r, g, b]) = eff_bg {
                        let _ = write!(self.body, "rgb({r},{g},{b})");
                    } else {
                        self.body.push_str("none");
                    }
                    if let Some([r, g, b]) = eff_bc {
                        let _ = writeln!(
                            self.body,
                            r#"" stroke="rgb({r},{g},{b})" stroke-width="{border_w:.2}"/>"#
                        );
                    } else {
                        self.body.push_str(r#"" stroke="none"/>"#);
                        self.body.push('\n');
                    }
                }

                let [tr, tg, tb] = da_rgb;
                let (anchor, text_x) = match quadding {
                    1 => ("middle", (min_x + max_x) * 0.5),
                    2 => ("end", (max_x - 2.0).max(min_x)),
                    _ => ("start", (min_x + 2.0).min(max_x)),
                };

                match ft {
                    Some(b"Tx") => {
                        if let Some(vo) = v_obj
                            && let Some(raw_val) = decode_pdf_text_string(vo)
                            && !raw_val.is_empty()
                        {
                            let is_multiline = (ff & (1 << 12)) != 0;
                            let is_password = (ff & (1 << 13)) != 0;
                            let display_val = if is_password {
                                "\u{2022}".repeat(raw_val.chars().count())
                            } else {
                                raw_val
                            };
                            if is_multiline {
                                let fsz = da_font_size
                                    .filter(|&s| s > 0.5)
                                    .unwrap_or(10.0)
                                    .clamp(6.0, 24.0);
                                let line_h = fsz * 1.25;
                                let mut cur_y = max_y - fsz - 2.0;
                                for line in display_val.replace("\r\n", "\n").split(['\n', '\r']) {
                                    if cur_y < min_y - 1.0 {
                                        break;
                                    }
                                    if !line.is_empty() {
                                        let pos = self.geom.page_to_svg.apply(text_x, cur_y);
                                        let _ = writeln!(
                                            self.body,
                                            r#"<text x="{:.2}" y="{:.2}" font-size="{fsz:.2}" text-anchor="{anchor}" fill="rgb({tr},{tg},{tb})">{}</text>"#,
                                            pos.0,
                                            pos.1,
                                            escape_xml(line)
                                        );
                                    }
                                    cur_y -= line_h;
                                }
                            } else if !display_val.trim().is_empty() {
                                let fsz = da_font_size
                                    .filter(|&s| s > 0.5)
                                    .unwrap_or_else(|| ((max_y - min_y) * 0.65).clamp(7.0, 13.0))
                                    .clamp(6.0, 36.0);
                                let pos = self
                                    .geom
                                    .page_to_svg
                                    .apply(text_x, min_y + (max_y - min_y) * 0.25);
                                let _ = writeln!(
                                    self.body,
                                    r#"<text x="{:.2}" y="{:.2}" font-size="{fsz:.2}" text-anchor="{anchor}" fill="rgb({tr},{tg},{tb})">{}</text>"#,
                                    pos.0,
                                    pos.1,
                                    escape_xml(display_val.trim())
                                );
                            }
                        }
                    }
                    Some(b"Ch") => {
                        let is_combo = (ff & (1 << 17)) != 0;
                        let selected: Vec<String> = match v_obj {
                            Some(Object::Array(arr)) => arr
                                .iter()
                                .filter_map(|item| {
                                    let resolved =
                                        self.doc.dereference(item).map(|(_, o)| o).unwrap_or(item);
                                    decode_pdf_text_string(resolved)
                                })
                                .collect(),
                            Some(other) => decode_pdf_text_string(other).into_iter().collect(),
                            None => Vec::new(),
                        };
                        let fsz = da_font_size
                            .filter(|&s| s > 0.5)
                            .unwrap_or_else(|| {
                                if is_combo {
                                    ((max_y - min_y) * 0.65).clamp(7.0, 13.0)
                                } else {
                                    10.0
                                }
                            })
                            .clamp(6.0, 24.0);
                        if !is_combo
                            && let Some(Object::Array(opt_arr)) = inherited_field(b"Opt")
                            && !opt_arr.is_empty()
                        {
                            // ListBox: render option rows with highlight on selected entries
                            let line_h = fsz * 1.25;
                            let mut cur_y = max_y - fsz - 2.0;
                            for opt in opt_arr.iter().take(64) {
                                if cur_y < min_y - 1.0 {
                                    break;
                                }
                                let opt_res =
                                    self.doc.dereference(opt).map(|(_, o)| o).unwrap_or(opt);
                                let (export_val, display_val) = match opt_res {
                                    Object::Array(pair) if pair.len() >= 2 => {
                                        let e =
                                            decode_pdf_text_string(&pair[0]).unwrap_or_default();
                                        let d = decode_pdf_text_string(&pair[1])
                                            .unwrap_or_else(|| e.clone());
                                        (e, d)
                                    }
                                    other => {
                                        let s = decode_pdf_text_string(other).unwrap_or_default();
                                        (s.clone(), s)
                                    }
                                };
                                let is_sel = selected
                                    .iter()
                                    .any(|s| s == &export_val || s == &display_val);
                                if is_sel {
                                    let row_top = (cur_y + fsz).min(max_y);
                                    let row_bot = (cur_y - fsz * 0.25).max(min_y);
                                    let (p0, p1, p2, p3) = (
                                        self.geom.page_to_svg.apply(min_x, row_bot),
                                        self.geom.page_to_svg.apply(max_x, row_bot),
                                        self.geom.page_to_svg.apply(max_x, row_top),
                                        self.geom.page_to_svg.apply(min_x, row_top),
                                    );
                                    let _ = writeln!(
                                        self.body,
                                        r#"<polygon points="{:.2},{:.2} {:.2},{:.2} {:.2},{:.2} {:.2},{:.2}" fill="rgb(191,219,254)" stroke="none"/>"#,
                                        p0.0, p0.1, p1.0, p1.1, p2.0, p2.1, p3.0, p3.1
                                    );
                                }
                                let pos = self.geom.page_to_svg.apply(text_x, cur_y);
                                let _ = writeln!(
                                    self.body,
                                    r#"<text x="{:.2}" y="{:.2}" font-size="{fsz:.2}" text-anchor="{anchor}" fill="rgb({tr},{tg},{tb})">{}</text>"#,
                                    pos.0,
                                    pos.1,
                                    escape_xml(display_val.trim())
                                );
                                cur_y -= line_h;
                            }
                        } else if let Some(first) =
                            selected.first().filter(|s| !s.trim().is_empty())
                        {
                            let pos = self
                                .geom
                                .page_to_svg
                                .apply(text_x, min_y + (max_y - min_y) * 0.25);
                            let _ = writeln!(
                                self.body,
                                r#"<text x="{:.2}" y="{:.2}" font-size="{fsz:.2}" text-anchor="{anchor}" fill="rgb({tr},{tg},{tb})">{}</text>"#,
                                pos.0,
                                pos.1,
                                escape_xml(first.trim())
                            );
                        }
                        if is_combo && (max_x - min_x) > 12.0 {
                            let cx = max_x - 6.0;
                            let cy = (min_y + max_y) * 0.5;
                            let p0 = self.geom.page_to_svg.apply(cx - 2.5, cy + 1.5);
                            let p1 = self.geom.page_to_svg.apply(cx, cy - 1.5);
                            let p2 = self.geom.page_to_svg.apply(cx + 2.5, cy + 1.5);
                            let _ = writeln!(
                                self.body,
                                r#"<path d="M{:.2} {:.2} L{:.2} {:.2} L{:.2} {:.2}" fill="none" stroke="rgb(71,85,105)" stroke-width="1.00" stroke-linecap="round"/>"#,
                                p0.0, p0.1, p1.0, p1.1, p2.0, p2.1
                            );
                        }
                    }
                    Some(b"Btn") => {
                        if is_pushbutton {
                            if let Some(caption) = mk
                                .and_then(|m| m.get_deref(b"CA", self.doc).ok())
                                .and_then(decode_pdf_text_string)
                                .filter(|s| !s.trim().is_empty())
                            {
                                let fsz = da_font_size
                                    .filter(|&s| s > 0.5)
                                    .unwrap_or_else(|| ((max_y - min_y) * 0.55).clamp(7.0, 13.0))
                                    .clamp(6.0, 24.0);
                                let pos = self.geom.page_to_svg.apply(
                                    (min_x + max_x) * 0.5,
                                    min_y + (max_y - min_y - fsz * 0.7) * 0.5,
                                );
                                let _ = writeln!(
                                    self.body,
                                    r#"<text x="{:.2}" y="{:.2}" font-size="{fsz:.2}" text-anchor="middle" fill="rgb({tr},{tg},{tb})">{}</text>"#,
                                    pos.0,
                                    pos.1,
                                    escape_xml(caption.trim())
                                );
                            }
                        } else {
                            let checked = annot_dict
                                .get_deref(b"AS", self.doc)
                                .and_then(Object::as_name)
                                .ok()
                                .or_else(|| v_obj.and_then(|o| o.as_name().ok()))
                                .is_some_and(|n| !n.eq_ignore_ascii_case(b"Off"));
                            if checked {
                                if is_radio {
                                    let cx = (min_x + max_x) * 0.5;
                                    let cy = (min_y + max_y) * 0.5;
                                    let r = ((max_x - min_x).min(max_y - min_y) * 0.26).max(1.2);
                                    let center = self.geom.page_to_svg.apply(cx, cy);
                                    let _ = writeln!(
                                        self.body,
                                        r#"<circle cx="{:.2}" cy="{:.2}" r="{r:.2}" fill="rgb({tr},{tg},{tb})"/>"#,
                                        center.0, center.1
                                    );
                                } else {
                                    let p0 = self.geom.page_to_svg.apply(
                                        min_x + (max_x - min_x) * 0.2,
                                        min_y + (max_y - min_y) * 0.5,
                                    );
                                    let p1 = self.geom.page_to_svg.apply(
                                        min_x + (max_x - min_x) * 0.42,
                                        min_y + (max_y - min_y) * 0.22,
                                    );
                                    let p2 = self.geom.page_to_svg.apply(
                                        min_x + (max_x - min_x) * 0.82,
                                        min_y + (max_y - min_y) * 0.78,
                                    );
                                    let _ = writeln!(
                                        self.body,
                                        r#"<path d="M{:.2} {:.2} L{:.2} {:.2} L{:.2} {:.2}" fill="none" stroke="rgb({tr},{tg},{tb})" stroke-width="1.50" stroke-linecap="round" stroke-linejoin="round"/>"#,
                                        p0.0, p0.1, p1.0, p1.1, p2.0, p2.1
                                    );
                                }
                            }
                        }
                    }
                    _ => {}
                }
            }
            _ => {}
        }
    }
}
