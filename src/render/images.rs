// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

/// Render a single 1-based page from a loaded `lopdf::Document` to a standalone SVG.
pub(crate) fn render_single_page(
    doc: &Document,
    page_num: u32,
    page_id: ObjectId,
) -> Option<PdfRenderedPage> {
    let page_id_to_num: BTreeMap<ObjectId, u32> = doc
        .get_pages()
        .into_iter()
        .map(|(num, id)| (id, num))
        .collect();
    let fonts = build_font_map_for_page(doc, page_id);
    let font_list = [fonts];
    let pages = [(page_num, page_id)];
    let font_buffers = load_embedded_font_buffers_for_pages(doc, &pages, &font_list);
    let embedded_fonts = parse_embedded_fonts(&font_buffers);
    let ocg = OcgState::from_document(doc);
    render_page_with_cache(
        doc,
        page_num,
        page_id,
        &font_list[0],
        &embedded_fonts,
        &ocg,
        &page_id_to_num,
    )
}

impl<'a> PageRenderer<'a, '_> {
    pub(super) fn render_page_annotations(
        &mut self,
        page_id: ObjectId,
        page_resources: Option<&'a Dictionary>,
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
        let acroform_dr = self
            .doc
            .catalog()
            .ok()
            .and_then(|c| c.get_deref(b"AcroForm", self.doc).ok())
            .and_then(|o| o.as_dict().ok())
            .and_then(|af| af.get_deref(b"DR", self.doc).ok())
            .and_then(|o| o.as_dict().ok());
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
            let flags = annot_dict.get(b"F").and_then(Object::as_i64).unwrap_or(0);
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
                let ap_res = ap_stream
                    .dict
                    .get_deref(b"Resources", self.doc)
                    .and_then(Object::as_dict)
                    .ok()
                    .or(acroform_dr)
                    .or(page_resources);
                let ap_fonts = build_font_map(self.doc, ap_res);
                if let Some(bytes) =
                    self.decompress_stream_with_budget(ap_stream, None, MAX_PAGE_CONTENT_BYTES)
                {
                    self.run_stream(&bytes, ap_res, &ap_fonts, 1);
                }
                self.state = saved;
            } else if let Some(sub) = subtype {
                self.render_synthesized_annotation(annot_dict, sub, rx0, ry0, rx1, ry1);
            }

            if subtype == Some(b"Link") {
                self.emit_link_annotation(annot_dict, rx0, ry0, rx1, ry1, page_id_to_num);
            }
        }
    }

    /// Emit a Strict-CSP-safe SVG `<a>` overlay for `/Subtype /Link` (internal `#pdf-page-N`
    /// destinations and allowlisted `https:`/`http:`/`mailto:` URIs only).
    pub(super) fn emit_link_annotation(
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
        let pts = format!(
            "{:.2},{:.2} {:.2},{:.2} {:.2},{:.2} {:.2},{:.2}",
            p0.0, p0.1, p1.0, p1.1, p2.0, p2.1, p3.0, p3.1
        );

        if let Some(pnum) = internal_page {
            let _ = writeln!(
                self.body,
                r##"<a href="#pdf-page-{pnum}"><polygon points="{pts}" fill="transparent"/></a>"##
            );
        } else if let Some(uri) = external_uri {
            let _ = writeln!(
                self.body,
                r#"<a href="{}" target="_blank" rel="noopener noreferrer"><polygon points="{pts}" fill="transparent"/></a>"#,
                escape_xml(&uri)
            );
        }
    }

    /// Synthesize a visual representation for standard annotations lacking an `/AP /N` stream
    /// (`/Highlight`, `/Underline`, `/StrikeOut`, `/Square`, `/Circle`, `/FreeText`, `/Widget`).
    pub(super) fn render_synthesized_annotation(
        &mut self,
        annot_dict: &Dictionary,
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
            let vals: Vec<f64> = arr.iter().filter_map(obj_f64).collect();
            match vals.len() {
                1 => {
                    let g = unit_to_u8(vals[0]);
                    Some([g, g, g])
                }
                3 => Some([
                    unit_to_u8(vals[0]),
                    unit_to_u8(vals[1]),
                    unit_to_u8(vals[2]),
                ]),
                4 => Some(cmyk_to_srgb(vals[0], vals[1], vals[2], vals[3])),
                _ => None,
            }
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
                let stroke = color_rgb(b"C")
                    .map(|[r, g, b]| format!("rgb({r},{g},{b})"))
                    .unwrap_or_else(|| "rgb(0,0,0)".to_owned());
                let fill = color_rgb(b"IC")
                    .map(|[r, g, b]| format!("rgb({r},{g},{b})"))
                    .unwrap_or_else(|| "none".to_owned());
                let (p0, p1, p2, p3) = (
                    self.geom.page_to_svg.apply(min_x, min_y),
                    self.geom.page_to_svg.apply(max_x, min_y),
                    self.geom.page_to_svg.apply(max_x, max_y),
                    self.geom.page_to_svg.apply(min_x, max_y),
                );
                let _ = writeln!(
                    self.body,
                    r#"<polygon points="{:.2},{:.2} {:.2},{:.2} {:.2},{:.2} {:.2},{:.2}" fill="{fill}" stroke="{stroke}" stroke-width="1.00"/>"#,
                    p0.0, p0.1, p1.0, p1.1, p2.0, p2.1, p3.0, p3.1
                );
            }
            b"Circle" => {
                let stroke = color_rgb(b"C")
                    .map(|[r, g, b]| format!("rgb({r},{g},{b})"))
                    .unwrap_or_else(|| "rgb(0,0,0)".to_owned());
                let fill = color_rgb(b"IC")
                    .map(|[r, g, b]| format!("rgb({r},{g},{b})"))
                    .unwrap_or_else(|| "none".to_owned());
                let c = self
                    .geom
                    .page_to_svg
                    .apply((min_x + max_x) * 0.5, (min_y + max_y) * 0.5);
                let ex = self.geom.page_to_svg.apply(max_x, (min_y + max_y) * 0.5);
                let ey = self.geom.page_to_svg.apply((min_x + max_x) * 0.5, max_y);
                let rx = (ex.0 - c.0).hypot(ex.1 - c.1).max(0.5);
                let ry = (ey.0 - c.0).hypot(ey.1 - c.1).max(0.5);
                let _ = writeln!(
                    self.body,
                    r#"<ellipse cx="{:.2}" cy="{:.2}" rx="{rx:.2}" ry="{ry:.2}" fill="{fill}" stroke="{stroke}" stroke-width="1.00"/>"#,
                    c.0, c.1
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
                let acroform = self
                    .doc
                    .catalog()
                    .ok()
                    .and_then(|c| c.get_deref(b"AcroForm", self.doc).ok())
                    .and_then(|o| o.as_dict().ok());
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
                    .and_then(|a| parse_color_array(a));
                let bc_rgb = mk
                    .and_then(|m| m.get_deref(b"BC", self.doc).ok())
                    .and_then(|o| o.as_array().ok())
                    .and_then(|a| parse_color_array(a));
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
                    let fill_attr = bg_rgb
                        .map(|[r, g, b]| format!("rgb({r},{g},{b})"))
                        .unwrap_or_else(|| "none".to_owned());
                    let [sr, sg, sb] = bc_rgb.unwrap_or([71, 85, 105]);
                    let sw = border_w.max(0.75);
                    let _ = writeln!(
                        self.body,
                        r#"<ellipse cx="{:.2}" cy="{:.2}" rx="{:.2}" ry="{:.2}" fill="{fill_attr}" stroke="rgb({sr},{sg},{sb})" stroke-width="{sw:.2}"/>"#,
                        center.0, center.1, rx, ry
                    );
                } else if bg_rgb.is_some() || bc_rgb.is_some() || is_pushbutton {
                    let (p0, p1, p2, p3) = (
                        self.geom.page_to_svg.apply(min_x, min_y),
                        self.geom.page_to_svg.apply(max_x, min_y),
                        self.geom.page_to_svg.apply(max_x, max_y),
                        self.geom.page_to_svg.apply(min_x, max_y),
                    );
                    let fill_attr = bg_rgb
                        .or_else(|| is_pushbutton.then_some([226, 232, 240]))
                        .map(|[r, g, b]| format!("rgb({r},{g},{b})"))
                        .unwrap_or_else(|| "none".to_owned());
                    let stroke_attr = bc_rgb
                        .or_else(|| is_pushbutton.then_some([100, 116, 139]))
                        .filter(|_| border_w > 0.0)
                        .map(|[r, g, b]| {
                            format!(r#"rgb({r},{g},{b})" stroke-width="{border_w:.2}"#)
                        })
                        .unwrap_or_else(|| "none".to_owned());
                    let _ = writeln!(
                        self.body,
                        r#"<polygon points="{:.2},{:.2} {:.2},{:.2} {:.2},{:.2} {:.2},{:.2}" fill="{fill_attr}" stroke="{stroke_attr}"/>"#,
                        p0.0, p0.1, p1.0, p1.1, p2.0, p2.1, p3.0, p3.1
                    );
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

// ---------------------------------------------------------------------------
// PDF Shading Stop Sampler (delegates evaluation to `crate::color`)
// ---------------------------------------------------------------------------

pub(super) const MAX_SHADING_STOPS: usize = 64;

pub(super) fn sample_shading_stops(
    func: &PdfFunction,
    cs: &PdfColorSpace,
    t0: f64,
    t1: f64,
) -> Option<Vec<(f64, [u8; 3])>> {
    let mut u_points: Vec<f64> = Vec::new();
    if func.is_linear_type2() {
        u_points.push(0.0);
        u_points.push(1.0);
    } else {
        let steps = 16usize;
        for i in 0..=steps {
            u_points.push(i as f64 / steps as f64);
        }
        func.collect_stitching_bounds(t0, t1, &mut u_points);
    }

    u_points.sort_by(|a, b| a.total_cmp(b));
    let mut deduped: Vec<f64> = Vec::with_capacity(u_points.len());
    for u in u_points {
        let clamped = u.clamp(0.0, 1.0);
        if deduped
            .last()
            .is_none_or(|&prev| (clamped - prev).abs() > 1e-4)
        {
            deduped.push(clamped);
            if deduped.len() >= MAX_SHADING_STOPS {
                break;
            }
        }
    }
    if deduped.last().is_none_or(|&v| v < 0.9999) {
        deduped.push(1.0);
    }

    let mut stops = Vec::with_capacity(deduped.len());
    for u in deduped {
        let t = t0 + u * (t1 - t0);
        let comps = func.eval(&[t])?;
        let rgb = cs.to_rgb(&comps)?;
        stops.push((u, rgb));
    }
    Some(stops)
}

// ---------------------------------------------------------------------------
// Inline Image abbreviation normalization (ISO 32000-1 Tables 93 & 94)
// ---------------------------------------------------------------------------

pub(super) fn expand_inline_name(name: &[u8]) -> Vec<u8> {
    match name {
        b"G" => b"DeviceGray".to_vec(),
        b"RGB" => b"DeviceRGB".to_vec(),
        b"CMYK" => b"DeviceCMYK".to_vec(),
        b"I" => b"Indexed".to_vec(),
        b"AHx" => b"ASCIIHexDecode".to_vec(),
        b"A85" => b"ASCII85Decode".to_vec(),
        b"LZW" => b"LZWDecode".to_vec(),
        b"Fl" => b"FlateDecode".to_vec(),
        b"RL" => b"RunLengthDecode".to_vec(),
        b"CCF" => b"CCITTFaxDecode".to_vec(),
        b"DCT" => b"DCTDecode".to_vec(),
        other => other.to_vec(),
    }
}

pub(super) fn expand_inline_value(obj: &Object) -> Object {
    match obj {
        Object::Name(n) => Object::Name(expand_inline_name(n)),
        Object::Array(arr) => Object::Array(arr.iter().map(expand_inline_value).collect()),
        other => other.clone(),
    }
}

pub(super) fn normalize_inline_image_stream(stream: &Stream) -> Stream {
    let mut dict = Dictionary::new();
    for (k, v) in stream.dict.iter() {
        let full_key: &[u8] = match k.as_slice() {
            b"BPC" => b"BitsPerComponent",
            b"CS" => b"ColorSpace",
            b"D" => b"Decode",
            b"DP" => b"DecodeParms",
            b"F" => b"Filter",
            b"H" => b"Height",
            b"IM" => b"ImageMask",
            b"W" => b"Width",
            other => other,
        };
        let val = if full_key == b"ColorSpace" || full_key == b"Filter" {
            expand_inline_value(v)
        } else {
            v.clone()
        };
        dict.set(full_key, val);
    }
    Stream::new(dict, stream.content.clone())
}

// ---------------------------------------------------------------------------
// Zero-dependency pure-Rust PNG encoder & CCITT / Flate / Multi-bpc /
// Soft-Mask (/SMask, /Mask) / Indexed Image XObject renderer
// ---------------------------------------------------------------------------

pub(super) enum ImageRender {
    SolidRgb([u8; 3]),
    DataUri(String),
}

/// Unwrap any filters that precede a terminal filter (such as `DCTDecode` or `CCITTFaxDecode`),
/// e.g. `[/ASCII85Decode /DCTDecode]` or `[/FlateDecode /CCITTFaxDecode]`.
pub(super) fn decode_stream_before_terminal_filter(
    stream: &Stream,
    filters: &[&[u8]],
) -> Option<Vec<u8>> {
    if filters.len() <= 1 {
        return Some(stream.content.clone());
    }
    let pre_filters: Vec<Object> = filters[..filters.len() - 1]
        .iter()
        .map(|f| Object::Name(f.to_vec()))
        .collect();
    let mut pre_dict = Dictionary::new();
    if pre_filters.len() == 1 {
        pre_dict.set("Filter", pre_filters[0].clone());
    } else {
        pre_dict.set("Filter", Object::Array(pre_filters));
    }
    if let Ok(Object::Array(dp_arr)) = stream.dict.get(b"DecodeParms") {
        let pre_len = filters.len() - 1;
        if dp_arr.len() >= pre_len {
            if pre_len == 1 {
                pre_dict.set("DecodeParms", dp_arr[0].clone());
            } else {
                pre_dict.set("DecodeParms", Object::Array(dp_arr[..pre_len].to_vec()));
            }
        }
    }
    let pre_stream = Stream::new(pre_dict, stream.content.clone());
    pre_stream
        .decompressed_content_with_limit(MAX_IMAGE_BYTES)
        .ok()
}

pub(super) fn is_decode_inverted(doc: &Document, stream: &Stream) -> bool {
    stream
        .dict
        .get_deref(b"Decode", doc)
        .and_then(Object::as_array)
        .ok()
        .and_then(|arr| {
            let d0 = arr.first().and_then(obj_f64)?;
            let d1 = arr.get(1).and_then(obj_f64)?;
            Some(d0 > d1)
        })
        .unwrap_or(false)
}

pub(super) fn parse_decode_ranges(
    doc: &Document,
    stream: &Stream,
    cs: &PdfColorSpace,
    n_comps: usize,
) -> Vec<(f64, f64)> {
    if let Ok(arr) = stream
        .dict
        .get_deref(b"Decode", doc)
        .and_then(Object::as_array)
    {
        let vals: Vec<f64> = arr.iter().filter_map(obj_f64).collect();
        if vals.len() >= n_comps * 2 {
            return (0..n_comps)
                .map(|i| (vals[i * 2], vals[i * 2 + 1]))
                .collect();
        }
    }
    match cs {
        PdfColorSpace::Lab { range, .. } => {
            vec![(0.0, 100.0), (range[0], range[1]), (range[2], range[3])]
        }
        _ => vec![(0.0, 1.0); n_comps],
    }
}

/// Decode an optional `/SMask` stream into a standalone grayscale PNG data URI for SVG `<mask>`
/// (used when attaching an `/SMask` to a `DCTDecode` JPEG image).
pub(super) fn encode_image_smask_png(doc: &Document, stream: &Stream) -> Option<String> {
    let smask = stream
        .dict
        .get_deref(b"SMask", doc)
        .and_then(Object::as_stream)
        .ok()?;
    let mw = smask
        .dict
        .get_deref(b"Width", doc)
        .and_then(Object::as_i64)
        .ok()
        .filter(|&v| v > 0 && v <= 8192)? as u32;
    let mh = smask
        .dict
        .get_deref(b"Height", doc)
        .and_then(Object::as_i64)
        .ok()
        .filter(|&v| v > 0 && v <= 8192)? as u32;
    if (mw as usize).checked_mul(mh as usize)? > MAX_RASTER_PIXELS {
        return None;
    }
    let alpha = decode_grayscale_mask_samples(doc, smask, mw, mh)?;
    let (out_w, out_h, out_pixels) = downsample_if_large(mw, mh, 1, &alpha, false);
    let png = encode_minimal_png(out_w, out_h, 8, 0, out_w as usize, &out_pixels);
    Some(format!("data:image/png;base64,{}", encode_base64(&png)))
}

/// Decode a grayscale `/SMask` or 1-bit `/Mask` stream into 8-bit alpha values (`width * height`).
pub(super) fn decode_grayscale_mask_samples(
    doc: &Document,
    mask_stream: &Stream,
    mw: u32,
    mh: u32,
) -> Option<Vec<u8>> {
    if (mw as usize).checked_mul(mh as usize)? > MAX_RASTER_PIXELS {
        return None;
    }
    let bpc = mask_stream
        .dict
        .get_deref(b"BitsPerComponent", doc)
        .and_then(Object::as_i64)
        .unwrap_or(8);
    if !matches!(bpc, 1 | 2 | 4 | 8 | 16) {
        return None;
    }
    let filters = mask_stream.filters().unwrap_or_default();
    if filters.last().is_some_and(|&f| f == b"JBIG2Decode") {
        let (jw, jh, mut gray) = decode_jbig2_bitmap(doc, mask_stream, &filters)?;
        if is_decode_inverted(doc, mask_stream) {
            for b in &mut gray {
                *b = 255 - *b;
            }
        }
        return Some(if jw == mw && jh == mh {
            gray
        } else {
            resample_alpha(&gray, jw, jh, mw, mh)
        });
    }
    let raw = if filters
        .last()
        .is_some_and(|&f| f == b"CCITTFaxDecode" || f == b"CCF")
    {
        let ccitt_bytes = decode_stream_before_terminal_filter(mask_stream, &filters)?;
        let dp = extract_decode_parms(doc, mask_stream, filters.len().saturating_sub(1));
        let k = dp
            .and_then(|d| d.get_deref(b"K", doc).and_then(Object::as_i64).ok())
            .unwrap_or(0);
        let black_is_1 = dp
            .and_then(|d| d.get_deref(b"BlackIs1", doc).and_then(Object::as_bool).ok())
            .unwrap_or(false);
        decode_ccitt_to_1bit(
            &ccitt_bytes,
            CcittParams {
                k,
                columns: mw as usize,
                rows: mh as usize,
                encoded_byte_align: dp
                    .and_then(|d| {
                        d.get_deref(b"EncodedByteAlign", doc)
                            .and_then(Object::as_bool)
                            .ok()
                    })
                    .unwrap_or(false),
                black_is_1,
            },
        )?
    } else {
        mask_stream
            .decompressed_content_with_limit(MAX_IMAGE_BYTES)
            .ok()?
    };

    let inverted = is_decode_inverted(doc, mask_stream);
    let w = mw as usize;
    let h = mh as usize;
    let mut out = Vec::with_capacity(w.checked_mul(h)?);

    if bpc == 8 {
        let expected = w.checked_mul(h)?;
        if raw.len() < expected {
            return None;
        }
        for &b in &raw[..expected] {
            out.push(if inverted { 255 - b } else { b });
        }
        return Some(out);
    }
    if bpc == 16 {
        let expected = w.checked_mul(h)?.checked_mul(2)?;
        if raw.len() < expected {
            return None;
        }
        for pair in raw[..expected].as_chunks::<2>().0 {
            let v = pair[0];
            out.push(if inverted { 255 - v } else { v });
        }
        return Some(out);
    }

    let bpc_usize = bpc as usize;
    let row_bytes = w.checked_mul(bpc_usize)?.div_ceil(8);
    let expected = row_bytes.checked_mul(h)?;
    if raw.len() < expected {
        return None;
    }
    let max_val = ((1u16 << bpc_usize) - 1) as u8;
    for y in 0..h {
        let row = &raw[y * row_bytes..(y + 1) * row_bytes];
        for x in 0..w {
            let bit_pos = x * bpc_usize;
            let byte = row[bit_pos >> 3];
            let shift = 8 - bpc_usize - (bit_pos & 7);
            let sample = (byte >> shift) & max_val;
            let mut v = ((u16::from(sample) * 255) / u16::from(max_val)) as u8;
            if inverted {
                v = 255 - v;
            }
            out.push(v);
        }
    }
    Some(out)
}

/// Resample a 1-channel alpha buffer from `(src_w, src_h)` to `(dst_w, dst_h)` via nearest-neighbor.
pub(super) fn resample_alpha(
    src: &[u8],
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
) -> Vec<u8> {
    if src_w == dst_w && src_h == dst_h {
        return src.to_vec();
    }
    let sw = src_w as usize;
    let sh = src_h as usize;
    let dw = dst_w as usize;
    let dh = dst_h as usize;
    let mut out = Vec::with_capacity(dw * dh);
    for dy in 0..dh {
        let sy = (dy * sh / dh).min(sh - 1);
        for dx in 0..dw {
            let sx = (dx * sw / dw).min(sw - 1);
            out.push(src[sy * sw + sx]);
        }
    }
    out
}

/// Extract optional PDF 1.4 `/SMask /Matte` preblended background color components.
pub(super) fn resolve_smask_matte(doc: &Document, stream: &Stream) -> Option<Vec<f64>> {
    let smask = stream
        .dict
        .get_deref(b"SMask", doc)
        .and_then(Object::as_stream)
        .ok()?;
    let arr = smask
        .dict
        .get_deref(b"Matte", doc)
        .and_then(Object::as_array)
        .ok()?;
    let vals: Vec<f64> = arr.iter().filter_map(obj_f64).collect();
    (!vals.is_empty()).then_some(vals)
}

/// Resolve an image's optional `/SMask` or explicit 1-bit `/Mask` stream into an alpha plane
/// matching `(width, height)`.
pub(super) fn resolve_image_alpha_plane(
    doc: &Document,
    stream: &Stream,
    width: u32,
    height: u32,
) -> Option<Vec<u8>> {
    if (width as usize).checked_mul(height as usize)? > MAX_RASTER_PIXELS {
        return None;
    }
    // 1. Soft Mask (/SMask): 0 = transparent, 255 = opaque
    if let Ok(smask) = stream
        .dict
        .get_deref(b"SMask", doc)
        .and_then(Object::as_stream)
    {
        let mw = smask
            .dict
            .get_deref(b"Width", doc)
            .and_then(Object::as_i64)
            .ok()
            .filter(|&v| v > 0 && v <= 8192)? as u32;
        let mh = smask
            .dict
            .get_deref(b"Height", doc)
            .and_then(Object::as_i64)
            .ok()
            .filter(|&v| v > 0 && v <= 8192)? as u32;
        if (mw as usize).checked_mul(mh as usize)? <= MAX_RASTER_PIXELS
            && let Some(alpha) = decode_grayscale_mask_samples(doc, smask, mw, mh)
        {
            return Some(resample_alpha(&alpha, mw, mh, width, height));
        }
    }
    // 2. Explicit 1-bit Image Mask (/Mask stream): per ISO 32000-1 §8.9.6.3, 0 = painted (opaque), 1 = masked (transparent)
    if let Ok(mask_stream) = stream
        .dict
        .get_deref(b"Mask", doc)
        .and_then(Object::as_stream)
    {
        let mw = mask_stream
            .dict
            .get_deref(b"Width", doc)
            .and_then(Object::as_i64)
            .ok()
            .filter(|&v| v > 0 && v <= 8192)? as u32;
        let mh = mask_stream
            .dict
            .get_deref(b"Height", doc)
            .and_then(Object::as_i64)
            .ok()
            .filter(|&v| v > 0 && v <= 8192)? as u32;
        if (mw as usize).checked_mul(mh as usize)? <= MAX_RASTER_PIXELS
            && let Some(mut bits) = decode_grayscale_mask_samples(doc, mask_stream, mw, mh)
        {
            // For an explicit 1-bit mask, bit 0 (decoded as 0) means opaque, bit 1 (decoded as 255) means transparent
            for v in &mut bits {
                *v = 255 - *v;
            }
            return Some(resample_alpha(&bits, mw, mh, width, height));
        }
    }
    None
}

/// Optional color-key mask ranges (`[min0 max0 min1 max1 ...]`) from `/Mask` array.
pub(super) fn resolve_color_key_mask(doc: &Document, stream: &Stream) -> Option<Vec<(u16, u16)>> {
    let arr = stream
        .dict
        .get_deref(b"Mask", doc)
        .and_then(Object::as_array)
        .ok()?;
    let vals: Vec<u16> = arr
        .iter()
        .filter_map(|o| o.as_i64().ok())
        .filter_map(|v| u16::try_from(v).ok())
        .collect();
    if vals.len() < 2 || !vals.len().is_multiple_of(2) {
        return None;
    }
    Some(
        vals.as_chunks::<2>()
            .0
            .iter()
            .map(|&[a, b]| (a, b))
            .collect(),
    )
}

pub(super) fn encode_rgb_or_rgba_image(
    width: u32,
    height: u32,
    rgb: &[u8],
    alpha: Option<&[u8]>,
) -> ImageRender {
    if let Some(a_plane) = alpha
        && a_plane.len() == (width as usize) * (height as usize)
    {
        let (out_w, out_h, out_pixels) = if width <= MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE
            && height <= MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE
        {
            let mut rgba = Vec::with_capacity((width as usize) * (height as usize) * 4);
            for (px, &a) in rgb.as_chunks::<3>().0.iter().zip(a_plane.iter()) {
                rgba.extend_from_slice(&[px[0], px[1], px[2], a]);
            }
            (width, height, rgba)
        } else {
            let scale = width
                .max(height)
                .div_ceil(MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE)
                .max(2) as usize;
            let src_w = width as usize;
            let src_h = height as usize;
            let dst_w = src_w.div_ceil(scale);
            let dst_h = src_h.div_ceil(scale);
            let mut out = vec![0u8; dst_w * dst_h * 4];
            for dy in 0..dst_h {
                let y0 = dy * scale;
                let y1 = (y0 + scale).min(src_h);
                for dx in 0..dst_w {
                    let x0 = dx * scale;
                    let x1 = (x0 + scale).min(src_w);
                    let count = ((y1 - y0) * (x1 - x0)) as u32;
                    let mut sums = [0u32; 4];
                    for sy in y0..y1 {
                        let row_px = sy * src_w;
                        for sx in x0..x1 {
                            let idx = row_px + sx;
                            let rgb_off = idx * 3;
                            sums[0] += u32::from(rgb[rgb_off]);
                            sums[1] += u32::from(rgb[rgb_off + 1]);
                            sums[2] += u32::from(rgb[rgb_off + 2]);
                            sums[3] += u32::from(a_plane[idx]);
                        }
                    }
                    let dst_off = (dy * dst_w + dx) * 4;
                    for c in 0..4 {
                        out[dst_off + c] = (sums[c] / count) as u8;
                    }
                }
            }
            (dst_w as u32, dst_h as u32, out)
        };
        let png = encode_minimal_png(out_w, out_h, 8, 6, out_w as usize * 4, &out_pixels);
        return ImageRender::DataUri(format!("data:image/png;base64,{}", encode_base64(&png)));
    }
    if let Some(first) = rgb.as_chunks::<3>().0.first().copied()
        && rgb.as_chunks::<3>().0.iter().all(|&p| p == first)
    {
        return ImageRender::SolidRgb(first);
    }
    let (out_w, out_h, out_pixels) = downsample_if_large(width, height, 3, rgb, false);
    let png = encode_minimal_png(out_w, out_h, 8, 2, out_w as usize * 3, &out_pixels);
    ImageRender::DataUri(format!("data:image/png;base64,{}", encode_base64(&png)))
}

pub(super) fn raster_stream_to_image(
    doc: &Document,
    resources: Option<&Dictionary>,
    stream: &Stream,
    filters: &[&[u8]],
    fill_rgb: [u8; 3],
) -> Option<ImageRender> {
    // 0. JPEG 2000 (`JPXDecode`, ISO 32000-1 §7.4.9; PDF/A-2/3/4), including chained outer filters
    if filters.last().is_some_and(|&f| f == b"JPXDecode") {
        return decode_jpx_to_image(doc, resources, stream, filters);
    }
    // 0b. JBIG2 (`JBIG2Decode`, PDF 1.4 §7.4.7; PDF/A-2/3/4), including `/JBIG2Globals`
    if filters.last().is_some_and(|&f| f == b"JBIG2Decode") {
        return decode_jbig2_to_image(doc, resources, stream, filters, fill_rgb);
    }

    let width = stream
        .dict
        .get_deref(b"Width", doc)
        .and_then(Object::as_i64)
        .ok()
        .filter(|&v| v > 0 && v <= 8192)? as u32;
    let height = stream
        .dict
        .get_deref(b"Height", doc)
        .and_then(Object::as_i64)
        .ok()
        .filter(|&v| v > 0 && v <= 8192)? as u32;
    if (width as usize).checked_mul(height as usize)? > MAX_RASTER_PIXELS {
        return None;
    }
    let bpc = stream
        .dict
        .get_deref(b"BitsPerComponent", doc)
        .and_then(Object::as_i64)
        .unwrap_or(8);
    let is_image_mask = stream
        .dict
        .get_deref(b"ImageMask", doc)
        .and_then(Object::as_bool)
        .unwrap_or(false);
    let inverted = is_decode_inverted(doc, stream);

    // 1. CCITT Fax Decode (Group 4 K<0 or Group 3 K>=0), including chained outer filters
    if filters
        .last()
        .is_some_and(|&f| f == b"CCITTFaxDecode" || f == b"CCF")
    {
        let ccitt_bytes = decode_stream_before_terminal_filter(stream, filters)?;
        let dp = extract_decode_parms(doc, stream, filters.len().saturating_sub(1));
        let k = dp
            .and_then(|d| d.get_deref(b"K", doc).and_then(Object::as_i64).ok())
            .unwrap_or(0);
        let columns = dp
            .and_then(|d| d.get_deref(b"Columns", doc).and_then(Object::as_i64).ok())
            .filter(|&v| v > 0)
            .map_or(width as usize, |v| v as usize);
        let rows = dp
            .and_then(|d| d.get_deref(b"Rows", doc).and_then(Object::as_i64).ok())
            .filter(|&v| v > 0)
            .map_or(height as usize, |v| v as usize);
        if columns == 0 || columns > 8192 || rows == 0 || rows > 8192 {
            return None;
        }
        if columns.checked_mul(rows)? > MAX_RASTER_PIXELS {
            return None;
        }
        let encoded_byte_align = dp
            .and_then(|d| {
                d.get_deref(b"EncodedByteAlign", doc)
                    .and_then(Object::as_bool)
                    .ok()
            })
            .unwrap_or(false);
        let black_is_1 = dp
            .and_then(|d| d.get_deref(b"BlackIs1", doc).and_then(Object::as_bool).ok())
            .unwrap_or(false)
            ^ inverted;

        let mut packed = decode_ccitt_to_1bit(
            &ccitt_bytes,
            CcittParams {
                k,
                columns,
                rows,
                encoded_byte_align,
                black_is_1,
            },
        )?;
        let row_bytes = columns.div_ceil(8);
        if is_image_mask {
            let (out_w, out_h, rgba) = expand_1bit_mask_to_rgba_downsampled(
                columns as u32,
                rows as u32,
                &packed,
                fill_rgb,
            );
            let png = encode_minimal_png(out_w, out_h, 8, 6, out_w as usize * 4, &rgba);
            return Some(ImageRender::DataUri(format!(
                "data:image/png;base64,{}",
                encode_base64(&png)
            )));
        }
        if packed.len() < row_bytes * rows {
            packed.resize(row_bytes * rows, 0xFF);
        }
        let png = if columns > MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE as usize
            || rows > MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE as usize
        {
            let (out_w, out_h, gray) =
                downsample_1bit_gray(columns as u32, rows as u32, &packed[..row_bytes * rows]);
            encode_minimal_png(out_w, out_h, 8, 0, out_w as usize, &gray)
        } else {
            encode_minimal_png(
                columns as u32,
                rows as u32,
                1,
                0,
                row_bytes,
                &packed[..row_bytes * rows],
            )
        };
        return Some(ImageRender::DataUri(format!(
            "data:image/png;base64,{}",
            encode_base64(&png)
        )));
    }

    // 2. Flate / LZW / ASCII85 / ASCIIHex / RunLength / uncompressed raster images
    let raw = stream
        .decompressed_content_with_limit(MAX_IMAGE_BYTES)
        .ok()?;

    if is_image_mask && bpc == 1 {
        let row_bytes = (width as usize).div_ceil(8);
        let expected = row_bytes.checked_mul(height as usize)?;
        if raw.len() < expected {
            return None;
        }
        let mut packed = raw[..expected].to_vec();
        if inverted {
            for b in &mut packed {
                *b = !*b;
            }
        }
        let (out_w, out_h, rgba) =
            expand_1bit_mask_to_rgba_downsampled(width, height, &packed, fill_rgb);
        let png = encode_minimal_png(out_w, out_h, 8, 6, out_w as usize * 4, &rgba);
        return Some(ImageRender::DataUri(format!(
            "data:image/png;base64,{}",
            encode_base64(&png)
        )));
    }

    let cs_obj = stream.dict.get_deref(b"ColorSpace", doc).ok();
    let cs = cs_obj
        .and_then(|o| resolve_color_space(doc, resources, o))
        .unwrap_or_else(|| Arc::new(PdfColorSpace::DeviceGray));
    let alpha_plane = resolve_image_alpha_plane(doc, stream, width, height);
    let color_key_mask = resolve_color_key_mask(doc, stream);

    // Handle /Indexed palette images (1, 2, 4, or 8 bpc)
    if let PdfColorSpace::Indexed { ref palette_rgb } = *cs {
        return decode_indexed_raster(
            width,
            height,
            bpc,
            &raw,
            palette_rgb,
            alpha_plane.as_deref(),
            color_key_mask.as_deref(),
        );
    }

    // Fast-path 1-bit grayscale without alpha/color-key mask
    if bpc == 1
        && matches!(*cs, PdfColorSpace::DeviceGray)
        && alpha_plane.is_none()
        && color_key_mask.is_none()
    {
        let row_bytes = (width as usize).div_ceil(8);
        let expected = row_bytes.checked_mul(height as usize)?;
        if raw.len() < expected {
            return None;
        }
        let mut packed = raw[..expected].to_vec();
        if inverted {
            for b in &mut packed {
                *b = !*b;
            }
        }
        let png = if width > MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE
            || height > MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE
        {
            let (out_w, out_h, gray) = downsample_1bit_gray(width, height, &packed);
            encode_minimal_png(out_w, out_h, 8, 0, out_w as usize, &gray)
        } else {
            encode_minimal_png(width, height, 1, 0, row_bytes, &packed)
        };
        return Some(ImageRender::DataUri(format!(
            "data:image/png;base64,{}",
            encode_base64(&png)
        )));
    }

    // Fast-path 8-bit DeviceGray / DeviceRGB without alpha or color-key mask
    if bpc == 8 && alpha_plane.is_none() && color_key_mask.is_none() {
        match *cs {
            PdfColorSpace::DeviceGray => {
                let expected = (width as usize).checked_mul(height as usize)?;
                if raw.len() < expected {
                    return None;
                }
                let pixels = &raw[..expected];
                let first = pixels[0];
                if pixels.iter().all(|&p| p == first) {
                    let v = if inverted { 255 - first } else { first };
                    return Some(ImageRender::SolidRgb([v, v, v]));
                }
                let (out_w, out_h, out_pixels) =
                    downsample_if_large(width, height, 1, pixels, inverted);
                let png = encode_minimal_png(out_w, out_h, 8, 0, out_w as usize, &out_pixels);
                return Some(ImageRender::DataUri(format!(
                    "data:image/png;base64,{}",
                    encode_base64(&png)
                )));
            }
            PdfColorSpace::DeviceRgb => {
                let expected = (width as usize)
                    .checked_mul(height as usize)?
                    .checked_mul(3)?;
                if raw.len() < expected {
                    return None;
                }
                let pixels = &raw[..expected];
                let first = [pixels[0], pixels[1], pixels[2]];
                if pixels.as_chunks::<3>().0.iter().all(|&p| p == first) {
                    let rgb = if inverted {
                        [255 - first[0], 255 - first[1], 255 - first[2]]
                    } else {
                        first
                    };
                    return Some(ImageRender::SolidRgb(rgb));
                }
                let (out_w, out_h, out_pixels) =
                    downsample_if_large(width, height, 3, pixels, inverted);
                let png = encode_minimal_png(out_w, out_h, 8, 2, out_w as usize * 3, &out_pixels);
                return Some(ImageRender::DataUri(format!(
                    "data:image/png;base64,{}",
                    encode_base64(&png)
                )));
            }
            _ => {}
        }
    }

    // General path: 1, 2, 4, 8, or 16 bpc in any PdfColorSpace (CMYK, CalRGB, CalGray, Lab,
    // ICCBased, Separation, DeviceN, or Gray/RGB with /SMask or /Mask).
    if !matches!(bpc, 1 | 2 | 4 | 8 | 16) {
        return None;
    }
    let n_comps = cs.num_components();
    if n_comps == 0 || n_comps > 8 {
        return None;
    }
    let decode = parse_decode_ranges(doc, stream, &cs, n_comps);
    let w = width as usize;
    let h = height as usize;
    let bpc_usize = bpc as usize;
    let row_bits = w.checked_mul(n_comps)?.checked_mul(bpc_usize)?;
    let row_bytes = row_bits.div_ceil(8);
    let expected = row_bytes.checked_mul(h)?;
    if raw.len() < expected {
        return None;
    }
    let max_sample = ((1u32 << bpc_usize) - 1) as f64;
    let scale =
        if width <= MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE && height <= MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE {
            1usize
        } else {
            width
                .max(height)
                .div_ceil(MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE)
                .max(2) as usize
        };
    let dst_w = w.div_ceil(scale);
    let dst_h = h.div_ceil(scale);
    let mut rgb = Vec::with_capacity(dst_w.checked_mul(dst_h)?.checked_mul(3)?);
    let has_alpha = alpha_plane.is_some() || color_key_mask.is_some();
    let mut eff_alpha: Option<Vec<u8>> = if has_alpha {
        Some(Vec::with_capacity(dst_w.checked_mul(dst_h)?))
    } else {
        None
    };

    let matte = resolve_smask_matte(doc, stream);
    let mut raw_samples = vec![0u16; n_comps];
    let mut mapped = vec![0.0f64; n_comps];
    for dy in 0..dst_h {
        let y = (dy * scale).min(h - 1);
        let row = &raw[y * row_bytes..(y + 1) * row_bytes];
        for dx in 0..dst_w {
            let x = (dx * scale).min(w - 1);
            let px_idx = y * w + x;
            for c in 0..n_comps {
                let sample_idx = x * n_comps + c;
                let s_val: u16 = match bpc {
                    16 => {
                        let off = sample_idx * 2;
                        u16::from_be_bytes([row[off], row[off + 1]])
                    }
                    8 => u16::from(row[sample_idx]),
                    _ => {
                        let bit_pos = sample_idx * bpc_usize;
                        let byte = row[bit_pos >> 3];
                        let shift = 8 - bpc_usize - (bit_pos & 7);
                        let mask = ((1u16 << bpc_usize) - 1) as u8;
                        u16::from((byte >> shift) & mask)
                    }
                };
                raw_samples[c] = s_val;
                let (d0, d1) = decode[c];
                mapped[c] = d0 + (f64::from(s_val) / max_sample) * (d1 - d0);
            }
            let mut a_byte = alpha_plane
                .as_deref()
                .and_then(|a_buf| a_buf.get(px_idx).copied())
                .unwrap_or(255);
            if let Some(m_arr) = matte.as_deref()
                && has_alpha
                && m_arr.len() >= n_comps
                && a_byte > 0
                && a_byte < 255
            {
                let a = f64::from(a_byte) / 255.0;
                for c in 0..n_comps {
                    let (d0, d1) = decode[c];
                    let lo = d0.min(d1);
                    let hi = d0.max(d1);
                    let m = m_arr[c];
                    mapped[c] = ((mapped[c] - m) / a + m).clamp(lo, hi);
                }
            }
            if let Some(ck) = color_key_mask.as_deref()
                && ck.len() >= n_comps
                && (0..n_comps).all(|c| raw_samples[c] >= ck[c].0 && raw_samples[c] <= ck[c].1)
            {
                a_byte = 0;
            }
            if let Some(ref mut a_out) = eff_alpha {
                a_out.push(a_byte);
            }
            let px = cs.to_rgb(&mapped).unwrap_or([0, 0, 0]);
            rgb.extend_from_slice(&px);
        }
    }

    Some(encode_rgb_or_rgba_image(
        dst_w as u32,
        dst_h as u32,
        &rgb,
        eff_alpha.as_deref(),
    ))
}

/// Decode a `JPXDecode` (ISO/IEC 15444-1 JPEG 2000 codestream or JP2 container) Image XObject
/// into a Strict-CSP-safe inline PNG data URI (or solid-color fast path).
pub(super) fn decode_jpx_to_image(
    doc: &Document,
    resources: Option<&Dictionary>,
    stream: &Stream,
    filters: &[&[u8]],
) -> Option<ImageRender> {
    use hayro_jpeg2000::{
        ColorSpace as HayroColorSpace, DecodeSettings, DecoderContext, Image as JpxImage,
    };

    const MAX_JPX_PIXELS: u64 = 16_000_000;
    const CODESTREAM_MAGIC: &[u8] = b"\xFF\x4F\xFF\x51";

    let jpx_bytes = decode_stream_before_terminal_filter(stream, filters)?;
    if jpx_bytes.is_empty() || jpx_bytes.len() > MAX_IMAGE_BYTES {
        return None;
    }

    let pdf_cs = stream
        .dict
        .get_deref(b"ColorSpace", doc)
        .ok()
        .and_then(|o| resolve_color_space(doc, resources, o));

    let settings = DecodeSettings {
        resolve_palette_indices: true,
        strict: false,
        target_resolution: Some((
            MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE,
            MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE,
        )),
        cancel: None,
    };

    let image = if jpx_bytes.starts_with(CODESTREAM_MAGIC)
        && let Some(ref cs) = pdf_cs
        && let Ok(n_ch) = u8::try_from(cs.num_components())
        && n_ch > 0
    {
        JpxImage::from_codestream(&jpx_bytes, n_ch, &settings)
            .or_else(|_| JpxImage::new(&jpx_bytes, &settings))
            .ok()?
    } else {
        JpxImage::new(&jpx_bytes, &settings).ok()?
    };

    let width = image.width();
    let height = image.height();
    if width == 0 || height == 0 || width > 8192 || height > 8192 {
        return None;
    }
    if u64::from(width) * u64::from(height) > MAX_JPX_PIXELS {
        return None;
    }

    let has_jpx_alpha = image.has_alpha();
    let color_channels = usize::from(image.color_space().num_channels());
    let stride = color_channels.checked_add(usize::from(has_jpx_alpha))?;
    if color_channels == 0 || stride == 0 {
        return None;
    }

    let mut ctx = DecoderContext::default();
    let decoded = image.decode(&mut ctx).ok()?;
    let samples = decoded.data_u8().ok()?;

    let pixel_count = (width as usize).checked_mul(height as usize)?;
    let expected = pixel_count.checked_mul(stride)?;
    if samples.len() < expected {
        return None;
    }

    // Per ISO 32000-1 §7.4.9, an explicit PDF /ColorSpace overrides the JPX color space
    // when present with a matching component count; otherwise honor the JP2 colr/ICC box.
    let effective_cs: PdfColorSpace = if let Some(ref cs) = pdf_cs
        && cs.num_components() == color_channels
    {
        cs.as_ref().clone()
    } else {
        match image.color_space() {
            HayroColorSpace::Gray => PdfColorSpace::DeviceGray,
            HayroColorSpace::RGB => PdfColorSpace::DeviceRgb,
            HayroColorSpace::CMYK => PdfColorSpace::DeviceCmyk,
            HayroColorSpace::Icc {
                profile,
                num_channels,
            } => {
                color_space_from_icc_bytes(profile, *num_channels).unwrap_or(match *num_channels {
                    1 => PdfColorSpace::DeviceGray,
                    4 => PdfColorSpace::DeviceCmyk,
                    _ => PdfColorSpace::DeviceRgb,
                })
            }
            HayroColorSpace::Unknown { num_channels } => match *num_channels {
                1 => PdfColorSpace::DeviceGray,
                3 => PdfColorSpace::DeviceRgb,
                4 => PdfColorSpace::DeviceCmyk,
                _ => return None,
            },
        }
    };

    let inverted = is_decode_inverted(doc, stream);
    let smask_in_data = stream
        .dict
        .get_deref(b"SMaskInData", doc)
        .and_then(Object::as_i64)
        .ok();
    let use_jpx_alpha = has_jpx_alpha && smask_in_data != Some(0);
    let is_premultiplied = use_jpx_alpha && smask_in_data == Some(2);

    let pdf_alpha = resolve_image_alpha_plane(doc, stream, width, height);
    let mut eff_alpha: Option<Vec<u8>> = if use_jpx_alpha || pdf_alpha.is_some() {
        Some(Vec::with_capacity(pixel_count))
    } else {
        None
    };

    let mut rgb = Vec::with_capacity(pixel_count.checked_mul(3)?);
    let n_comps = effective_cs.num_components();
    let decode_ranges = parse_decode_ranges(doc, stream, &effective_cs, n_comps);
    let mut mapped = vec![0.0f64; n_comps];

    for (idx, chunk) in samples[..expected].chunks_exact(stride).enumerate() {
        let jpx_a = if use_jpx_alpha {
            chunk[color_channels]
        } else {
            255
        };
        let mut px = match effective_cs {
            PdfColorSpace::DeviceGray if !inverted && color_channels >= 1 => {
                let g = chunk[0];
                [g, g, g]
            }
            PdfColorSpace::DeviceRgb if !inverted && color_channels >= 3 => {
                [chunk[0], chunk[1], chunk[2]]
            }
            PdfColorSpace::DeviceCmyk if !inverted && color_channels >= 4 => cmyk_to_srgb(
                f64::from(chunk[0]) / 255.0,
                f64::from(chunk[1]) / 255.0,
                f64::from(chunk[2]) / 255.0,
                f64::from(chunk[3]) / 255.0,
            ),
            _ => {
                for c in 0..n_comps {
                    let s = f64::from(chunk[c]) / 255.0;
                    let (d0, d1) = decode_ranges[c];
                    mapped[c] = d0 + s * (d1 - d0);
                }
                effective_cs.to_rgb(&mapped).unwrap_or([0, 0, 0])
            }
        };

        if is_premultiplied && jpx_a > 0 && jpx_a < 255 {
            let a = f64::from(jpx_a) / 255.0;
            for ch in &mut px {
                *ch = ((f64::from(*ch) / a).round().clamp(0.0, 255.0)) as u8;
            }
        }
        rgb.extend_from_slice(&px);

        if let Some(ref mut a_out) = eff_alpha {
            let combined = match pdf_alpha.as_deref().and_then(|p| p.get(idx).copied()) {
                Some(pa) => ((u16::from(jpx_a) * u16::from(pa) + 127) / 255) as u8,
                None => jpx_a,
            };
            a_out.push(combined);
        }
    }

    Some(encode_rgb_or_rgba_image(
        width,
        height,
        &rgb,
        eff_alpha.as_deref(),
    ))
}

/// Decode a `JBIG2Decode` stream (plus optional `/DecodeParms /JBIG2Globals` dictionary) into
/// 8-bit grayscale samples (`0 = black`, `255 = white`) via pure-Rust `hayro-jbig2`.
pub(super) fn decode_jbig2_bitmap(
    doc: &Document,
    stream: &Stream,
    filters: &[&[u8]],
) -> Option<(u32, u32, Vec<u8>)> {
    use hayro_jbig2::{
        DecodeSettings, File as Jbig2File, Globals as Jbig2Globals, Page as Jbig2Page,
    };

    const MAX_JBIG2_PIXELS: u64 = 16_000_000;
    const MAX_JBIG2_MEMORY: usize = 32 * 1024 * 1024;

    let jbig2_bytes = decode_stream_before_terminal_filter(stream, filters)?;
    if jbig2_bytes.is_empty() || jbig2_bytes.len() > MAX_IMAGE_BYTES {
        return None;
    }

    let settings = DecodeSettings {
        strict: false,
        memory_limit: Some(MAX_JBIG2_MEMORY),
        cancel: None,
    };

    let globals = extract_decode_parms(doc, stream, filters.len().saturating_sub(1))
        .and_then(|dp| dp.get_deref(b"JBIG2Globals", doc).ok())
        .and_then(|obj| obj.as_stream().ok())
        .and_then(|gs| gs.decompressed_content_with_limit(MAX_IMAGE_BYTES).ok())
        .and_then(|gbytes| Jbig2Globals::new(&gbytes, &settings).ok());

    let bitmap =
        if let Ok(page) = Jbig2Page::new_embedded(&jbig2_bytes, globals.as_ref(), &settings) {
            let w = page.width();
            let h = page.height();
            if w == 0
                || h == 0
                || w > 8192
                || h > 8192
                || u64::from(w) * u64::from(h) > MAX_JBIG2_PIXELS
            {
                return None;
            }
            page.decode().ok()?
        } else {
            let file = Jbig2File::new(&jbig2_bytes, &settings).ok()?;
            let page = file.page(0)?;
            let w = page.width();
            let h = page.height();
            if w == 0
                || h == 0
                || w > 8192
                || h > 8192
                || u64::from(w) * u64::from(h) > MAX_JBIG2_PIXELS
            {
                return None;
            }
            page.decode().ok()?
        };

    let w = bitmap.width();
    let h = bitmap.height();
    if w == 0 || h == 0 || w > 8192 || h > 8192 || u64::from(w) * u64::from(h) > MAX_JBIG2_PIXELS {
        return None;
    }
    let data = bitmap.data_u8().ok()?;
    let expected = (w as usize).checked_mul(h as usize)?;
    if data.len() < expected {
        return None;
    }
    Some((w, h, data[..expected].to_vec()))
}

/// Render a `JBIG2Decode` Image XObject (including `/ImageMask`, `/Indexed` 2-color palette,
/// `/Decode` polarity inversion, and `/SMask` / `/Mask`) into an inline PNG data URI.
pub(super) fn decode_jbig2_to_image(
    doc: &Document,
    resources: Option<&Dictionary>,
    stream: &Stream,
    filters: &[&[u8]],
    fill_rgb: [u8; 3],
) -> Option<ImageRender> {
    let (width, height, mut gray) = decode_jbig2_bitmap(doc, stream, filters)?;
    let inverted = is_decode_inverted(doc, stream);
    if inverted {
        for b in &mut gray {
            *b = 255 - *b;
        }
    }
    let is_image_mask = stream
        .dict
        .get_deref(b"ImageMask", doc)
        .and_then(Object::as_bool)
        .unwrap_or(false);

    if is_image_mask {
        // Default /Decode [0 1]: 0 (black) paints fill_rgb, 255 (white) is transparent.
        let (out_w, out_h, sampled_gray) = downsample_if_large(width, height, 1, &gray, false);
        let mut rgba = Vec::with_capacity((out_w as usize) * (out_h as usize) * 4);
        for &g in &sampled_gray {
            let alpha = 255 - g;
            if alpha > 0 {
                rgba.extend_from_slice(&[fill_rgb[0], fill_rgb[1], fill_rgb[2], alpha]);
            } else {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
        let png = encode_minimal_png(out_w, out_h, 8, 6, out_w as usize * 4, &rgba);
        return Some(ImageRender::DataUri(format!(
            "data:image/png;base64,{}",
            encode_base64(&png)
        )));
    }

    let cs_obj = stream.dict.get_deref(b"ColorSpace", doc).ok();
    let cs = cs_obj
        .and_then(|o| resolve_color_space(doc, resources, o))
        .unwrap_or_else(|| Arc::new(PdfColorSpace::DeviceGray));
    let alpha_plane = resolve_image_alpha_plane(doc, stream, width, height);

    if let PdfColorSpace::Indexed { ref palette_rgb } = *cs
        && !palette_rgb.is_empty()
    {
        let c0 = palette_rgb[0];
        let c1 = palette_rgb.get(1).copied().unwrap_or(c0);
        let mut rgb = Vec::with_capacity(gray.len().checked_mul(3)?);
        for &g in &gray {
            rgb.extend_from_slice(if g < 128 { &c0 } else { &c1 });
        }
        return Some(encode_rgb_or_rgba_image(
            width,
            height,
            &rgb,
            alpha_plane.as_deref(),
        ));
    }

    if let Some(alpha) = alpha_plane {
        let mut rgb = Vec::with_capacity(gray.len().checked_mul(3)?);
        for &g in &gray {
            rgb.extend_from_slice(&[g, g, g]);
        }
        return Some(encode_rgb_or_rgba_image(width, height, &rgb, Some(&alpha)));
    }

    if gray.iter().all(|&b| b == gray[0]) {
        return Some(ImageRender::SolidRgb([gray[0], gray[0], gray[0]]));
    }
    let (out_w, out_h, out_pixels) = downsample_if_large(width, height, 1, &gray, false);
    let png = encode_minimal_png(out_w, out_h, 8, 0, out_w as usize, &out_pixels);
    Some(ImageRender::DataUri(format!(
        "data:image/png;base64,{}",
        encode_base64(&png)
    )))
}

pub(super) fn decode_indexed_raster(
    width: u32,
    height: u32,
    bpc: i64,
    raw: &[u8],
    palette_rgb: &[[u8; 3]],
    alpha_plane: Option<&[u8]>,
    color_key_mask: Option<&[(u16, u16)]>,
) -> Option<ImageRender> {
    if palette_rgb.is_empty() || !matches!(bpc, 1 | 2 | 4 | 8) {
        return None;
    }
    let w = width as usize;
    let h = height as usize;
    if w.checked_mul(h)? > MAX_RASTER_PIXELS {
        return None;
    }
    let bpc_usize = bpc as usize;
    let row_bits = w.checked_mul(bpc_usize)?;
    let row_bytes = row_bits.div_ceil(8);
    let expected = row_bytes.checked_mul(h)?;
    if raw.len() < expected {
        return None;
    }
    let mask = ((1u16 << bpc_usize) - 1) as u8;
    let max_idx = palette_rgb.len() - 1;
    let scale =
        if width <= MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE && height <= MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE {
            1usize
        } else {
            width
                .max(height)
                .div_ceil(MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE)
                .max(2) as usize
        };
    let dst_w = w.div_ceil(scale);
    let dst_h = h.div_ceil(scale);
    let mut rgb = Vec::with_capacity(dst_w.checked_mul(dst_h)?.checked_mul(3)?);
    let has_alpha = alpha_plane.is_some() || color_key_mask.is_some();
    let mut eff_alpha: Option<Vec<u8>> = if has_alpha {
        Some(Vec::with_capacity(dst_w.checked_mul(dst_h)?))
    } else {
        None
    };

    for dy in 0..dst_h {
        let y = (dy * scale).min(h - 1);
        let row = &raw[y * row_bytes..(y + 1) * row_bytes];
        for dx in 0..dst_w {
            let x = (dx * scale).min(w - 1);
            let bit_pos = x * bpc_usize;
            let byte = row[bit_pos >> 3];
            let shift = 8 - bpc_usize - (bit_pos & 7);
            let idx = ((byte >> shift) & mask) as usize;
            let mut a_byte = alpha_plane
                .and_then(|a_buf| a_buf.get(y * w + x).copied())
                .unwrap_or(255);
            if let Some(ck) = color_key_mask
                && let Some(&(lo, hi)) = ck.first()
                && idx as u16 >= lo
                && idx as u16 <= hi
            {
                a_byte = 0;
            }
            if let Some(ref mut a_out) = eff_alpha {
                a_out.push(a_byte);
            }
            let color = palette_rgb[idx.min(max_idx)];
            rgb.extend_from_slice(&color);
        }
    }

    Some(encode_rgb_or_rgba_image(
        dst_w as u32,
        dst_h as u32,
        &rgb,
        eff_alpha.as_deref(),
    ))
}

pub(super) fn extract_decode_parms<'a>(
    doc: &'a Document,
    stream: &'a Stream,
    filter_idx: usize,
) -> Option<&'a Dictionary> {
    let obj = stream.dict.get_deref(b"DecodeParms", doc).ok()?;
    match obj {
        Object::Dictionary(d) => Some(d),
        Object::Array(arr) => arr
            .get(filter_idx)
            .or_else(|| arr.first())
            .and_then(|o| match o {
                Object::Dictionary(d) => Some(d),
                Object::Reference(id) => doc.get_dictionary(*id).ok(),
                _ => None,
            }),
        _ => None,
    }
}

pub(super) fn expand_1bit_mask_to_rgba_downsampled(
    width: u32,
    height: u32,
    packed: &[u8],
    fill_rgb: [u8; 3],
) -> (u32, u32, Vec<u8>) {
    let w = width as usize;
    let h = height as usize;
    let row_bytes = w.div_ceil(8);
    if width <= MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE && height <= MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE {
        let mut rgba = Vec::with_capacity(w * h * 4);
        for y in 0..h {
            let row = &packed[y * row_bytes..(y + 1) * row_bytes];
            for x in 0..w {
                let bit = (row[x >> 3] >> (7 - (x & 7))) & 1;
                if bit == 0 {
                    rgba.extend_from_slice(&[fill_rgb[0], fill_rgb[1], fill_rgb[2], 255]);
                } else {
                    rgba.extend_from_slice(&[0, 0, 0, 0]);
                }
            }
        }
        return (width, height, rgba);
    }

    let scale = width
        .max(height)
        .div_ceil(MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE)
        .max(2) as usize;
    let dst_w = w.div_ceil(scale);
    let dst_h = h.div_ceil(scale);
    let mut rgba = Vec::with_capacity(dst_w * dst_h * 4);
    for dy in 0..dst_h {
        let y0 = dy * scale;
        let y1 = (y0 + scale).min(h);
        for dx in 0..dst_w {
            let x0 = dx * scale;
            let x1 = (x0 + scale).min(w);
            let total = ((y1 - y0) * (x1 - x0)) as u32;
            let mut painted = 0u32;
            for sy in y0..y1 {
                let row = &packed[sy * row_bytes..(sy + 1) * row_bytes];
                for sx in x0..x1 {
                    let bit = (row[sx >> 3] >> (7 - (sx & 7))) & 1;
                    if bit == 0 {
                        painted += 1;
                    }
                }
            }
            let alpha = ((painted * 255) / total) as u8;
            if alpha > 0 {
                rgba.extend_from_slice(&[fill_rgb[0], fill_rgb[1], fill_rgb[2], alpha]);
            } else {
                rgba.extend_from_slice(&[0, 0, 0, 0]);
            }
        }
    }
    (dst_w as u32, dst_h as u32, rgba)
}

pub(super) fn downsample_1bit_gray(width: u32, height: u32, packed: &[u8]) -> (u32, u32, Vec<u8>) {
    let w = width as usize;
    let h = height as usize;
    let row_bytes = w.div_ceil(8);
    let scale = width
        .max(height)
        .div_ceil(MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE)
        .max(2) as usize;
    let dst_w = w.div_ceil(scale);
    let dst_h = h.div_ceil(scale);
    let mut gray = Vec::with_capacity(dst_w * dst_h);
    for dy in 0..dst_h {
        let y0 = dy * scale;
        let y1 = (y0 + scale).min(h);
        for dx in 0..dst_w {
            let x0 = dx * scale;
            let x1 = (x0 + scale).min(w);
            let total = ((y1 - y0) * (x1 - x0)) as u32;
            let mut white = 0u32;
            for sy in y0..y1 {
                let row = &packed[sy * row_bytes..(sy + 1) * row_bytes];
                for sx in x0..x1 {
                    let bit = (row[sx >> 3] >> (7 - (sx & 7))) & 1;
                    if bit != 0 {
                        white += 1;
                    }
                }
            }
            gray.push(((white * 255) / total) as u8);
        }
    }
    (dst_w as u32, dst_h as u32, gray)
}

/// 2x box downsample large images (>1600px) so 300dpi scanned pages stay crisp and compact.
pub(super) fn downsample_if_large(
    width: u32,
    height: u32,
    channels: usize,
    pixels: &[u8],
    inverted: bool,
) -> (u32, u32, Vec<u8>) {
    if width <= MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE && height <= MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE {
        let out = if inverted {
            pixels.iter().map(|&b| 255 - b).collect()
        } else {
            pixels.to_vec()
        };
        return (width, height, out);
    }
    let scale = (width.max(height) / MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE).clamp(2, 4) as usize;
    let src_w = width as usize;
    let src_h = height as usize;
    let dst_w = src_w.div_ceil(scale);
    let dst_h = src_h.div_ceil(scale);
    let mut out = vec![0u8; dst_w * dst_h * channels];

    for dy in 0..dst_h {
        let y0 = dy * scale;
        let y1 = (y0 + scale).min(src_h);
        for dx in 0..dst_w {
            let x0 = dx * scale;
            let x1 = (x0 + scale).min(src_w);
            let count = ((y1 - y0) * (x1 - x0)) as u32;
            let mut sums = [0u32; 4];
            for sy in y0..y1 {
                let row_base = sy * src_w * channels;
                for sx in x0..x1 {
                    let off = row_base + sx * channels;
                    for (c, sum) in sums.iter_mut().enumerate().take(channels) {
                        let v = pixels[off + c];
                        *sum += u32::from(if inverted { 255 - v } else { v });
                    }
                }
            }
            let dst_off = (dy * dst_w + dx) * channels;
            for (c, &sum) in sums.iter().enumerate().take(channels) {
                out[dst_off + c] = (sum / count) as u8;
            }
        }
    }
    (dst_w as u32, dst_h as u32, out)
}

pub(super) fn encode_minimal_png(
    width: u32,
    height: u32,
    bit_depth: u8,
    color_type: u8,
    row_bytes: usize,
    pixels: &[u8],
) -> Vec<u8> {
    let mut scanlines = Vec::with_capacity((row_bytes + 1) * height as usize);
    for y in 0..height as usize {
        scanlines.push(0u8); // Filter type 0 (None)
        scanlines.extend_from_slice(&pixels[y * row_bytes..(y + 1) * row_bytes]);
    }
    let idat = zlib_compress(&scanlines);

    let mut png = Vec::with_capacity(64 + idat.len());
    png.extend_from_slice(&[137, 80, 78, 71, 13, 10, 26, 10]);

    let mut ihdr = [0u8; 13];
    ihdr[0..4].copy_from_slice(&width.to_be_bytes());
    ihdr[4..8].copy_from_slice(&height.to_be_bytes());
    ihdr[8] = bit_depth;
    ihdr[9] = color_type;
    write_png_chunk(&mut png, b"IHDR", &ihdr);
    write_png_chunk(&mut png, b"IDAT", &idat);
    write_png_chunk(&mut png, b"IEND", &[]);
    png
}

pub(super) fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_ieee(chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

pub(super) fn crc32_ieee(prefix: &[u8], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in prefix.iter().chain(data.iter()) {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

pub(super) fn zlib_compress(data: &[u8]) -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec_zlib(data, 6)
}

pub(super) fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    let (chunks, rem) = input.as_chunks::<3>();
    for c in chunks {
        let n = (u32::from(c[0]) << 16) | (u32::from(c[1]) << 8) | u32::from(c[2]);
        out.push(char::from(TABLE[((n >> 18) & 63) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 63) as usize]));
        out.push(char::from(TABLE[((n >> 6) & 63) as usize]));
        out.push(char::from(TABLE[(n & 63) as usize]));
    }
    if rem.len() == 1 {
        let n = u32::from(rem[0]) << 16;
        out.push(char::from(TABLE[((n >> 18) & 63) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 63) as usize]));
        out.push('=');
        out.push('=');
    } else if rem.len() == 2 {
        let n = (u32::from(rem[0]) << 16) | (u32::from(rem[1]) << 8);
        out.push(char::from(TABLE[((n >> 18) & 63) as usize]));
        out.push(char::from(TABLE[((n >> 12) & 63) as usize]));
        out.push(char::from(TABLE[((n >> 6) & 63) as usize]));
        out.push('=');
    }
    out
}
