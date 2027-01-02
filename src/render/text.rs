// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

impl<'a> PageRenderer<'a, '_> {
    pub(super) fn advance_text_line(&mut self) {
        let ty = -self.state.text_leading;
        self.text_line_mat = self.text_line_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, ty]));
        self.text_mat = self.text_line_mat;
    }

    pub(super) fn flush_text_clip(&mut self) {
        let content = std::mem::take(&mut self.text_clip_buf);
        self.push_clip_markup(&content);
    }

    fn shift_text_mat(&mut self, shift: f64, is_vertical: bool, h_scale: f64) {
        let (dx, dy) = if is_vertical {
            (0.0, shift)
        } else {
            (shift * h_scale, 0.0)
        };
        self.text_mat = self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, dx, dy]));
    }

    pub(super) fn draw_tj_array(
        &mut self,
        items: &[Object],
        fonts: FontScope<'a, '_>,
        resources: Option<&'a Dictionary>,
        depth: usize,
    ) {
        let font = fonts.get(&self.state.font_key);
        if let Some(f) = font
            && let Some(ref t3) = f.type3
            && depth < MAX_FORM_DEPTH
        {
            let h_scale = self.state.horiz_scale / 100.0;
            let font_sz = self.state.font_size;
            for item in items {
                match item {
                    Object::String(bytes, _) => {
                        self.draw_type3_text_run(bytes, f, t3, fonts, resources, depth);
                    }
                    other => {
                        if let Some(n) = obj_f64(other) {
                            self.shift_text_mat(-n / 1000.0 * font_sz, false, h_scale);
                        }
                    }
                }
            }
            return;
        }
        if let Some(f) = font
            && let Some(font_id) = f.embedded_font_id
            && self.embedded_fonts.contains_key(&font_id)
        {
            let h_scale = self.state.horiz_scale / 100.0;
            let font_sz = self.state.font_size;
            for item in items {
                match item {
                    Object::String(bytes, _) => {
                        self.draw_embedded_text_run(bytes, f, font_id);
                    }
                    other => {
                        if let Some(n) = obj_f64(other) {
                            self.shift_text_mat(-n / 1000.0 * font_sz, f.is_vertical, h_scale);
                        }
                    }
                }
            }
            return;
        }

        let mut combined = String::new();
        let mut start_tm = self.text_mat;
        let h_scale = self.state.horiz_scale / 100.0;
        let font_sz = self.state.font_size.abs().max(1e-3);
        let is_vert = font.is_some_and(|f| f.is_vertical);

        for item in items {
            match item {
                Object::String(bytes, _) => {
                    let text = decode_pdf_run(bytes, font);
                    let adv = font
                        .and_then(|f| {
                            f.measure_run_advance(
                                bytes,
                                font_sz,
                                h_scale,
                                self.state.char_spacing,
                                self.state.word_spacing,
                            )
                        })
                        .unwrap_or_else(|| {
                            estimate_text_advance(&text, font_sz, h_scale, self.state.char_spacing)
                        });
                    combined.push_str(&text);
                    if is_vert {
                        self.text_mat = self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, -adv]));
                    } else {
                        self.text_mat = self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, adv, 0.0]));
                    }
                }
                other => {
                    if let Some(n) = obj_f64(other) {
                        let shift = -n / 1000.0 * font_sz;
                        let should_split = if is_vert { n.abs() > 220.0 } else { n < -220.0 };
                        if should_split && !combined.is_empty() {
                            self.emit_svg_text(&combined, start_tm, font, false);
                            combined.clear();
                        }
                        self.shift_text_mat(shift, is_vert, h_scale);
                        if should_split {
                            start_tm = self.text_mat;
                        }
                    }
                }
            }
        }
        if !combined.is_empty() {
            self.emit_svg_text(&combined, start_tm, font, false);
        }
    }

    pub(super) fn draw_text_bytes(
        &mut self,
        bytes: &[u8],
        fonts: FontScope<'a, '_>,
        resources: Option<&'a Dictionary>,
        depth: usize,
    ) {
        let font = fonts.get(&self.state.font_key);
        if let Some(f) = font
            && let Some(ref t3) = f.type3
            && depth < MAX_FORM_DEPTH
        {
            self.draw_type3_text_run(bytes, f, t3, fonts, resources, depth);
            return;
        }
        if let Some(f) = font
            && let Some(font_id) = f.embedded_font_id
            && self.embedded_fonts.contains_key(&font_id)
        {
            self.draw_embedded_text_run(bytes, f, font_id);
            return;
        }
        let text = decode_pdf_run(bytes, font);
        if text.is_empty() {
            return;
        }
        let start_tm = self.text_mat;
        let h_scale = self.state.horiz_scale / 100.0;
        let font_sz = self.state.font_size.abs().max(1e-3);
        let adv = font
            .and_then(|f| {
                f.measure_run_advance(
                    bytes,
                    font_sz,
                    h_scale,
                    self.state.char_spacing,
                    self.state.word_spacing,
                )
            })
            .unwrap_or_else(|| {
                estimate_text_advance(&text, font_sz, h_scale, self.state.char_spacing)
            });
        self.emit_svg_text(&text, start_tm, font, false);
        if font.is_some_and(|f| f.is_vertical) {
            self.text_mat = self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, -adv]));
        } else {
            self.text_mat = self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, adv, 0.0]));
        }
    }

    /// Execute Type 3 `/CharProcs` content streams for each character code (ISO 32000-1 §9.6.5).
    fn draw_type3_text_run(
        &mut self,
        bytes: &[u8],
        font: &FontInfo<'a>,
        t3: &Type3FontInfo<'a>,
        parent_fonts: FontScope<'a, '_>,
        resources: Option<&'a Dictionary>,
        depth: usize,
    ) {
        if self.oc_hidden_depth > 0 {
            return;
        }
        let start_tm = self.text_mat;
        let h_scale = self.state.horiz_scale / 100.0;
        let font_sz = self.state.font_size;
        let t3_res = t3.resources.or(resources);
        let t3_own_fonts = t3
            .resources
            .filter(|r| r.has(b"Font"))
            .map(|r| build_font_map(self.doc, Some(r)));
        let t3_fonts = match t3_own_fonts.as_ref().filter(|m| !m.is_empty()) {
            Some(own) => FontScope::child(own, &parent_fonts),
            None => parent_fonts,
        };
        let scale_x = t3.font_matrix.0[0].abs().max(1e-6);

        for &b in bytes {
            if self.svg_budget_exhausted() {
                break;
            }
            let glyph_name = font.encoding_names.get(&b).map(String::as_str).or_else(|| {
                if b.is_ascii_graphic() {
                    std::str::from_utf8(std::slice::from_ref(&b)).ok()
                } else {
                    None
                }
            });
            self.last_t3_wx = None;
            if let Some(name) = glyph_name
                && let Some(&proc_id) = t3.char_procs.get(name)
                && let Ok(proc_stream) = self.doc.get_object(proc_id).and_then(Object::as_stream)
                && let Some(proc_bytes) = self.decompress_stream_with_budget(
                    proc_stream,
                    Some(proc_id),
                    MAX_PAGE_CONTENT_BYTES,
                )
            {
                let saved_state = self.state.clone();
                let saved_tm = self.text_mat;
                let saved_tlm = self.text_line_mat;

                let glyph_ctm = self
                    .state
                    .ctm
                    .mul(self.text_mat)
                    .mul(Mat([
                        font_sz * h_scale,
                        0.0,
                        0.0,
                        font_sz,
                        0.0,
                        self.state.text_rise,
                    ]))
                    .mul(t3.font_matrix);
                self.state.ctm = glyph_ctm;
                self.run_stream(&proc_bytes, t3_res, t3_fonts, depth + 1);

                self.state = saved_state;
                self.text_mat = saved_tm;
                self.text_line_mat = saved_tlm;
            }

            let w_glyph = font
                .w0
                .get(&u16::from(b))
                .copied()
                .or(self.last_t3_wx)
                .unwrap_or(font.default_w0);
            let ws = if b == 32 {
                self.state.word_spacing
            } else {
                0.0
            };
            let adv = (w_glyph * scale_x * font_sz + self.state.char_spacing + ws) * h_scale;
            self.text_mat = self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, adv, 0.0]));
        }

        if self.state.render_mode != 3 {
            let decoded = decode_pdf_run(bytes, Some(font));
            if !decoded.trim().is_empty() {
                self.emit_svg_text(&decoded, start_tm, Some(font), true);
            }
        }
    }

    fn draw_embedded_text_run(&mut self, bytes: &[u8], font: &FontInfo<'a>, font_id: ObjectId) {
        let Some(embedded) = self.embedded_fonts.get(&font_id) else {
            return;
        };
        let start_tm = self.text_mat;
        let h_scale = self.state.horiz_scale / 100.0;
        let font_sz = self.state.font_size;
        let is_cff_cid = matches!(embedded, EmbeddedFont::Cff(c) if c.is_cid());
        let use_two_byte = font.is_cid || is_cff_cid;

        // ISO 32000-1 Table 106 Text Rendering Modes (Tr 0..=7)
        let mode = self.state.render_mode.clamp(0, 7);
        let do_fill = matches!(mode, 0 | 2 | 4 | 6);
        let do_stroke = matches!(mode, 1 | 2 | 5 | 6);
        let do_clip = matches!(mode, 4..=7);

        let mut common_attrs = String::with_capacity(64);
        common_attrs.push_str(r#" fill=""#);
        if do_fill {
            Self::write_paint_value(
                &mut common_attrs,
                self.state.fill_pattern.as_deref(),
                self.state.fill_rgb,
            );
        } else {
            common_attrs.push_str("none");
        }
        common_attrs.push('"');
        if do_fill && self.state.fill_alpha < 0.999 {
            let _ = write!(
                common_attrs,
                r#" fill-opacity="{:.3}""#,
                self.state.fill_alpha
            );
        }
        if do_stroke {
            let glyph_sw = (self.state.line_width / (0.001 * font_sz.abs().max(1e-3))).max(1.0);
            common_attrs.push_str(r#" stroke=""#);
            Self::write_paint_value(
                &mut common_attrs,
                self.state.stroke_pattern.as_deref(),
                self.state.stroke_rgb,
            );
            let _ = write!(common_attrs, r#"" stroke-width="{glyph_sw:.2}""#);
            if self.state.stroke_alpha < 0.999 {
                let _ = write!(
                    common_attrs,
                    r#" stroke-opacity="{:.3}""#,
                    self.state.stroke_alpha
                );
            }
        }
        self.write_paint_state_attrs(&mut common_attrs);

        let base_mat = self.geom.page_to_svg.mul(self.state.ctm);
        let sx_s = 0.001 * font_sz * h_scale;
        let sy_s = 0.001 * font_sz;
        let char_spacing = self.state.char_spacing;
        let word_spacing = self.state.word_spacing;
        let text_rise = self.state.text_rise;

        for_each_char_code(bytes, use_two_byte, |code| {
            if self.svg_budget_exhausted() {
                return;
            }
            let gid = resolve_embedded_gid(embedded, font, code);
            let (glyph_seq_id, glyph_width) = if let Some(gid) = gid {
                if let Some(&cached) = self.glyph_defs.get(&(font_id, gid)) {
                    cached
                } else {
                    let rendered = match embedded {
                        EmbeddedFont::Cff(cff) => cff.render_gid(gid).map(|g| (g.path_d, g.width)),
                        EmbeddedFont::Ttf(ttf) => ttf.render_gid(gid).map(|g| (g.path_d, g.width)),
                        EmbeddedFont::Type1(t1) => {
                            t1.render_gid(gid).map(|g| (g.path_d, Some(g.width)))
                        }
                    };
                    if let Some((path_d, width)) = rendered {
                        let seq_opt = if path_d.is_empty() {
                            None
                        } else {
                            let seq = self.glyph_seq;
                            self.glyph_seq += 1;
                            let _ =
                                writeln!(self.defs, r#"<path id="g{seq}" d="{}"/>"#, path_d.trim());
                            Some(seq)
                        };
                        self.glyph_defs.insert((font_id, gid), (seq_opt, width));
                        (seq_opt, width)
                    } else {
                        (None, None)
                    }
                }
            } else {
                (None, None)
            };

            let ws = if code == 32 { word_spacing } else { 0.0 };
            let (ox, oy, dx, dy) = if font.is_vertical {
                let (w1, vx, vy) = font.vert_metrics(code, glyph_width);
                let adv_y = w1 * 0.001 * font_sz + char_spacing + ws;
                (-vx, -vy, 0.0, adv_y)
            } else {
                let w0 = font.horiz_width(code, glyph_width);
                let adv_x = (w0 * 0.001 * font_sz + char_spacing + ws) * h_scale;
                (0.0, 0.0, adv_x, 0.0)
            };

            if self.oc_hidden_depth == 0
                && (do_fill || do_stroke || do_clip)
                && let Some(seq) = glyph_seq_id
            {
                let glyph_mat = Mat([sx_s, 0.0, 0.0, sy_s, ox * sx_s, oy * sy_s + text_rise]);
                let svg_mat = base_mat.mul(self.text_mat).mul(glyph_mat);
                let [ma, mb, mc, md, me, mf] = svg_mat.0;

                if do_fill || do_stroke {
                    let _ = writeln!(
                        self.body,
                        r##"<use href="#g{seq}" transform="matrix({ma:.5} {mb:.5} {mc:.5} {md:.5} {me:.2} {mf:.2})"{common_attrs}/>"##
                    );
                }
                if do_clip {
                    let _ = write!(
                        self.text_clip_buf,
                        r##"<use href="#g{seq}" transform="matrix({ma:.5} {mb:.5} {mc:.5} {md:.5} {me:.2} {mf:.2})"/>"##
                    );
                }
            }

            self.text_mat = self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, dx, dy]));
        });

        // Emit an invisible selectable/searchable SVG text overlay for embedded vector runs
        if self.oc_hidden_depth == 0 && (do_fill || do_stroke) && !self.svg_budget_exhausted() {
            let decoded = decode_pdf_run(bytes, Some(font));
            if !decoded.trim().is_empty() {
                self.emit_svg_text(&decoded, start_tm, Some(font), true);
            }
        }
    }

    pub(super) fn emit_svg_text(
        &mut self,
        text: &str,
        tm: Mat,
        font: Option<&FontInfo<'a>>,
        invisible_overlay: bool,
    ) {
        if self.oc_hidden_depth > 0 {
            return;
        }
        let mode = self.state.render_mode.clamp(0, 7);
        let do_fill = matches!(mode, 0 | 2 | 4 | 6);
        let do_stroke = matches!(mode, 1 | 2 | 5 | 6);
        if (!do_fill && !do_stroke) || text.trim().is_empty() {
            return;
        }
        let full = self.geom.page_to_svg.mul(self.state.ctm).mul(tm);
        let (sx, sy) = full.apply(0.0, self.state.text_rise);
        let raw_size = (self.state.font_size * full.scale_mag()).abs();
        if !sx.is_finite() || !sy.is_finite() || !raw_size.is_finite() {
            return;
        }
        let eff_size = raw_size.clamp(2.0, 400.0);
        let family = font.map_or(
            r#""Bunsen Mincho", "Hiragino Mincho ProN", "Yu Mincho", serif"#,
            |f| f.css_family,
        );
        let writing_mode = if font.is_some_and(|f| f.is_vertical) {
            r#" writing-mode="tb""#
        } else {
            ""
        };
        let angle_rad = full.0[1].atan2(full.0[0]);
        let has_rot = angle_rad.is_finite() && angle_rad.abs() > 0.01;

        if invisible_overlay {
            let _ = write!(
                self.body,
                r#"<text x="{sx:.2}" y="{sy:.2}" font-size="{eff_size:.2}" font-family='{family}'{writing_mode} fill="none" fill-opacity="0""#
            );
            if has_rot {
                let deg = angle_rad.to_degrees();
                let _ = write!(
                    self.body,
                    r#" transform="rotate({deg:.2} {sx:.2} {sy:.2})""#
                );
            }
            let _ = writeln!(
                self.body,
                r#" xml:space="preserve">{}</text>"#,
                escape_xml(text)
            );
            return;
        }

        let weight = if font.is_some_and(|f| f.bold) {
            r#" font-weight="700""#
        } else {
            ""
        };
        let style = if font.is_some_and(|f| f.italic) {
            r#" font-style="italic""#
        } else {
            ""
        };
        let _ = write!(
            self.body,
            r#"<text x="{sx:.2}" y="{sy:.2}" font-size="{eff_size:.2}" font-family='{family}'{weight}{style}{writing_mode} fill=""#
        );
        if do_fill {
            Self::write_paint_value(
                &mut self.body,
                self.state.fill_pattern.as_deref(),
                self.state.fill_rgb,
            );
        } else {
            self.body.push_str("none");
        }
        self.body.push('"');
        if do_fill && self.state.fill_alpha < 0.999 {
            let _ = write!(self.body, r#" fill-opacity="{:.3}""#, self.state.fill_alpha);
        }
        if do_stroke {
            let sw = (self.state.line_width * self.state.ctm.scale_mag()).max(0.25);
            self.body.push_str(r#" stroke=""#);
            Self::write_paint_value(
                &mut self.body,
                self.state.stroke_pattern.as_deref(),
                self.state.stroke_rgb,
            );
            let _ = write!(self.body, r#"" stroke-width="{sw:.2}""#);
            if self.state.stroke_alpha < 0.999 {
                let _ = write!(
                    self.body,
                    r#" stroke-opacity="{:.3}""#,
                    self.state.stroke_alpha
                );
            }
        }
        if has_rot {
            let deg = angle_rad.to_degrees();
            let _ = write!(
                self.body,
                r#" transform="rotate({deg:.2} {sx:.2} {sy:.2})""#
            );
        }
        let mut out = std::mem::take(&mut self.body);
        self.write_paint_state_attrs(&mut out);
        let _ = writeln!(out, r#" xml:space="preserve">{}</text>"#, escape_xml(text));
        self.body = out;
    }
}
