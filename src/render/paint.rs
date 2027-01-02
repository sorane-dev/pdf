// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

impl<'a> PageRenderer<'a, '_> {
    /// Apply `rg`/`RG`, `g`/`G`, or `k`/`K` device color operators without heap allocation.
    pub(super) fn apply_device_color(
        &mut self,
        is_stroke: bool,
        device_name: &[u8],
        args: &[Object],
        resources: Option<&'a Dictionary>,
    ) {
        let cs = self.resolve_cached_device_cs(resources, device_name);
        let mut nums = [0.0f64; 4];
        let mut count = 0usize;
        for obj in args {
            if let Some(v) = obj_f64(obj)
                && count < nums.len()
            {
                nums[count] = v;
                count += 1;
            }
        }
        let rgb = cs
            .to_rgb(&nums[..count])
            .or_else(|| operands_auto_color(args));
        if is_stroke {
            self.state.stroke_cs = cs;
            self.state.stroke_pattern = None;
            if let Some(rgb) = rgb {
                self.state.stroke_rgb = rgb;
            }
        } else {
            self.state.fill_cs = cs;
            self.state.fill_pattern = None;
            if let Some(rgb) = rgb {
                self.state.fill_rgb = rgb;
            }
        }
    }

    pub(super) fn apply_sc_color(
        &mut self,
        is_stroke: bool,
        args: &[Object],
        resources: Option<&'a Dictionary>,
        fonts: FontScope<'a, '_>,
        depth: usize,
    ) {
        let cs = if is_stroke {
            Arc::clone(&self.state.stroke_cs)
        } else {
            Arc::clone(&self.state.fill_cs)
        };
        if cs.is_pattern() {
            if let Some(pat_name) = args.last().and_then(|o| o.as_name().ok()) {
                let mut nums = [0.0f64; 16];
                let mut count = 0usize;
                for obj in &args[..args.len().saturating_sub(1)] {
                    if let Some(v) = obj_f64(obj)
                        && count < nums.len()
                    {
                        nums[count] = v;
                        count += 1;
                    }
                }
                let tint_rgb = if count == 0 {
                    None
                } else {
                    cs.to_rgb(&nums[..count])
                        .or_else(|| operands_auto_color(args))
                };
                if let Some(url) = self.define_pattern(resources, pat_name, tint_rgb, fonts, depth)
                {
                    if is_stroke {
                        self.state.stroke_pattern = Some(url);
                    } else {
                        self.state.fill_pattern = Some(url);
                    }
                }
            }
            return;
        }
        let mut nums = [0.0f64; 16];
        let mut count = 0usize;
        for obj in args {
            if let Some(v) = obj_f64(obj)
                && count < nums.len()
            {
                nums[count] = v;
                count += 1;
            }
        }
        if let Some(rgb) = cs
            .to_rgb(&nums[..count])
            .or_else(|| operands_auto_color(args))
        {
            if is_stroke {
                self.state.stroke_pattern = None;
                self.state.stroke_rgb = rgb;
            } else {
                self.state.fill_pattern = None;
                self.state.fill_rgb = rgb;
            }
        }
    }

    pub(super) fn define_pattern(
        &mut self,
        resources: Option<&'a Dictionary>,
        name: &[u8],
        tint_rgb: Option<[u8; 3]>,
        parent_fonts: FontScope<'a, '_>,
        depth: usize,
    ) -> Option<String> {
        if depth > MAX_FORM_DEPTH || self.svg_budget_exhausted() {
            return None;
        }
        let res = resources?;
        let pat_map = res
            .get_deref(b"Pattern", self.doc)
            .and_then(Object::as_dict)
            .ok()?;
        let pat_id = pat_map.get(name).ok().and_then(|o| o.as_reference().ok());
        let pat_obj = pat_map.get_deref(name, self.doc).ok()?;
        let (pat_dict, pat_stream) = match pat_obj {
            Object::Dictionary(d) => (d, None),
            Object::Stream(s) => (&s.dict, Some(s)),
            _ => return None,
        };
        let ptype = pat_dict
            .get_deref(b"PatternType", self.doc)
            .and_then(Object::as_i64)
            .unwrap_or(0);
        let pat_mat = pat_dict
            .get_deref(b"Matrix", self.doc)
            .and_then(Object::as_array)
            .ok()
            .and_then(|a| operands_mat(a))
            .unwrap_or_else(Mat::identity);

        match ptype {
            // Shading Pattern (ISO 32000-1 §8.7.4)
            2 => {
                let sh_obj = pat_dict.get_deref(b"Shading", self.doc).ok()?;
                let sh_dict = match sh_obj {
                    Object::Dictionary(d) => d,
                    Object::Stream(s) => &s.dict,
                    _ => return None,
                };
                let pat_ca = pat_dict
                    .get_deref(b"ExtGState", self.doc)
                    .and_then(Object::as_dict)
                    .ok()
                    .and_then(|gs| gs.get_deref(b"ca", self.doc).ok())
                    .and_then(obj_f64)
                    .map(|v| v.clamp(0.0, 1.0))
                    .unwrap_or(1.0);
                // Pattern coordinate space is relative to initial page space via pat_mat
                let saved_ctm = self.state.ctm;
                self.state.ctm = pat_mat;
                let res_gid = self.define_shading_gradient(sh_dict, resources);
                self.state.ctm = saved_ctm;
                if let Some((gid, _)) = res_gid {
                    if pat_ca < 0.995 {
                        if self.svg_budget_exhausted() {
                            return None;
                        }
                        self.pattern_seq += 1;
                        let pid = format!("pat{}", self.pattern_seq);
                        let vw = self.geom.view_width;
                        let vh = self.geom.view_height;
                        let _ = writeln!(
                            self.defs,
                            r#"<pattern id="{pid}" patternUnits="userSpaceOnUse" x="0" y="0" width="{vw:.2}" height="{vh:.2}"><rect x="0" y="0" width="{vw:.2}" height="{vh:.2}" fill="url(#{gid})" fill-opacity="{pat_ca:.3}"/></pattern>"#
                        );
                        return Some(format!("url(#{pid})"));
                    }
                    return Some(format!("url(#{gid})"));
                }
                // Function & Mesh Shadings (Types 1, 4, 5, 6, 7) via rasterized PNG pattern
                let pdf_to_svg = self.geom.page_to_svg.mul(pat_mat).0;
                let raster = rasterize_mesh_or_function_shading(
                    self.doc,
                    resources,
                    sh_obj,
                    pdf_to_svg,
                    self.geom.view_width,
                    self.geom.view_height,
                )?;
                let href = encode_png_data_uri(
                    raster.width_px,
                    raster.height_px,
                    8,
                    6,
                    raster.width_px as usize * 4,
                    &raster.rgba,
                );
                let op_attr = if pat_ca < 0.995 {
                    format!(r#" opacity="{pat_ca:.3}""#)
                } else {
                    String::new()
                };
                if self.svg_budget_exhausted() {
                    return None;
                }
                self.pattern_seq += 1;
                let pid = format!("pat{}", self.pattern_seq);
                let vw = self.geom.view_width;
                let vh = self.geom.view_height;
                let _ = writeln!(
                    self.defs,
                    r#"<pattern id="{pid}" patternUnits="userSpaceOnUse" x="0" y="0" width="{vw:.2}" height="{vh:.2}"><image x="{:.2}" y="{:.2}" width="{:.2}" height="{:.2}" preserveAspectRatio="none" href="{href}"{op_attr}/></pattern>"#,
                    raster.x, raster.y, raster.w, raster.h
                );
                Some(format!("url(#{pid})"))
            }
            // Tiling Pattern (ISO 32000-1 §8.7.3)
            1 => {
                let stream = pat_stream?;
                let bbox_arr = pat_dict
                    .get_deref(b"BBox", self.doc)
                    .and_then(Object::as_array)
                    .ok()?;
                if bbox_arr.len() != 4 {
                    return None;
                }
                let (bx0, by0, bx1, by1) = (
                    obj_f64(&bbox_arr[0])?,
                    obj_f64(&bbox_arr[1])?,
                    obj_f64(&bbox_arr[2])?,
                    obj_f64(&bbox_arr[3])?,
                );
                let bbox_w = (bx1 - bx0).abs().max(1e-3);
                let bbox_h = (by1 - by0).abs().max(1e-3);
                let x_step = pat_dict
                    .get_deref(b"XStep", self.doc)
                    .ok()
                    .and_then(obj_f64)
                    .map(f64::abs)
                    .filter(|&v| v > 1e-3)
                    .unwrap_or(bbox_w);
                let y_step = pat_dict
                    .get_deref(b"YStep", self.doc)
                    .ok()
                    .and_then(obj_f64)
                    .map(f64::abs)
                    .filter(|&v| v > 1e-3)
                    .unwrap_or(bbox_h);
                let pat_bytes =
                    self.decompress_stream_with_budget(stream, pat_id, MAX_PAGE_CONTENT_BYTES)?;

                let own_res = pat_dict
                    .get_deref(b"Resources", self.doc)
                    .and_then(Object::as_dict)
                    .ok();
                let pat_res = own_res.or(resources);

                // Render tiling cell into a temporary buffer in pattern user space
                let saved_body = std::mem::take(&mut self.body);
                let saved_len = saved_body.len();
                self.saved_body_bytes = self.saved_body_bytes.saturating_add(saved_len);
                let saved_state = self.state.clone();
                let saved_geom = self.geom;

                self.state = GraphicsState::default();
                if let Some(rgb) = tint_rgb {
                    self.state.fill_rgb = rgb;
                    self.state.stroke_rgb = rgb;
                }
                // Pattern cell coordinates: identity Y-up mapped directly into pattern space
                self.geom = PageGeometry {
                    view_width: x_step,
                    view_height: y_step,
                    width_pt: x_step,
                    height_pt: y_step,
                    page_to_svg: Mat([1.0, 0.0, 0.0, 1.0, -bx0.min(bx1), -by0.min(by1)]),
                };
                self.run_stream_with_own_res(&pat_bytes, own_res, pat_res, parent_fonts, depth + 1);
                let cell_body = std::mem::replace(&mut self.body, saved_body);
                self.saved_body_bytes = self.saved_body_bytes.saturating_sub(saved_len);
                self.state = saved_state;
                self.geom = saved_geom;

                if cell_body.trim().is_empty() || self.svg_budget_exhausted() {
                    return None;
                }
                self.pattern_seq += 1;
                let pid = format!("pat{}", self.pattern_seq);
                // Clip cell content to BBox when BBox is strictly smaller than (XStep, YStep)
                let cell_markup = if bbox_w + 0.01 < x_step || bbox_h + 0.01 < y_step {
                    self.clip_seq += 1;
                    let cid = format!("cp{}", self.clip_seq);
                    let _ = writeln!(
                        self.defs,
                        r#"<clipPath id="{cid}"><rect x="0" y="0" width="{bbox_w:.2}" height="{bbox_h:.2}"/></clipPath>"#
                    );
                    format!(r#"<g clip-path="url(#{cid})">{cell_body}</g>"#)
                } else {
                    cell_body
                };
                // Map pattern cell space -> page user space -> SVG viewport
                let pat_to_svg = self.geom.page_to_svg.mul(pat_mat).mul(Mat([
                    1.0,
                    0.0,
                    0.0,
                    1.0,
                    bx0.min(bx1),
                    by0.min(by1),
                ]));
                let [ma, mb, mc, md, me, mf] = pat_to_svg.0;
                let _ = writeln!(
                    self.defs,
                    r#"<pattern id="{pid}" patternUnits="userSpaceOnUse" width="{x_step:.2}" height="{y_step:.2}" patternTransform="matrix({ma:.5} {mb:.5} {mc:.5} {md:.5} {me:.2} {mf:.2})">{cell_markup}</pattern>"#
                );
                Some(format!("url(#{pid})"))
            }
            _ => None,
        }
    }

    fn write_gradient_stops(out: &mut String, stops: &[(f64, [u8; 3])]) {
        for &(offset, [r, g, b]) in stops {
            let pct = (offset.clamp(0.0, 1.0) * 100.0 * 100.0).round() / 100.0;
            let _ = write!(
                out,
                r#"<stop offset="{pct}%" stop-color="rgb({r},{g},{b})"/>"#
            );
        }
    }

    pub(super) fn define_shading_gradient(
        &mut self,
        shading_dict: &Dictionary,
        resources: Option<&Dictionary>,
    ) -> Option<(String, Arc<PdfColorSpace>)> {
        if self.svg_budget_exhausted() {
            return None;
        }
        let shading_type = shading_dict
            .get_deref(b"ShadingType", self.doc)
            .and_then(Object::as_i64)
            .unwrap_or(0);
        if shading_type != 2 && shading_type != 3 {
            return None;
        }
        let cs_obj = shading_dict.get_deref(b"ColorSpace", self.doc).ok()?;
        let cs = resolve_color_space(self.doc, resources, cs_obj)?;
        let coords_arr = shading_dict
            .get_deref(b"Coords", self.doc)
            .and_then(Object::as_array)
            .ok()?;
        let func_obj = shading_dict.get_deref(b"Function", self.doc).ok()?;
        let func = PdfFunction::parse(self.doc, func_obj, 0)?;

        let (t0, t1) = shading_dict
            .get_deref(b"Domain", self.doc)
            .and_then(Object::as_array)
            .ok()
            .and_then(|arr| Some((obj_f64(arr.first()?)?, obj_f64(arr.get(1)?)?)))
            .filter(|(a, b)| (b - a).abs() > f64::EPSILON)
            .unwrap_or((0.0, 1.0));

        let stops = sample_shading_stops(&func, &cs, t0, t1)?;
        if stops.is_empty() {
            return None;
        }

        self.shade_seq += 1;
        let gid = format!("sh{}", self.shade_seq);

        if shading_type == 2 {
            let (Some(x0), Some(y0), Some(x1), Some(y1)) = (
                coords_arr.first().and_then(obj_f64),
                coords_arr.get(1).and_then(obj_f64),
                coords_arr.get(2).and_then(obj_f64),
                coords_arr.get(3).and_then(obj_f64),
            ) else {
                return None;
            };
            let (sx0, sy0) = self.to_svg(x0, y0);
            let (sx1, sy1) = self.to_svg(x1, y1);
            let _ = write!(
                self.defs,
                r#"<linearGradient id="{gid}" gradientUnits="userSpaceOnUse" x1="{sx0:.2}" y1="{sy0:.2}" x2="{sx1:.2}" y2="{sy1:.2}">"#
            );
            Self::write_gradient_stops(&mut self.defs, &stops);
            let _ = writeln!(self.defs, "</linearGradient>");
        } else {
            let (Some(x0), Some(y0), Some(r0), Some(x1), Some(y1), Some(r1)) = (
                coords_arr.first().and_then(obj_f64),
                coords_arr.get(1).and_then(obj_f64),
                coords_arr.get(2).and_then(obj_f64),
                coords_arr.get(3).and_then(obj_f64),
                coords_arr.get(4).and_then(obj_f64),
                coords_arr.get(5).and_then(obj_f64),
            ) else {
                return None;
            };
            let scale = self.state.ctm.scale_mag();
            let (fx, fy) = self.to_svg(x0, y0);
            let (cx, cy) = self.to_svg(x1, y1);
            let fr = (r0.abs() * scale).max(0.0);
            let r = (r1.abs() * scale).max(0.01);
            let _ = write!(
                self.defs,
                r#"<radialGradient id="{gid}" gradientUnits="userSpaceOnUse" cx="{cx:.2}" cy="{cy:.2}" r="{r:.2}" fx="{fx:.2}" fy="{fy:.2}""#
            );
            if fr > 0.001 {
                let _ = write!(self.defs, r#" fr="{fr:.2}""#);
            }
            self.defs.push('>');
            Self::write_gradient_stops(&mut self.defs, &stops);
            let _ = writeln!(self.defs, "</radialGradient>");
        }
        Some((gid, cs))
    }

    pub(super) fn draw_shading(&mut self, resources: Option<&Dictionary>, name: &[u8]) {
        let Some(res) = resources else {
            self.note("グラデーション塗潰し (/Shading) は簡略表示されています");
            return;
        };
        let Ok(shading_map) = res
            .get_deref(b"Shading", self.doc)
            .and_then(Object::as_dict)
        else {
            self.note("グラデーション塗潰し (/Shading) は簡略表示されています");
            return;
        };
        let Ok(shading_obj) = shading_map.get_deref(name, self.doc) else {
            self.note("グラデーション塗潰し (/Shading) は簡略表示されています");
            return;
        };
        let shading_dict = match shading_obj {
            Object::Dictionary(d) => d,
            Object::Stream(s) => &s.dict,
            _ => {
                self.note("グラデーション塗潰し (/Shading) は簡略表示されています");
                return;
            }
        };

        let mut state_attrs = String::new();
        self.write_paint_state_attrs(&mut state_attrs);
        let Some((gid, cs)) = self.define_shading_gradient(shading_dict, resources) else {
            let pdf_to_svg = self.geom.page_to_svg.mul(self.state.ctm).0;
            if let Some(raster) = rasterize_mesh_or_function_shading(
                self.doc,
                resources,
                shading_obj,
                pdf_to_svg,
                self.geom.view_width,
                self.geom.view_height,
            ) {
                let href = encode_png_data_uri(
                    raster.width_px,
                    raster.height_px,
                    8,
                    6,
                    raster.width_px as usize * 4,
                    &raster.rgba,
                );
                let opacity_attr = if (self.state.fill_alpha - 1.0).abs() > 0.005 {
                    format!(r#" opacity="{:.3}""#, self.state.fill_alpha)
                } else {
                    String::new()
                };
                let _ = writeln!(
                    self.body,
                    r#"<image x="{:.2}" y="{:.2}" width="{:.2}" height="{:.2}" preserveAspectRatio="none" href="{href}"{opacity_attr}{state_attrs}/>"#,
                    raster.x, raster.y, raster.w, raster.h
                );
                return;
            }
            self.note("グラデーション塗潰し (/Shading) は簡略表示されています");
            return;
        };

        let opacity_attr = if (self.state.fill_alpha - 1.0).abs() > 0.005 {
            format!(r#" fill-opacity="{:.3}""#, self.state.fill_alpha)
        } else {
            String::new()
        };

        // Optional /Background fill behind the shading region (ISO 32000-1 §8.7.4.5.2)
        let bg_rgb = shading_dict
            .get_deref(b"Background", self.doc)
            .and_then(Object::as_array)
            .ok()
            .and_then(|arr| {
                let comps: Vec<f64> = arr.iter().filter_map(obj_f64).collect();
                cs.to_rgb(&comps)
            });

        // Paint either the transformed /BBox polygon or the full page rect (clipped by active clip_id)
        if let Ok(bbox_arr) = shading_dict
            .get_deref(b"BBox", self.doc)
            .and_then(Object::as_array)
            && let (Some(bx0), Some(by0), Some(bx1), Some(by1)) = (
                bbox_arr.first().and_then(obj_f64),
                bbox_arr.get(1).and_then(obj_f64),
                bbox_arr.get(2).and_then(obj_f64),
                bbox_arr.get(3).and_then(obj_f64),
            )
        {
            let (p0x, p0y) = self.to_svg(bx0, by0);
            let (p1x, p1y) = self.to_svg(bx1, by0);
            let (p2x, p2y) = self.to_svg(bx1, by1);
            let (p3x, p3y) = self.to_svg(bx0, by1);
            let d = format!(
                "M{p0x:.2},{p0y:.2} L{p1x:.2},{p1y:.2} L{p2x:.2},{p2y:.2} L{p3x:.2},{p3y:.2} Z"
            );
            if let Some([br, bg, bb]) = bg_rgb {
                let _ = writeln!(
                    self.body,
                    r#"<path d="{d}" fill="rgb({br},{bg},{bb})"{opacity_attr}{state_attrs}/>"#
                );
            }
            let _ = writeln!(
                self.body,
                r#"<path d="{d}" fill="url(#{gid})"{opacity_attr}{state_attrs}/>"#
            );
        } else {
            if let Some([br, bg, bb]) = bg_rgb {
                let _ = writeln!(
                    self.body,
                    r#"<rect x="0" y="0" width="{:.2}" height="{:.2}" fill="rgb({br},{bg},{bb})"{opacity_attr}{state_attrs}/>"#,
                    self.geom.view_width, self.geom.view_height
                );
            }
            let _ = writeln!(
                self.body,
                r#"<rect x="0" y="0" width="{:.2}" height="{:.2}" fill="url(#{gid})"{opacity_attr}{state_attrs}/>"#,
                self.geom.view_width, self.geom.view_height
            );
        }
    }

    pub(super) fn apply_ext_gstate(
        &mut self,
        resources: Option<&'a Dictionary>,
        name: &[u8],
        parent_fonts: FontScope<'a, '_>,
        depth: usize,
    ) {
        let Some(res) = resources else {
            return;
        };
        let Ok(gs_dict) = res
            .get_deref(b"ExtGState", self.doc)
            .and_then(Object::as_dict)
        else {
            return;
        };
        let Ok(entry) = gs_dict.get_deref(name, self.doc).and_then(Object::as_dict) else {
            return;
        };
        if let Some(ca) = entry.get_deref(b"ca", self.doc).ok().and_then(obj_f64) {
            self.state.fill_alpha = ca.clamp(0.0, 1.0);
        }
        if let Some(ca) = entry.get_deref(b"CA", self.doc).ok().and_then(obj_f64) {
            self.state.stroke_alpha = ca.clamp(0.0, 1.0);
        }
        if let Some(lw) = entry.get_deref(b"LW", self.doc).ok().and_then(obj_f64) {
            self.state.line_width = lw.max(0.0);
        }
        if let Ok(lc) = entry.get_deref(b"LC", self.doc).and_then(Object::as_i64) {
            self.state.line_cap = lc.clamp(0, 2) as u8;
        }
        if let Ok(lj) = entry.get_deref(b"LJ", self.doc).and_then(Object::as_i64) {
            self.state.line_join = lj.clamp(0, 2) as u8;
        }
        if let Some(ml) = entry.get_deref(b"ML", self.doc).ok().and_then(obj_f64) {
            self.state.miter_limit = ml.max(1.0);
        }
        if let Ok(Object::Array(d_arr)) = entry.get_deref(b"D", self.doc) {
            if let Some(Object::Array(dashes)) = d_arr.first() {
                self.state.dash_array = dashes.iter().filter_map(obj_f64).collect();
            }
            if let Some(phase) = d_arr.get(1).and_then(obj_f64) {
                self.state.dash_phase = phase;
            }
        }
        if let Ok(bm_obj) = entry.get_deref(b"BM", self.doc) {
            self.state.blend_mode = resolve_blend_mode_class(bm_obj);
        }
        if let Ok(smask_obj) = entry.get_deref(b"SMask", self.doc) {
            match smask_obj {
                Object::Name(n) if n == b"None" => {
                    self.state.smask_id = None;
                }
                Object::Dictionary(sm_dict)
                    if depth < MAX_FORM_DEPTH && !self.svg_budget_exhausted() =>
                {
                    let g_id = sm_dict.get(b"G").ok().and_then(|o| o.as_reference().ok());
                    if let Ok(g_stream) = sm_dict
                        .get_deref(b"G", self.doc)
                        .and_then(Object::as_stream)
                        && let Some(bytes) = self.decompress_stream_with_budget(
                            g_stream,
                            g_id,
                            MAX_PAGE_CONTENT_BYTES,
                        )
                    {
                        let is_alpha_mask = sm_dict
                            .get_deref(b"S", self.doc)
                            .and_then(Object::as_name)
                            .is_ok_and(|s| s == b"Alpha");

                        // Optional /BC backdrop color for Luminosity masks (PDF 1.4 §11.6.5.2)
                        let bc_rect = if !is_alpha_mask
                            && let Ok(bc_arr) = sm_dict
                                .get_deref(b"BC", self.doc)
                                .and_then(Object::as_array)
                        {
                            let bc_rgb = if let Ok(grp_dict) = g_stream
                                .dict
                                .get_deref(b"Group", self.doc)
                                .and_then(Object::as_dict)
                                && let Ok(cs_obj) = grp_dict.get_deref(b"CS", self.doc)
                                && let Some(cs) = resolve_color_space(self.doc, resources, cs_obj)
                            {
                                let bc_vals: Vec<f64> = bc_arr.iter().filter_map(obj_f64).collect();
                                cs.to_rgb(&bc_vals)
                            } else {
                                operands_auto_color(bc_arr)
                            };
                            bc_rgb.map(|[r, g, b]| {
                                format!(
                                    r#"<rect x="0" y="0" width="{:.2}" height="{:.2}" fill="rgb({r},{g},{b})"/>"#,
                                    self.geom.view_width, self.geom.view_height
                                )
                            })
                        } else {
                            None
                        };

                        // Optional /TR transfer function sampled into an SVG <filter> (Strict-CSP safe)
                        let tr_filter_id = if let Ok(tr_obj) = sm_dict.get_deref(b"TR", self.doc)
                            && !matches!(tr_obj, Object::Name(n) if n == b"Identity")
                            && let Some(tr_fn) = PdfFunction::parse(self.doc, tr_obj, 0)
                        {
                            let mut table = String::with_capacity(128);
                            let mut out_buf = [0.0f64; 16];
                            for step in 0..=16 {
                                let t = f64::from(step) / 16.0;
                                let v = tr_fn
                                    .eval_into(&[t], &mut out_buf)
                                    .filter(|&n| n > 0)
                                    .map_or(t, |_| out_buf[0])
                                    .clamp(0.0, 1.0);
                                if step > 0 {
                                    table.push(' ');
                                }
                                let _ = write!(table, "{v:.4}");
                            }
                            self.mask_seq += 1;
                            let fid = format!("tr{}", self.mask_seq);
                            if is_alpha_mask {
                                let _ = writeln!(
                                    self.defs,
                                    r#"<filter id="{fid}"><feComponentTransfer><feFuncA type="table" tableValues="{table}"/></feComponentTransfer></filter>"#
                                );
                            } else {
                                let _ = writeln!(
                                    self.defs,
                                    r#"<filter id="{fid}"><feComponentTransfer><feFuncR type="table" tableValues="{table}"/><feFuncG type="table" tableValues="{table}"/><feFuncB type="table" tableValues="{table}"/></feComponentTransfer></filter>"#
                                );
                            }
                            Some(fid)
                        } else {
                            None
                        };

                        let saved_body = std::mem::take(&mut self.body);
                        let saved_len = saved_body.len();
                        self.saved_body_bytes = self.saved_body_bytes.saturating_add(saved_len);
                        let saved_state = self.state.clone();
                        self.state.smask_id = None;
                        self.state.blend_mode = None;
                        self.state.fill_alpha = 1.0;
                        self.state.stroke_alpha = 1.0;
                        if let Ok(mat_arr) = g_stream
                            .dict
                            .get_deref(b"Matrix", self.doc)
                            .and_then(Object::as_array)
                            && let Some(m) = operands_mat(mat_arr)
                        {
                            self.state.ctm = self.state.ctm.mul(m);
                        }
                        let own_res = g_stream
                            .dict
                            .get_deref(b"Resources", self.doc)
                            .and_then(Object::as_dict)
                            .ok();
                        let mask_res = own_res.or(resources);
                        self.run_stream_with_own_res(
                            &bytes,
                            own_res,
                            mask_res,
                            parent_fonts,
                            depth + 1,
                        );
                        let mask_body = std::mem::replace(&mut self.body, saved_body);
                        self.saved_body_bytes = self.saved_body_bytes.saturating_sub(saved_len);
                        self.state = saved_state;
                        if (!mask_body.trim().is_empty() || bc_rect.is_some())
                            && !self.svg_budget_exhausted()
                        {
                            self.mask_seq += 1;
                            let mid = format!("sm{}", self.mask_seq);
                            let type_attrs = if is_alpha_mask {
                                r#" mask-type="alpha" class="mask-alpha""#
                            } else {
                                ""
                            };
                            let inner_content =
                                format!("{}{mask_body}", bc_rect.as_deref().unwrap_or(""));
                            let wrapped = if let Some(fid) = tr_filter_id {
                                format!(r#"<g filter="url(#{fid})">{inner_content}</g>"#)
                            } else {
                                inner_content
                            };
                            let _ = writeln!(
                                self.defs,
                                r#"<mask id="{mid}" maskUnits="userSpaceOnUse" x="0" y="0" width="{:.2}" height="{:.2}"{type_attrs}>{wrapped}</mask>"#,
                                self.geom.view_width, self.geom.view_height
                            );
                            self.state.smask_id = Some(mid);
                        }
                    }
                }
                _ => {}
            }
        }
    }
}
