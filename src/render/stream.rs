// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

pub(super) struct PageRenderer<'a, 'c> {
    pub(super) doc: &'a Document,
    pub(super) embedded_fonts: &'c BTreeMap<ObjectId, EmbeddedFont<'c>>,
    pub(super) ocg: &'c OcgState,
    pub(super) geom: PageGeometry,
    pub(super) root_resources: Option<&'a Dictionary>,
    pub(super) default_gray: Arc<PdfColorSpace>,
    pub(super) default_rgb: Arc<PdfColorSpace>,
    pub(super) default_cmyk: Arc<PdfColorSpace>,
    pub(super) body: String,
    pub(super) defs: String,
    pub(super) saved_body_bytes: usize,
    pub(super) decompressed_bytes: usize,
    pub(super) stream_cache: BTreeMap<ObjectId, Arc<Vec<u8>>>,
    /// Maps `(font_stream_id, gid)` -> `(Some(glyph_seq) if non-empty path, advance width)`.
    pub(super) glyph_defs: BTreeMap<(ObjectId, usize), (Option<usize>, Option<f64>)>,
    pub(super) glyph_seq: usize,
    pub(super) diagnostics: Vec<String>,
    pub(super) ops_executed: usize,
    pub(super) clip_seq: usize,
    pub(super) shade_seq: usize,
    pub(super) pattern_seq: usize,
    pub(super) mask_seq: usize,
    pub(super) state: GraphicsState,
    pub(super) stack: Vec<GraphicsState>,
    pub(super) path: String,
    pub(super) path_has_point: bool,
    pub(super) cur_pt: (f64, f64),
    pub(super) subpath_start: (f64, f64),
    pub(super) text_mat: Mat,
    pub(super) text_line_mat: Mat,
    pub(super) text_clip_buf: String,
    pub(super) pending_clip_rule: Option<&'static str>,
    pub(super) oc_hidden_depth: usize,
    pub(super) mc_oc_stack: Vec<bool>,
    pub(super) last_t3_wx: Option<f64>,
}

impl<'a, 'c> PageRenderer<'a, 'c> {
    pub(super) fn new(
        doc: &'a Document,
        embedded_fonts: &'c BTreeMap<ObjectId, EmbeddedFont<'c>>,
        ocg: &'c OcgState,
        geom: PageGeometry,
        root_resources: Option<&'a Dictionary>,
    ) -> Self {
        let default_gray = resolve_default_device_cs(doc, root_resources, b"DeviceGray");
        let default_rgb = resolve_default_device_cs(doc, root_resources, b"DeviceRGB");
        let default_cmyk = resolve_default_device_cs(doc, root_resources, b"DeviceCMYK");
        Self {
            doc,
            embedded_fonts,
            ocg,
            geom,
            root_resources,
            default_gray,
            default_rgb,
            default_cmyk,
            body: String::with_capacity(4096),
            defs: String::new(),
            saved_body_bytes: 0,
            decompressed_bytes: 0,
            stream_cache: BTreeMap::new(),
            glyph_defs: BTreeMap::new(),
            glyph_seq: 0,
            diagnostics: Vec::new(),
            ops_executed: 0,
            clip_seq: 0,
            shade_seq: 0,
            pattern_seq: 0,
            mask_seq: 0,
            state: GraphicsState::default(),
            stack: Vec::new(),
            path: String::new(),
            path_has_point: false,
            cur_pt: (0.0, 0.0),
            subpath_start: (0.0, 0.0),
            text_mat: Mat::identity(),
            text_line_mat: Mat::identity(),
            text_clip_buf: String::new(),
            pending_clip_rule: None,
            oc_hidden_depth: 0,
            mc_oc_stack: Vec::new(),
            last_t3_wx: None,
        }
    }

    pub(super) fn svg_budget_exhausted(&self) -> bool {
        self.body
            .len()
            .saturating_add(self.defs.len())
            .saturating_add(self.saved_body_bytes)
            >= MAX_SVG_BYTES
    }

    pub(super) fn decompress_stream_with_budget(
        &mut self,
        stream: &Stream,
        obj_id: Option<ObjectId>,
        max_single: usize,
    ) -> Option<Arc<Vec<u8>>> {
        if let Some(id) = obj_id
            && let Some(cached) = self.stream_cache.get(&id)
        {
            return Some(Arc::clone(cached));
        }
        let remaining = MAX_PAGE_DECOMPRESSED_BYTES.saturating_sub(self.decompressed_bytes);
        if remaining == 0 {
            return None;
        }
        let limit = max_single.min(remaining);
        let bytes = stream.decompressed_content_with_limit(limit).ok()?;
        self.decompressed_bytes = self.decompressed_bytes.saturating_add(bytes.len());
        let arc = Arc::new(bytes);
        if let Some(id) = obj_id
            && self.stream_cache.len() < 1024
        {
            self.stream_cache.insert(id, Arc::clone(&arc));
        }
        Some(arc)
    }

    pub(super) fn note(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        if self.diagnostics.len() < 16 && !self.diagnostics.contains(&msg) {
            self.diagnostics.push(msg);
        }
    }

    /// Map PDF user-space point `(x, y)` through current CTM and page rotation to SVG viewport coordinates.
    pub(super) fn to_svg(&self, x: f64, y: f64) -> (f64, f64) {
        self.geom.page_to_svg.mul(self.state.ctm).apply(x, y)
    }

    /// Resolve a default device color space, returning the pre-resolved page-level `Arc` when
    /// `resources` matches the page's root resources.
    pub(super) fn resolve_cached_device_cs(
        &self,
        resources: Option<&Dictionary>,
        device_name: &[u8],
    ) -> Arc<PdfColorSpace> {
        let is_root = match (resources, self.root_resources) {
            (Some(a), Some(b)) => std::ptr::eq(a, b),
            (None, None) => true,
            _ => false,
        };
        if is_root {
            return match device_name {
                b"DeviceGray" | b"G" => Arc::clone(&self.default_gray),
                b"DeviceCMYK" | b"CMYK" => Arc::clone(&self.default_cmyk),
                _ => Arc::clone(&self.default_rgb),
            };
        }
        resolve_default_device_cs(self.doc, resources, device_name)
    }

    /// Append optional Strict-CSP-safe compositing attributes (`clip-path`, `mask`, blend-mode `class`)
    /// directly to `out` without allocating an intermediate `String`.
    pub(super) fn write_paint_state_attrs(&self, out: &mut String) {
        if let Some(ref cid) = self.state.clip_id {
            let _ = write!(out, r#" clip-path="url(#{cid})""#);
        }
        if let Some(ref mid) = self.state.smask_id {
            let _ = write!(out, r#" mask="url(#{mid})""#);
        }
        if let Some(bm) = self.state.blend_mode {
            let _ = write!(out, r#" class="{bm}""#);
        }
    }

    pub(super) fn write_paint_value(out: &mut String, pattern: Option<&str>, rgb: [u8; 3]) {
        if let Some(pat) = pattern {
            out.push_str(pat);
        } else {
            let [r, g, b] = rgb;
            let _ = write!(out, "rgb({r},{g},{b})");
        }
    }

    /// Intersect the current clipping path with raw SVG child markup inside `<clipPath>`.
    pub(super) fn push_clip_markup(&mut self, inner: &str) {
        if inner.trim().is_empty() || self.svg_budget_exhausted() {
            return;
        }
        self.clip_seq += 1;
        let cid = format!("cp{}", self.clip_seq);
        let _ = write!(self.defs, r#"<clipPath id="{cid}""#);
        if let Some(ref prev) = self.state.clip_id {
            let _ = write!(self.defs, r#" clip-path="url(#{prev})""#);
        }
        let _ = writeln!(self.defs, ">{inner}</clipPath>");
        self.state.clip_id = Some(cid);
    }

    /// Intersect the current clipping path with a path `d` using `clip_rule`.
    pub(super) fn push_clip_path(&mut self, d: &str, clip_rule: &str) {
        let trimmed = d.trim();
        if trimmed.is_empty() || self.svg_budget_exhausted() {
            return;
        }
        self.clip_seq += 1;
        let cid = format!("cp{}", self.clip_seq);
        let _ = write!(self.defs, r#"<clipPath id="{cid}""#);
        if let Some(ref prev) = self.state.clip_id {
            let _ = write!(self.defs, r#" clip-path="url(#{prev})""#);
        }
        let _ = writeln!(
            self.defs,
            r#"><path d="{trimmed}" clip-rule="{clip_rule}"/></clipPath>"#
        );
        self.state.clip_id = Some(cid);
    }

    /// Intersect the current clipping path with a rectangle in the current CTM user space.
    pub(super) fn push_clip_rect(&mut self, x0: f64, y0: f64, x1: f64, y1: f64) {
        let (p0x, p0y) = self.to_svg(x0, y0);
        let (p1x, p1y) = self.to_svg(x1, y0);
        let (p2x, p2y) = self.to_svg(x1, y1);
        let (p3x, p3y) = self.to_svg(x0, y1);
        let d = format!(
            "M{p0x:.2} {p0y:.2} L{p1x:.2} {p1y:.2} L{p2x:.2} {p2y:.2} L{p3x:.2} {p3y:.2} Z"
        );
        self.push_clip_path(&d, "nonzero");
    }

    /// Run a nested content stream, building a child font map only when `own_res` actually defines
    /// a `/Font` dictionary (reusing `parent_fonts` zero-cost otherwise).
    pub(super) fn run_stream_with_own_res(
        &mut self,
        stream_bytes: &[u8],
        own_res: Option<&'a Dictionary>,
        effective_res: Option<&'a Dictionary>,
        parent_fonts: FontScope<'a, '_>,
        depth: usize,
    ) {
        if let Some(own) = own_res
            && own.has(b"Font")
        {
            let own_fonts = build_font_map(self.doc, Some(own));
            if !own_fonts.is_empty() {
                let scope = FontScope::child(&own_fonts, &parent_fonts);
                self.run_stream(stream_bytes, effective_res, scope, depth);
                return;
            }
        }
        self.run_stream(stream_bytes, effective_res, parent_fonts, depth);
    }

    pub(super) fn run_stream(
        &mut self,
        stream_bytes: &[u8],
        resources: Option<&'a Dictionary>,
        fonts: FontScope<'a, '_>,
        depth: usize,
    ) {
        if depth > MAX_FORM_DEPTH || self.svg_budget_exhausted() {
            return;
        }
        let Ok(content) = Content::decode(stream_bytes) else {
            self.note("一部コンテンツストリームのデコードをスキップしました");
            return;
        };

        for op in &content.operations {
            if self.ops_executed >= MAX_OPS_PER_PAGE || self.svg_budget_exhausted() {
                self.note("描画命令数の上限に達したため以降を省略しました");
                break;
            }
            self.ops_executed += 1;
            let args = &op.operands;
            match op.operator.as_str() {
                "q" => {
                    if self.stack.len() < 64 {
                        self.stack.push(self.state.clone());
                    }
                }
                "Q" => {
                    if let Some(prev) = self.stack.pop() {
                        self.state = prev;
                    }
                }
                "cm" => {
                    if let Some(m) = operands_mat(args) {
                        self.state.ctm = self.state.ctm.mul(m);
                    }
                }
                "w" => {
                    if let Some(w) = arg_f64(args, 0) {
                        self.state.line_width = w.max(0.0);
                    }
                }
                "J" => {
                    if let Some(cap) = arg_i64(args, 0) {
                        self.state.line_cap = cap.clamp(0, 2) as u8;
                    }
                }
                "j" => {
                    if let Some(join) = arg_i64(args, 0) {
                        self.state.line_join = join.clamp(0, 2) as u8;
                    }
                }
                "M" => {
                    if let Some(ml) = arg_f64(args, 0) {
                        self.state.miter_limit = ml.max(1.0);
                    }
                }
                "d" => {
                    if let Some(Object::Array(arr)) = args.first() {
                        self.state.dash_array = arr.iter().filter_map(obj_f64).collect();
                    }
                    if let Some(phase) = arg_f64(args, 1) {
                        self.state.dash_phase = phase;
                    }
                }
                "gs" => {
                    if let Some(name) = args.first().and_then(|o| o.as_name().ok()) {
                        self.apply_ext_gstate(resources, name, fonts, depth);
                    }
                }
                "cs" => {
                    if let Some(cs_obj) = args.first()
                        && let Some(cs) = resolve_color_space(self.doc, resources, cs_obj)
                    {
                        self.state.fill_pattern = None;
                        self.state.fill_rgb = default_cs_rgb(&cs);
                        self.state.fill_cs = cs;
                    }
                }
                "CS" => {
                    if let Some(cs_obj) = args.first()
                        && let Some(cs) = resolve_color_space(self.doc, resources, cs_obj)
                    {
                        self.state.stroke_pattern = None;
                        self.state.stroke_rgb = default_cs_rgb(&cs);
                        self.state.stroke_cs = cs;
                    }
                }
                "rg" => self.apply_device_color(false, b"DeviceRGB", args, resources),
                "RG" => self.apply_device_color(true, b"DeviceRGB", args, resources),
                "g" => self.apply_device_color(false, b"DeviceGray", args, resources),
                "G" => self.apply_device_color(true, b"DeviceGray", args, resources),
                "k" => self.apply_device_color(false, b"DeviceCMYK", args, resources),
                "K" => self.apply_device_color(true, b"DeviceCMYK", args, resources),
                "sc" | "scn" => {
                    self.apply_sc_color(false, args, resources, fonts, depth);
                }
                "SC" | "SCN" => {
                    self.apply_sc_color(true, args, resources, fonts, depth);
                }
                // Path construction
                "m" => {
                    if let (Some(x), Some(y)) = (arg_f64(args, 0), arg_f64(args, 1)) {
                        let (sx, sy) = self.to_svg(x, y);
                        let _ = write!(self.path, "M{sx:.2} {sy:.2} ");
                        self.cur_pt = (x, y);
                        self.subpath_start = (x, y);
                        self.path_has_point = true;
                    }
                }
                "l" => {
                    if let (Some(x), Some(y)) = (arg_f64(args, 0), arg_f64(args, 1)) {
                        let (sx, sy) = self.to_svg(x, y);
                        let _ = write!(self.path, "L{sx:.2} {sy:.2} ");
                        self.cur_pt = (x, y);
                        self.path_has_point = true;
                    }
                }
                "c" => {
                    if let (Some(x1), Some(y1), Some(x2), Some(y2), Some(x3), Some(y3)) = (
                        arg_f64(args, 0),
                        arg_f64(args, 1),
                        arg_f64(args, 2),
                        arg_f64(args, 3),
                        arg_f64(args, 4),
                        arg_f64(args, 5),
                    ) {
                        let (s1x, s1y) = self.to_svg(x1, y1);
                        let (s2x, s2y) = self.to_svg(x2, y2);
                        let (s3x, s3y) = self.to_svg(x3, y3);
                        let _ = write!(
                            self.path,
                            "C{s1x:.2} {s1y:.2} {s2x:.2} {s2y:.2} {s3x:.2} {s3y:.2} "
                        );
                        self.cur_pt = (x3, y3);
                        self.path_has_point = true;
                    }
                }
                "v" => {
                    if let (Some(x2), Some(y2), Some(x3), Some(y3)) = (
                        arg_f64(args, 0),
                        arg_f64(args, 1),
                        arg_f64(args, 2),
                        arg_f64(args, 3),
                    ) {
                        let (s1x, s1y) = self.to_svg(self.cur_pt.0, self.cur_pt.1);
                        let (s2x, s2y) = self.to_svg(x2, y2);
                        let (s3x, s3y) = self.to_svg(x3, y3);
                        let _ = write!(
                            self.path,
                            "C{s1x:.2} {s1y:.2} {s2x:.2} {s2y:.2} {s3x:.2} {s3y:.2} "
                        );
                        self.cur_pt = (x3, y3);
                        self.path_has_point = true;
                    }
                }
                "y" => {
                    if let (Some(x1), Some(y1), Some(x3), Some(y3)) = (
                        arg_f64(args, 0),
                        arg_f64(args, 1),
                        arg_f64(args, 2),
                        arg_f64(args, 3),
                    ) {
                        let (s1x, s1y) = self.to_svg(x1, y1);
                        let (s3x, s3y) = self.to_svg(x3, y3);
                        let _ = write!(
                            self.path,
                            "C{s1x:.2} {s1y:.2} {s3x:.2} {s3y:.2} {s3x:.2} {s3y:.2} "
                        );
                        self.cur_pt = (x3, y3);
                        self.path_has_point = true;
                    }
                }
                "h" => {
                    if self.path_has_point {
                        self.path.push_str("Z ");
                        self.cur_pt = self.subpath_start;
                    }
                }
                "re" => {
                    if let (Some(x), Some(y), Some(w), Some(h)) = (
                        arg_f64(args, 0),
                        arg_f64(args, 1),
                        arg_f64(args, 2),
                        arg_f64(args, 3),
                    ) {
                        let (p0x, p0y) = self.to_svg(x, y);
                        let (p1x, p1y) = self.to_svg(x + w, y);
                        let (p2x, p2y) = self.to_svg(x + w, y + h);
                        let (p3x, p3y) = self.to_svg(x, y + h);
                        let _ = write!(
                            self.path,
                            "M{p0x:.2} {p0y:.2} L{p1x:.2} {p1y:.2} L{p2x:.2} {p2y:.2} L{p3x:.2} {p3y:.2} Z "
                        );
                        self.cur_pt = (x, y);
                        self.subpath_start = (x, y);
                        self.path_has_point = true;
                    }
                }
                "W" => self.pending_clip_rule = Some("nonzero"),
                "W*" => self.pending_clip_rule = Some("evenodd"),
                "S" => self.paint_path(false, true, false, "nonzero"),
                "s" => self.paint_path(false, true, true, "nonzero"),
                "f" | "F" => self.paint_path(true, false, false, "nonzero"),
                "f*" => self.paint_path(true, false, false, "evenodd"),
                "B" => self.paint_path(true, true, false, "nonzero"),
                "B*" => self.paint_path(true, true, false, "evenodd"),
                "b" => self.paint_path(true, true, true, "nonzero"),
                "b*" => self.paint_path(true, true, true, "evenodd"),
                "n" => self.paint_path(false, false, false, "nonzero"),

                // Text operators
                "BT" => {
                    self.text_mat = Mat::identity();
                    self.text_line_mat = Mat::identity();
                    self.text_clip_buf.clear();
                }
                "ET" => {
                    self.flush_text_clip();
                }
                "Tf" => {
                    if let Some(name) = args.first().and_then(|o| o.as_name().ok()) {
                        self.state.font_key = name.to_vec();
                    }
                    if let Some(sz) = arg_f64(args, 1) {
                        self.state.font_size = sz;
                    }
                }
                "Tc" => {
                    if let Some(v) = arg_f64(args, 0) {
                        self.state.char_spacing = v;
                    }
                }
                "Tw" => {
                    if let Some(v) = arg_f64(args, 0) {
                        self.state.word_spacing = v;
                    }
                }
                "Tz" => {
                    if let Some(v) = arg_f64(args, 0) {
                        self.state.horiz_scale = v.clamp(1.0, 1000.0);
                    }
                }
                "TL" => {
                    if let Some(v) = arg_f64(args, 0) {
                        self.state.text_leading = v;
                    }
                }
                "Ts" => {
                    if let Some(v) = arg_f64(args, 0) {
                        self.state.text_rise = v;
                    }
                }
                "Tr" => {
                    if let Some(v) = arg_i64(args, 0) {
                        self.state.render_mode = v;
                    }
                }
                "Tm" => {
                    if let Some(m) = operands_mat(args) {
                        self.text_mat = m;
                        self.text_line_mat = m;
                    }
                }
                "Td" => {
                    if let (Some(tx), Some(ty)) = (arg_f64(args, 0), arg_f64(args, 1)) {
                        self.text_line_mat =
                            self.text_line_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, tx, ty]));
                        self.text_mat = self.text_line_mat;
                    }
                }
                "TD" => {
                    if let (Some(tx), Some(ty)) = (arg_f64(args, 0), arg_f64(args, 1)) {
                        self.state.text_leading = -ty;
                        self.text_line_mat =
                            self.text_line_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, tx, ty]));
                        self.text_mat = self.text_line_mat;
                    }
                }
                "T*" => self.advance_text_line(),
                "d0" | "d1" => {
                    if let Some(wx) = arg_f64(args, 0) {
                        self.last_t3_wx = Some(wx);
                    }
                }
                "Tj" => {
                    if let Some(Object::String(bytes, _)) = args.first() {
                        self.draw_text_bytes(bytes, fonts, resources, depth);
                    }
                }
                "'" => {
                    self.advance_text_line();
                    if let Some(Object::String(bytes, _)) = args.first() {
                        self.draw_text_bytes(bytes, fonts, resources, depth);
                    }
                }
                "\"" => {
                    if let Some(aw) = arg_f64(args, 0) {
                        self.state.word_spacing = aw;
                    }
                    if let Some(ac) = arg_f64(args, 1) {
                        self.state.char_spacing = ac;
                    }
                    self.advance_text_line();
                    if let Some(Object::String(bytes, _)) = args.get(2) {
                        self.draw_text_bytes(bytes, fonts, resources, depth);
                    }
                }
                "TJ" => {
                    if let Some(Object::Array(items)) = args.first() {
                        self.draw_tj_array(items, fonts, resources, depth);
                    }
                }
                // XObject (Form or Image)
                "Do" => {
                    if let Some(name) = args.first().and_then(|o| o.as_name().ok()) {
                        self.draw_xobject(resources, name, fonts, depth);
                    }
                }
                // Inline Image (ISO 32000-1 §8.9.7; lopdf decodes BI..ID..EI as a single Stream operand)
                "BI" => {
                    if let Some(Object::Stream(inline_stream)) = args.first() {
                        let normalized = normalize_inline_image_stream(inline_stream);
                        self.draw_image_xobject(&normalized, resources);
                    }
                }
                "sh" => {
                    if self.oc_hidden_depth == 0 {
                        if let Some(name) = args.first().and_then(|o| o.as_name().ok()) {
                            self.draw_shading(resources, name);
                        } else {
                            self.note("グラデーション塗潰し (/Shading) は簡略表示されています");
                        }
                    }
                }
                // Marked Content & Optional Content Groups (ISO 32000-1 §8.11.3.2)
                "BMC" => {
                    self.mc_oc_stack.push(false);
                }
                "BDC" => {
                    let mut hidden = false;
                    if args.first().and_then(|o| o.as_name().ok()) == Some(b"OC")
                        && let Some(prop_arg) = args.get(1)
                    {
                        let oc_obj = match prop_arg {
                            Object::Name(prop_name) => resources
                                .and_then(|r| {
                                    r.get_deref(b"Properties", self.doc)
                                        .and_then(Object::as_dict)
                                        .ok()
                                })
                                .and_then(|props| props.get(prop_name).ok()),
                            other => Some(other),
                        };
                        if let Some(obj) = oc_obj
                            && !self.ocg.is_oc_visible(self.doc, obj)
                        {
                            hidden = true;
                            self.oc_hidden_depth += 1;
                        }
                    }
                    self.mc_oc_stack.push(hidden);
                }
                "EMC" if self.mc_oc_stack.pop() == Some(true) => {
                    self.oc_hidden_depth = self.oc_hidden_depth.saturating_sub(1);
                }
                _ => {}
            }
        }
    }

    fn paint_path(&mut self, do_fill: bool, do_stroke: bool, close: bool, fill_rule: &str) {
        if self.path_has_point && close {
            self.path.push_str("Z ");
        }
        let d = std::mem::take(&mut self.path);
        let had_point = self.path_has_point;
        self.path_has_point = false;

        if let Some(clip_rule) = self.pending_clip_rule.take()
            && had_point
            && !d.trim().is_empty()
        {
            self.push_clip_path(&d, clip_rule);
        }

        if self.oc_hidden_depth > 0 || !had_point || d.trim().is_empty() || (!do_fill && !do_stroke)
        {
            return;
        }

        let sw = (self.state.line_width * self.state.ctm.scale_mag()).max(0.25);

        let _ = write!(self.body, r#"<path d="{}" fill=""#, d.trim());
        if do_fill {
            Self::write_paint_value(
                &mut self.body,
                self.state.fill_pattern.as_deref(),
                self.state.fill_rgb,
            );
        } else {
            self.body.push_str("none");
        }
        self.body.push_str(r#"" stroke=""#);
        if do_stroke {
            Self::write_paint_value(
                &mut self.body,
                self.state.stroke_pattern.as_deref(),
                self.state.stroke_rgb,
            );
        } else {
            self.body.push_str("none");
        }
        self.body.push('"');

        if do_fill {
            if fill_rule == "evenodd" {
                self.body.push_str(r#" fill-rule="evenodd""#);
            }
            if self.state.fill_alpha < 0.999 {
                let _ = write!(self.body, r#" fill-opacity="{:.3}""#, self.state.fill_alpha);
            }
        }
        if do_stroke {
            let _ = write!(self.body, r#" stroke-width="{sw:.2}""#);
            if self.state.stroke_alpha < 0.999 {
                let _ = write!(
                    self.body,
                    r#" stroke-opacity="{:.3}""#,
                    self.state.stroke_alpha
                );
            }
            match self.state.line_cap {
                1 => self.body.push_str(r#" stroke-linecap="round""#),
                2 => self.body.push_str(r#" stroke-linecap="square""#),
                _ => {}
            }
            match self.state.line_join {
                1 => self.body.push_str(r#" stroke-linejoin="round""#),
                2 => self.body.push_str(r#" stroke-linejoin="bevel""#),
                _ if (self.state.miter_limit - 10.0).abs() > 0.05 => {
                    let _ = write!(
                        self.body,
                        r#" stroke-miterlimit="{:.2}""#,
                        self.state.miter_limit
                    );
                }
                _ => {}
            }
            if !self.state.dash_array.is_empty() {
                let scale = self.state.ctm.scale_mag();
                self.body.push_str(r#" stroke-dasharray=""#);
                for (i, &v) in self.state.dash_array.iter().enumerate() {
                    if i > 0 {
                        self.body.push(',');
                    }
                    let _ = write!(self.body, "{:.2}", (v * scale).max(0.1));
                }
                self.body.push('"');
                if self.state.dash_phase.abs() > 1e-3 {
                    let _ = write!(
                        self.body,
                        r#" stroke-dashoffset="{:.2}""#,
                        self.state.dash_phase * scale
                    );
                }
            }
        }
        let mut out = std::mem::take(&mut self.body);
        self.write_paint_state_attrs(&mut out);
        out.push_str("/>\n");
        self.body = out;
    }

    fn draw_xobject(
        &mut self,
        resources: Option<&'a Dictionary>,
        name: &[u8],
        parent_fonts: FontScope<'a, '_>,
        depth: usize,
    ) {
        if self.oc_hidden_depth > 0 {
            return;
        }
        let Some(res) = resources else {
            return;
        };
        let Ok(xobjs) = res
            .get_deref(b"XObject", self.doc)
            .and_then(Object::as_dict)
        else {
            return;
        };
        let xobj_id = xobjs.get(name).ok().and_then(|o| o.as_reference().ok());
        let Ok(stream) = xobjs.get_deref(name, self.doc).and_then(Object::as_stream) else {
            return;
        };
        if let Ok(oc_obj) = stream.dict.get(b"OC")
            && !self.ocg.is_oc_visible(self.doc, oc_obj)
        {
            return;
        }
        let subtype = stream
            .dict
            .get_deref(b"Subtype", self.doc)
            .and_then(Object::as_name)
            .ok();

        match subtype {
            Some(b"Form") => {
                if self.svg_budget_exhausted() {
                    return;
                }
                let saved = self.state.clone();
                let group_dict = stream
                    .dict
                    .get_deref(b"Group", self.doc)
                    .and_then(Object::as_dict)
                    .ok();
                let is_transparency_group = group_dict
                    .and_then(|g| g.get_deref(b"S", self.doc).and_then(Object::as_name).ok())
                    .is_some_and(|s| s == b"Transparency");
                let is_isolated = group_dict
                    .and_then(|g| g.get_deref(b"I", self.doc).and_then(Object::as_bool).ok())
                    .unwrap_or(false);

                let outer_alpha = self.state.fill_alpha;
                let outer_blend = self.state.blend_mode;
                let outer_smask = self.state.smask_id.clone();
                let wrap_group = is_transparency_group
                    || outer_alpha < 0.999
                    || outer_blend.is_some()
                    || outer_smask.is_some();

                if let Ok(mat_arr) = stream
                    .dict
                    .get_deref(b"Matrix", self.doc)
                    .and_then(Object::as_array)
                    && let Some(m) = operands_mat(mat_arr)
                {
                    self.state.ctm = self.state.ctm.mul(m);
                }
                // ISO 32000-1 §8.10.1: clip Form XObject output to its /BBox
                if let Ok(bbox_arr) = stream
                    .dict
                    .get_deref(b"BBox", self.doc)
                    .and_then(Object::as_array)
                    && bbox_arr.len() == 4
                    && let (Some(bx0), Some(by0), Some(bx1), Some(by1)) = (
                        obj_f64(&bbox_arr[0]),
                        obj_f64(&bbox_arr[1]),
                        obj_f64(&bbox_arr[2]),
                        obj_f64(&bbox_arr[3]),
                    )
                {
                    self.push_clip_rect(bx0, by0, bx1, by1);
                }
                let group_clip = if wrap_group {
                    self.state.clip_id.take()
                } else {
                    None
                };
                if wrap_group {
                    // Render group contents cleanly into group space; apply outer opacity/blend/mask once.
                    self.state.fill_alpha = 1.0;
                    self.state.stroke_alpha = 1.0;
                    self.state.blend_mode = None;
                    self.state.smask_id = None;
                }
                let saved_body = if wrap_group {
                    let sb = std::mem::take(&mut self.body);
                    self.saved_body_bytes = self.saved_body_bytes.saturating_add(sb.len());
                    Some(sb)
                } else {
                    None
                };

                let own_res = stream
                    .dict
                    .get_deref(b"Resources", self.doc)
                    .and_then(Object::as_dict)
                    .ok();
                let form_res = own_res.or(resources);
                if let Some(bytes) =
                    self.decompress_stream_with_budget(stream, xobj_id, MAX_PAGE_CONTENT_BYTES)
                {
                    self.run_stream_with_own_res(
                        &bytes,
                        own_res,
                        form_res,
                        parent_fonts,
                        depth + 1,
                    );
                }
                if let Some(prev_body) = saved_body {
                    let prev_len = prev_body.len();
                    let group_body = std::mem::replace(&mut self.body, prev_body);
                    self.saved_body_bytes = self.saved_body_bytes.saturating_sub(prev_len);
                    if !group_body.trim().is_empty() {
                        self.body.push_str("<g");
                        if outer_alpha < 0.999 {
                            let _ = write!(self.body, r#" opacity="{outer_alpha:.3}""#);
                        }
                        match (is_isolated, outer_blend) {
                            (true, Some(bm)) => {
                                let _ = write!(self.body, r#" class="iso-isolate {bm}""#);
                            }
                            (true, None) => self.body.push_str(r#" class="iso-isolate""#),
                            (false, Some(bm)) => {
                                let _ = write!(self.body, r#" class="{bm}""#);
                            }
                            (false, None) => {}
                        }
                        if let Some(ref cid) = group_clip {
                            let _ = write!(self.body, r#" clip-path="url(#{cid})""#);
                        }
                        if let Some(ref sid) = outer_smask {
                            let _ = write!(self.body, r#" mask="url(#{sid})""#);
                        }
                        let _ = writeln!(self.body, ">\n{group_body}</g>");
                    }
                }
                self.state = saved;
            }
            Some(b"Image") => {
                self.draw_image_xobject(stream, resources);
            }
            _ => {}
        }
    }

    fn draw_image_xobject(&mut self, stream: &Stream, resources: Option<&Dictionary>) {
        if self.oc_hidden_depth > 0 || self.svg_budget_exhausted() {
            return;
        }
        // PDF images map image top-left (0,0)..bottom-right (1,1) onto PDF unit square [0,0]..[1,1]
        // via y_pdf = 1 - y_img.
        let img_to_pdf = Mat([1.0, 0.0, 0.0, -1.0, 0.0, 1.0]);
        let img_svg_mat = self.geom.page_to_svg.mul(self.state.ctm).mul(img_to_pdf);
        let [a, b, c, d, e, f] = img_svg_mat.0;
        let w_len = a.hypot(b);
        let h_len = c.hypot(d);
        if w_len < 0.5 || h_len < 0.5 {
            return;
        }
        let is_axis_aligned = b.abs() < 1e-3 && c.abs() < 1e-3 && a > 0.0 && d > 0.0;
        let geom_attrs = if is_axis_aligned {
            format!(r#"x="{e:.2}" y="{f:.2}" width="{a:.2}" height="{d:.2}""#)
        } else {
            format!(
                r#"x="0" y="0" width="1" height="1" transform="matrix({a:.5} {b:.5} {c:.5} {d:.5} {e:.2} {f:.2})""#
            )
        };

        let opacity_attr = if self.state.fill_alpha < 0.999 {
            format!(r#" opacity="{:.3}""#, self.state.fill_alpha)
        } else {
            String::new()
        };
        let mut state_attrs = String::new();
        self.write_paint_state_attrs(&mut state_attrs);

        let filters = stream.filters().unwrap_or_default();
        let is_dct = filters
            .last()
            .is_some_and(|&f| f == b"DCTDecode" || f == b"DCT");
        if is_dct
            && let Some(jpeg_bytes) = decode_stream_before_terminal_filter(stream, &filters)
            && jpeg_bytes.len() <= MAX_IMAGE_BYTES
        {
            let href = encode_data_uri("image/jpeg", &jpeg_bytes);
            // Optional /SMask on JPEG image -> SVG luminance <mask>
            let img_mask_attr = if let Some(smask_uri) = encode_image_smask_png(self.doc, stream) {
                self.mask_seq += 1;
                let mid = format!("im{}", self.mask_seq);
                let _ = writeln!(
                    self.defs,
                    r#"<mask id="{mid}" maskUnits="objectBoundingBox" maskContentUnits="objectBoundingBox"><image x="0" y="0" width="1" height="1" preserveAspectRatio="none" href="{smask_uri}"/></mask>"#
                );
                format!(r#" mask="url(#{mid})""#)
            } else {
                String::new()
            };
            if !img_mask_attr.is_empty() && !state_attrs.is_empty() {
                let _ = writeln!(
                    self.body,
                    r#"<g{state_attrs}><image {geom_attrs} preserveAspectRatio="none" href="{href}"{opacity_attr}{img_mask_attr}/></g>"#
                );
            } else {
                let _ = writeln!(
                    self.body,
                    r#"<image {geom_attrs} preserveAspectRatio="none" href="{href}"{opacity_attr}{img_mask_attr}{state_attrs}/>"#
                );
            }
            return;
        }
        if !is_dct
            && let Some(rendered) =
                raster_stream_to_image(self.doc, resources, stream, &filters, self.state.fill_rgb)
        {
            match rendered {
                ImageRender::SolidRgb([r, g, b]) => {
                    let _ = writeln!(
                        self.body,
                        r#"<rect {geom_attrs} fill="rgb({r},{g},{b})"{opacity_attr}{state_attrs}/>"#
                    );
                }
                ImageRender::DataUri(href) => {
                    let _ = writeln!(
                        self.body,
                        r#"<image {geom_attrs} preserveAspectRatio="none" href="{href}"{opacity_attr}{state_attrs}/>"#
                    );
                }
            }
            return;
        }

        self.note("一部画像形式（未対応フィルタ/特殊色空間等）はプレースホルダ表示となります");
        let _ = writeln!(
            self.body,
            r##"<rect {geom_attrs} fill="#f1f5f9" stroke="#cbd5e1" stroke-width="0.75"{state_attrs}/>"##
        );
    }

    pub(super) fn finish(self, page_number: u32) -> PdfRenderedPage {
        let mut svg = String::with_capacity(self.defs.len() + self.body.len() + 256);
        let _ = writeln!(
            svg,
            r#"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {:.2} {:.2}" width="{:.2}" height="{:.2}" role="img" aria-label="PDF Page {page_number}">"#,
            self.geom.view_width, self.geom.view_height, self.geom.width_pt, self.geom.height_pt
        );
        if !self.defs.is_empty() {
            svg.push_str("<defs>\n");
            svg.push_str(&self.defs);
            svg.push_str("</defs>\n");
        }
        let _ = writeln!(
            svg,
            r##"<rect x="0" y="0" width="{:.2}" height="{:.2}" fill="#ffffff"/>"##,
            self.geom.view_width, self.geom.view_height
        );
        svg.push_str(&self.body);
        svg.push_str("</svg>");
        PdfRenderedPage {
            page_number,
            width_pt: self.geom.width_pt,
            height_pt: self.geom.height_pt,
            svg,
            diagnostics: self.diagnostics,
        }
    }
}
