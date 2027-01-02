// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

#[derive(Clone, Copy)]
pub(super) struct CachedGlyph {
    pub(super) def_id: Option<u32>,
    pub(super) width: Option<f64>,
}

pub(super) struct PageRenderer<'a, 'c> {
    pub(super) doc: &'a Document,
    pub(super) embedded_fonts: &'c BTreeMap<ObjectId, EmbeddedFont<'c>>,
    pub(super) ocg: &'c OcgState,
    pub(super) geom: PageGeometry,
    pub(super) body: String,
    pub(super) defs: String,
    pub(super) saved_body_bytes: usize,
    pub(super) decompressed_bytes: usize,
    pub(super) stream_cache: BTreeMap<ObjectId, Arc<Vec<u8>>>,
    pub(super) glyph_defs: BTreeMap<(ObjectId, usize), CachedGlyph>,
    pub(super) glyph_seq: u32,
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
    pub(super) in_text: bool,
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
    ) -> Self {
        Self {
            doc,
            embedded_fonts,
            ocg,
            geom,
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
            in_text: false,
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

    /// Format optional Strict-CSP-safe compositing attributes (`clip-path`, `mask`, blend-mode `class`).
    pub(super) fn paint_state_attrs(&self) -> String {
        let mut out = String::new();
        if let Some(ref cid) = self.state.clip_id {
            let _ = write!(out, r#" clip-path="url(#{cid})""#);
        }
        if let Some(ref mid) = self.state.smask_id {
            let _ = write!(out, r#" mask="url(#{mid})""#);
        }
        if let Some(bm) = self.state.blend_mode {
            let _ = write!(out, r#" class="{bm}""#);
        }
        out
    }

    pub(super) fn fill_paint_attr(&self) -> String {
        if let Some(ref pat) = self.state.fill_pattern {
            pat.clone()
        } else {
            let [r, g, b] = self.state.fill_rgb;
            format!("rgb({r},{g},{b})")
        }
    }

    pub(super) fn stroke_paint_attr(&self) -> String {
        if let Some(ref pat) = self.state.stroke_pattern {
            pat.clone()
        } else {
            let [r, g, b] = self.state.stroke_rgb;
            format!("rgb({r},{g},{b})")
        }
    }

    /// Intersect the current clipping path with a path `d` using `clip_rule`.
    pub(super) fn push_clip_path(&mut self, d: &str, clip_rule: &str) {
        let trimmed = d.trim();
        if trimmed.is_empty() || self.svg_budget_exhausted() {
            return;
        }
        self.clip_seq += 1;
        let cid = format!("cp{}", self.clip_seq);
        let parent_attr = self
            .state
            .clip_id
            .as_deref()
            .map(|prev| format!(r#" clip-path="url(#{prev})""#))
            .unwrap_or_default();
        let _ = writeln!(
            self.defs,
            r#"<clipPath id="{cid}"{parent_attr}><path d="{trimmed}" clip-rule="{clip_rule}"/></clipPath>"#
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

    pub(super) fn run_stream(
        &mut self,
        stream_bytes: &[u8],
        resources: Option<&'a Dictionary>,
        fonts: &BTreeMap<Vec<u8>, FontInfo<'a>>,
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
                "rg" => {
                    self.state.fill_cs =
                        resolve_default_device_cs(self.doc, resources, b"DeviceRGB");
                    self.state.fill_pattern = None;
                    let nums: Vec<f64> = args.iter().filter_map(obj_f64).collect();
                    if let Some(rgb) = self
                        .state
                        .fill_cs
                        .to_rgb(&nums)
                        .or_else(|| operands_rgb(args))
                    {
                        self.state.fill_rgb = rgb;
                    }
                }
                "RG" => {
                    self.state.stroke_cs =
                        resolve_default_device_cs(self.doc, resources, b"DeviceRGB");
                    self.state.stroke_pattern = None;
                    let nums: Vec<f64> = args.iter().filter_map(obj_f64).collect();
                    if let Some(rgb) = self
                        .state
                        .stroke_cs
                        .to_rgb(&nums)
                        .or_else(|| operands_rgb(args))
                    {
                        self.state.stroke_rgb = rgb;
                    }
                }
                "g" => {
                    self.state.fill_cs =
                        resolve_default_device_cs(self.doc, resources, b"DeviceGray");
                    self.state.fill_pattern = None;
                    if let Some(v) = arg_f64(args, 0) {
                        self.state.fill_rgb =
                            self.state.fill_cs.to_rgb(&[v]).unwrap_or_else(|| {
                                let c = unit_to_u8(v);
                                [c, c, c]
                            });
                    }
                }
                "G" => {
                    self.state.stroke_cs =
                        resolve_default_device_cs(self.doc, resources, b"DeviceGray");
                    self.state.stroke_pattern = None;
                    if let Some(v) = arg_f64(args, 0) {
                        self.state.stroke_rgb =
                            self.state.stroke_cs.to_rgb(&[v]).unwrap_or_else(|| {
                                let c = unit_to_u8(v);
                                [c, c, c]
                            });
                    }
                }
                "k" => {
                    self.state.fill_cs =
                        resolve_default_device_cs(self.doc, resources, b"DeviceCMYK");
                    self.state.fill_pattern = None;
                    let nums: Vec<f64> = args.iter().filter_map(obj_f64).collect();
                    if let Some(rgb) = self
                        .state
                        .fill_cs
                        .to_rgb(&nums)
                        .or_else(|| operands_cmyk(args))
                    {
                        self.state.fill_rgb = rgb;
                    }
                }
                "K" => {
                    self.state.stroke_cs =
                        resolve_default_device_cs(self.doc, resources, b"DeviceCMYK");
                    self.state.stroke_pattern = None;
                    let nums: Vec<f64> = args.iter().filter_map(obj_f64).collect();
                    if let Some(rgb) = self
                        .state
                        .stroke_cs
                        .to_rgb(&nums)
                        .or_else(|| operands_cmyk(args))
                    {
                        self.state.stroke_rgb = rgb;
                    }
                }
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
                    self.in_text = true;
                    self.text_mat = Mat::identity();
                    self.text_line_mat = Mat::identity();
                    self.text_clip_buf.clear();
                }
                "ET" => {
                    self.in_text = false;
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
                "T*" => {
                    let ty = -self.state.text_leading;
                    self.text_line_mat = self.text_line_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, ty]));
                    self.text_mat = self.text_line_mat;
                }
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
                    let ty = -self.state.text_leading;
                    self.text_line_mat = self.text_line_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, ty]));
                    self.text_mat = self.text_line_mat;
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
                    let ty = -self.state.text_leading;
                    self.text_line_mat = self.text_line_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, ty]));
                    self.text_mat = self.text_line_mat;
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

    pub(super) fn apply_sc_color(
        &mut self,
        is_stroke: bool,
        args: &[Object],
        resources: Option<&'a Dictionary>,
        fonts: &BTreeMap<Vec<u8>, FontInfo<'a>>,
        depth: usize,
    ) {
        let cs = if is_stroke {
            Arc::clone(&self.state.stroke_cs)
        } else {
            Arc::clone(&self.state.fill_cs)
        };
        if cs.is_pattern() {
            if let Some(pat_name) = args.last().and_then(|o| o.as_name().ok()) {
                let nums: Vec<f64> = args[..args.len().saturating_sub(1)]
                    .iter()
                    .filter_map(obj_f64)
                    .collect();
                let tint_rgb = if nums.is_empty() {
                    None
                } else {
                    cs.to_rgb(&nums).or_else(|| operands_auto_color(args))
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
        let nums: Vec<f64> = args.iter().filter_map(obj_f64).collect();
        if let Some(rgb) = cs.to_rgb(&nums).or_else(|| operands_auto_color(args)) {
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
        parent_fonts: &BTreeMap<Vec<u8>, FontInfo<'a>>,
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
                if let Some(own) = own_res {
                    let mut merged = build_font_map(self.doc, resources);
                    for (k, v) in build_font_map(self.doc, Some(own)) {
                        merged.insert(k, v);
                    }
                    self.run_stream(&pat_bytes, pat_res, &merged, depth + 1);
                } else {
                    self.run_stream(&pat_bytes, pat_res, parent_fonts, depth + 1);
                }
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
            for (offset, [r, g, b]) in &stops {
                let pct = (offset.clamp(0.0, 1.0) * 100.0 * 100.0).round() / 100.0;
                let _ = write!(
                    self.defs,
                    r#"<stop offset="{pct}%" stop-color="rgb({r},{g},{b})"/>"#
                );
            }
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
            for (offset, [r, g, b]) in &stops {
                let pct = (offset.clamp(0.0, 1.0) * 100.0 * 100.0).round() / 100.0;
                let _ = write!(
                    self.defs,
                    r#"<stop offset="{pct}%" stop-color="rgb({r},{g},{b})"/>"#
                );
            }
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

        let state_attrs = self.paint_state_attrs();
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
        parent_fonts: &BTreeMap<Vec<u8>, FontInfo<'a>>,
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
        if let Ok(op_stroke) = entry.get_deref(b"OP", self.doc).and_then(Object::as_bool) {
            self.state.overprint_stroke = op_stroke;
            if !entry.has(b"op") {
                self.state.overprint_fill = op_stroke;
            }
        }
        if let Ok(op_fill) = entry.get_deref(b"op", self.doc).and_then(Object::as_bool) {
            self.state.overprint_fill = op_fill;
        }
        if let Ok(opm) = entry.get_deref(b"OPM", self.doc).and_then(Object::as_i64) {
            self.state.overprint_mode = opm;
        }
        if let Ok(bpc) = entry
            .get_deref(b"UseBlackPtComp", self.doc)
            .and_then(Object::as_name)
        {
            self.state.black_pt_comp = bpc == b"ON";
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
                            let bc_vals: Vec<f64> = bc_arr.iter().filter_map(obj_f64).collect();
                            let bc_rgb = if let Ok(grp_dict) = g_stream
                                .dict
                                .get_deref(b"Group", self.doc)
                                .and_then(Object::as_dict)
                                && let Ok(cs_obj) = grp_dict.get_deref(b"CS", self.doc)
                                && let Some(cs) = resolve_color_space(self.doc, resources, cs_obj)
                            {
                                cs.to_rgb(&bc_vals)
                            } else {
                                match bc_vals.len() {
                                    1 => {
                                        let v = unit_to_u8(bc_vals[0]);
                                        Some([v, v, v])
                                    }
                                    3 => Some([
                                        unit_to_u8(bc_vals[0]),
                                        unit_to_u8(bc_vals[1]),
                                        unit_to_u8(bc_vals[2]),
                                    ]),
                                    4 => Some(cmyk_to_srgb(
                                        bc_vals[0], bc_vals[1], bc_vals[2], bc_vals[3],
                                    )),
                                    _ => None,
                                }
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
                            let mut table = String::new();
                            for step in 0..=16 {
                                let t = f64::from(step) / 16.0;
                                let v = tr_fn
                                    .eval(&[t])
                                    .and_then(|o| o.first().copied())
                                    .unwrap_or(t)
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
                        if let Some(own) = own_res {
                            let mut merged = build_font_map(self.doc, resources);
                            for (k, v) in build_font_map(self.doc, Some(own)) {
                                merged.insert(k, v);
                            }
                            self.run_stream(&bytes, mask_res, &merged, depth + 1);
                        } else {
                            self.run_stream(&bytes, mask_res, parent_fonts, depth + 1);
                        }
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

    pub(super) fn paint_path(
        &mut self,
        do_fill: bool,
        do_stroke: bool,
        close: bool,
        fill_rule: &str,
    ) {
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

        let fill_attr = if do_fill {
            self.fill_paint_attr()
        } else {
            "none".to_owned()
        };
        let stroke_attr = if do_stroke {
            self.stroke_paint_attr()
        } else {
            "none".to_owned()
        };
        let sw = (self.state.line_width * self.state.ctm.scale_mag()).max(0.25);

        let _ = write!(
            self.body,
            r#"<path d="{}" fill="{fill_attr}" stroke="{stroke_attr}""#,
            d.trim()
        );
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
            let cap = match self.state.line_cap {
                1 => "round",
                2 => "square",
                _ => "butt",
            };
            if cap != "butt" {
                let _ = write!(self.body, r#" stroke-linecap="{cap}""#);
            }
            let join = match self.state.line_join {
                1 => "round",
                2 => "bevel",
                _ => "miter",
            };
            if join != "miter" {
                let _ = write!(self.body, r#" stroke-linejoin="{join}""#);
            } else if (self.state.miter_limit - 10.0).abs() > 0.05 {
                let _ = write!(
                    self.body,
                    r#" stroke-miterlimit="{:.2}""#,
                    self.state.miter_limit
                );
            }
            if !self.state.dash_array.is_empty() {
                let scale = self.state.ctm.scale_mag();
                let dash_str: Vec<String> = self
                    .state
                    .dash_array
                    .iter()
                    .map(|v| format!("{:.2}", (v * scale).max(0.1)))
                    .collect();
                let _ = write!(self.body, r#" stroke-dasharray="{}""#, dash_str.join(","));
                if self.state.dash_phase.abs() > 1e-3 {
                    let _ = write!(
                        self.body,
                        r#" stroke-dashoffset="{:.2}""#,
                        self.state.dash_phase * scale
                    );
                }
            }
        }
        let state_attrs = self.paint_state_attrs();
        self.body.push_str(&state_attrs);
        self.body.push_str("/>\n");
    }

    pub(super) fn flush_text_clip(&mut self) {
        let content = std::mem::take(&mut self.text_clip_buf);
        if content.trim().is_empty() || self.svg_budget_exhausted() {
            return;
        }
        self.clip_seq += 1;
        let cid = format!("cp{}", self.clip_seq);
        let parent_attr = self
            .state
            .clip_id
            .as_deref()
            .map(|prev| format!(r#" clip-path="url(#{prev})""#))
            .unwrap_or_default();
        let _ = writeln!(
            self.defs,
            r#"<clipPath id="{cid}"{parent_attr}>{content}</clipPath>"#
        );
        self.state.clip_id = Some(cid);
    }

    pub(super) fn draw_tj_array(
        &mut self,
        items: &[Object],
        fonts: &BTreeMap<Vec<u8>, FontInfo<'a>>,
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
                        self.draw_type3_text_run(bytes, f, t3, resources, depth);
                    }
                    Object::Integer(n) => {
                        let shift = -(*n as f64) / 1000.0 * font_sz;
                        self.text_mat =
                            self.text_mat
                                .mul(Mat([1.0, 0.0, 0.0, 1.0, shift * h_scale, 0.0]));
                    }
                    Object::Real(n) => {
                        let shift = -(*n) / 1000.0 * font_sz;
                        self.text_mat =
                            self.text_mat
                                .mul(Mat([1.0, 0.0, 0.0, 1.0, shift * h_scale, 0.0]));
                    }
                    _ => {}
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
                    Object::Integer(n) => {
                        let shift = -(*n as f64) / 1000.0 * font_sz;
                        if f.is_vertical {
                            self.text_mat =
                                self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, shift]));
                        } else {
                            self.text_mat =
                                self.text_mat
                                    .mul(Mat([1.0, 0.0, 0.0, 1.0, shift * h_scale, 0.0]));
                        }
                    }
                    Object::Real(n) => {
                        let shift = -(*n) / 1000.0 * font_sz;
                        if f.is_vertical {
                            self.text_mat =
                                self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, shift]));
                        } else {
                            self.text_mat =
                                self.text_mat
                                    .mul(Mat([1.0, 0.0, 0.0, 1.0, shift * h_scale, 0.0]));
                        }
                    }
                    _ => {}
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
                Object::Integer(n) => {
                    let shift = -(*n as f64) / 1000.0 * font_sz;
                    let should_split = if is_vert {
                        n.unsigned_abs() > 220
                    } else {
                        *n < -220
                    };
                    if should_split {
                        if !combined.is_empty() {
                            self.emit_svg_text(&combined, start_tm, font, false);
                            combined.clear();
                        }
                        self.text_mat = if is_vert {
                            self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, shift]))
                        } else {
                            self.text_mat
                                .mul(Mat([1.0, 0.0, 0.0, 1.0, shift * h_scale, 0.0]))
                        };
                        start_tm = self.text_mat;
                    } else {
                        self.text_mat = if is_vert {
                            self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, shift]))
                        } else {
                            self.text_mat
                                .mul(Mat([1.0, 0.0, 0.0, 1.0, shift * h_scale, 0.0]))
                        };
                    }
                }
                Object::Real(n) if n.is_finite() => {
                    let shift = -(*n) / 1000.0 * font_sz;
                    let should_split = if is_vert {
                        n.abs() > 220.0
                    } else {
                        *n < -220.0
                    };
                    if should_split {
                        if !combined.is_empty() {
                            self.emit_svg_text(&combined, start_tm, font, false);
                            combined.clear();
                        }
                        self.text_mat = if is_vert {
                            self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, shift]))
                        } else {
                            self.text_mat
                                .mul(Mat([1.0, 0.0, 0.0, 1.0, shift * h_scale, 0.0]))
                        };
                        start_tm = self.text_mat;
                    } else {
                        self.text_mat = if is_vert {
                            self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, 0.0, shift]))
                        } else {
                            self.text_mat
                                .mul(Mat([1.0, 0.0, 0.0, 1.0, shift * h_scale, 0.0]))
                        };
                    }
                }
                _ => {}
            }
        }
        if !combined.is_empty() {
            self.emit_svg_text(&combined, start_tm, font, false);
        }
    }

    pub(super) fn draw_text_bytes(
        &mut self,
        bytes: &[u8],
        fonts: &BTreeMap<Vec<u8>, FontInfo<'a>>,
        resources: Option<&'a Dictionary>,
        depth: usize,
    ) {
        let font = fonts.get(&self.state.font_key);
        if let Some(f) = font
            && let Some(ref t3) = f.type3
            && depth < MAX_FORM_DEPTH
        {
            self.draw_type3_text_run(bytes, f, t3, resources, depth);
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
    pub(super) fn draw_type3_text_run(
        &mut self,
        bytes: &[u8],
        font: &FontInfo<'a>,
        t3: &Type3FontInfo<'a>,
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
        let t3_fonts = build_font_map(self.doc, t3_res);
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
                let saved_in_text = self.in_text;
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
                self.in_text = false;
                self.run_stream(&proc_bytes, t3_res, &t3_fonts, depth + 1);

                self.state = saved_state;
                self.in_text = saved_in_text;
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

    pub(super) fn draw_embedded_text_run(
        &mut self,
        bytes: &[u8],
        font: &FontInfo<'a>,
        font_id: ObjectId,
    ) {
        let Some(embedded) = self.embedded_fonts.get(&font_id) else {
            return;
        };
        let start_tm = self.text_mat;
        let h_scale = self.state.horiz_scale / 100.0;
        let font_sz = self.state.font_size;
        let is_cff_cid = matches!(embedded, EmbeddedFont::Cff(c) if c.is_cid());
        let use_two_byte = font.is_cid || is_cff_cid;
        let codes: Vec<u16> = if use_two_byte && bytes.len() >= 2 && bytes.len().is_multiple_of(2) {
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_be_bytes(c))
                .collect()
        } else {
            bytes.iter().map(|&b| u16::from(b)).collect()
        };

        // ISO 32000-1 Table 106 Text Rendering Modes (Tr 0..=7)
        let mode = self.state.render_mode.clamp(0, 7);
        let do_fill = matches!(mode, 0 | 2 | 4 | 6);
        let do_stroke = matches!(mode, 1 | 2 | 5 | 6);
        let do_clip = matches!(mode, 4..=7);

        let fill_attr = if do_fill {
            self.fill_paint_attr()
        } else {
            "none".to_owned()
        };
        let fill_op_attr = if do_fill && self.state.fill_alpha < 0.999 {
            format!(r#" fill-opacity="{:.3}""#, self.state.fill_alpha)
        } else {
            String::new()
        };
        let stroke_attrs = if do_stroke {
            let stroke_paint = self.stroke_paint_attr();
            let glyph_sw = (self.state.line_width / (0.001 * font_sz.abs().max(1e-3))).max(1.0);
            let s_op = if self.state.stroke_alpha < 0.999 {
                format!(r#" stroke-opacity="{:.3}""#, self.state.stroke_alpha)
            } else {
                String::new()
            };
            format!(r#" stroke="{stroke_paint}" stroke-width="{glyph_sw:.2}"{s_op}"#)
        } else {
            String::new()
        };
        let state_attrs = self.paint_state_attrs();

        for code in codes {
            if self.svg_budget_exhausted() {
                break;
            }
            let gid = resolve_embedded_gid(embedded, font, code);
            let cached = if let Some(gid) = gid {
                if let Some(&existing) = self.glyph_defs.get(&(font_id, gid)) {
                    existing
                } else {
                    let rendered = match embedded {
                        EmbeddedFont::Cff(cff) => cff.render_gid(gid).map(|g| (g.path_d, g.width)),
                        EmbeddedFont::Ttf(ttf) => ttf.render_gid(gid).map(|g| (g.path_d, g.width)),
                        EmbeddedFont::Type1(t1) => {
                            t1.render_gid(gid).map(|g| (g.path_d, Some(g.width)))
                        }
                    };
                    let entry = if let Some((path_d, width)) = rendered {
                        if path_d.is_empty() {
                            CachedGlyph {
                                def_id: None,
                                width,
                            }
                        } else {
                            let id = self.glyph_seq;
                            self.glyph_seq = self.glyph_seq.saturating_add(1);
                            let _ =
                                writeln!(self.defs, r#"<path id="g{id}" d="{}"/>"#, path_d.trim());
                            CachedGlyph {
                                def_id: Some(id),
                                width,
                            }
                        }
                    } else {
                        CachedGlyph {
                            def_id: None,
                            width: None,
                        }
                    };
                    self.glyph_defs.insert((font_id, gid), entry);
                    entry
                }
            } else {
                CachedGlyph {
                    def_id: None,
                    width: None,
                }
            };
            let glyph_width = cached.width;

            let (ox, oy, dx, dy) = if font.is_vertical {
                let (w1, vx, vy) = font.vert_metrics(code, glyph_width);
                let adv_y = w1 * 0.001 * font_sz
                    + self.state.char_spacing
                    + if code == 32 {
                        self.state.word_spacing
                    } else {
                        0.0
                    };
                (-vx, -vy, 0.0, adv_y)
            } else {
                let w0 = font.horiz_width(code, glyph_width);
                let adv_x = (w0 * 0.001 * font_sz
                    + self.state.char_spacing
                    + if code == 32 {
                        self.state.word_spacing
                    } else {
                        0.0
                    })
                    * h_scale;
                (0.0, 0.0, adv_x, 0.0)
            };

            if self.oc_hidden_depth == 0
                && (do_fill || do_stroke || do_clip)
                && let Some(def_id) = cached.def_id
            {
                let sx_s = 0.001 * font_sz * h_scale;
                let sy_s = 0.001 * font_sz;
                let glyph_mat = Mat([
                    sx_s,
                    0.0,
                    0.0,
                    sy_s,
                    ox * sx_s,
                    oy * sy_s + self.state.text_rise,
                ]);
                let svg_mat = self
                    .geom
                    .page_to_svg
                    .mul(self.state.ctm)
                    .mul(self.text_mat)
                    .mul(glyph_mat);
                let [ma, mb, mc, md, me, mf] = svg_mat.0;

                if do_fill || do_stroke {
                    let _ = writeln!(
                        self.body,
                        r##"<use href="#g{def_id}" transform="matrix({ma:.5} {mb:.5} {mc:.5} {md:.5} {me:.2} {mf:.2})" fill="{fill_attr}"{fill_op_attr}{stroke_attrs}{state_attrs}/>"##
                    );
                }
                if do_clip {
                    let _ = write!(
                        self.text_clip_buf,
                        r##"<use href="#g{def_id}" transform="matrix({ma:.5} {mb:.5} {mc:.5} {md:.5} {me:.2} {mf:.2})"/>"##
                    );
                }
            }

            self.text_mat = self.text_mat.mul(Mat([1.0, 0.0, 0.0, 1.0, dx, dy]));
        }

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
        let writing_mode = if font.is_some_and(|f| f.is_vertical) {
            r#" writing-mode="tb""#
        } else {
            ""
        };
        let state_attrs = self.paint_state_attrs();

        // Check for text rotation (in SVG Y-down viewport coordinates, including page /Rotate)
        let angle_rad = full.0[1].atan2(full.0[0]);
        let transform_attr = if angle_rad.is_finite() && angle_rad.abs() > 0.01 {
            let deg = angle_rad.to_degrees();
            format!(r#" transform="rotate({deg:.2} {sx:.2} {sy:.2})""#)
        } else {
            String::new()
        };

        if invisible_overlay {
            let _ = writeln!(
                self.body,
                r#"<text x="{sx:.2}" y="{sy:.2}" font-size="{eff_size:.2}" font-family='{family}'{writing_mode} fill="none" fill-opacity="0"{transform_attr} xml:space="preserve">{}</text>"#,
                escape_xml(text)
            );
            return;
        }

        let fill_attr = if do_fill {
            self.fill_paint_attr()
        } else {
            "none".to_owned()
        };
        let opacity = if do_fill && self.state.fill_alpha < 0.999 {
            format!(r#" fill-opacity="{:.3}""#, self.state.fill_alpha)
        } else {
            String::new()
        };
        let stroke_attrs = if do_stroke {
            let stroke_paint = self.stroke_paint_attr();
            let sw = (self.state.line_width * self.state.ctm.scale_mag()).max(0.25);
            let s_op = if self.state.stroke_alpha < 0.999 {
                format!(r#" stroke-opacity="{:.3}""#, self.state.stroke_alpha)
            } else {
                String::new()
            };
            format!(r#" stroke="{stroke_paint}" stroke-width="{sw:.2}"{s_op}"#)
        } else {
            String::new()
        };

        let _ = writeln!(
            self.body,
            r#"<text x="{sx:.2}" y="{sy:.2}" font-size="{eff_size:.2}" font-family='{family}'{weight}{style}{writing_mode} fill="{fill_attr}"{opacity}{stroke_attrs}{transform_attr}{state_attrs} xml:space="preserve">{}</text>"#,
            escape_xml(text)
        );
    }

    pub(super) fn draw_xobject(
        &mut self,
        resources: Option<&'a Dictionary>,
        name: &[u8],
        parent_fonts: &BTreeMap<Vec<u8>, FontInfo<'a>>,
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
                    if let Some(own) = own_res {
                        let mut merged = build_font_map(self.doc, resources);
                        for (k, v) in build_font_map(self.doc, Some(own)) {
                            merged.insert(k, v);
                        }
                        self.run_stream(&bytes, form_res, &merged, depth + 1);
                    } else {
                        self.run_stream(&bytes, form_res, parent_fonts, depth + 1);
                    }
                }
                if let Some(prev_body) = saved_body {
                    let prev_len = prev_body.len();
                    let group_body = std::mem::replace(&mut self.body, prev_body);
                    self.saved_body_bytes = self.saved_body_bytes.saturating_sub(prev_len);
                    if !group_body.trim().is_empty() {
                        let mut g_attrs = String::new();
                        if outer_alpha < 0.999 {
                            let _ = write!(g_attrs, r#" opacity="{outer_alpha:.3}""#);
                        }
                        match (is_isolated, outer_blend) {
                            (true, Some(bm)) => {
                                let _ = write!(g_attrs, r#" class="iso-isolate {bm}""#);
                            }
                            (true, None) => g_attrs.push_str(r#" class="iso-isolate""#),
                            (false, Some(bm)) => {
                                let _ = write!(g_attrs, r#" class="{bm}""#);
                            }
                            (false, None) => {}
                        }
                        if let Some(ref cid) = group_clip {
                            let _ = write!(g_attrs, r#" clip-path="url(#{cid})""#);
                        }
                        if let Some(ref sid) = outer_smask {
                            let _ = write!(g_attrs, r#" mask="url(#{sid})""#);
                        }
                        let _ = writeln!(self.body, "<g{g_attrs}>\n{group_body}</g>");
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

    pub(super) fn draw_image_xobject(&mut self, stream: &Stream, resources: Option<&Dictionary>) {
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
        let state_attrs = self.paint_state_attrs();

        let filters = stream.filters().unwrap_or_default();
        let is_dct = filters
            .last()
            .is_some_and(|&f| f == b"DCTDecode" || f == b"DCT");
        if is_dct
            && let Some(jpeg_bytes) = decode_stream_before_terminal_filter(stream, &filters)
            && jpeg_bytes.len() <= MAX_IMAGE_BYTES
        {
            let href = format!("data:image/jpeg;base64,{}", base64_encode(&jpeg_bytes));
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
