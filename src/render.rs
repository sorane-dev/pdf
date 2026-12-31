// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust, zero-dependency PDF-to-SVG page renderer built directly on `lopdf`.
//!
//! Interprets PDF page content streams (graphics state stack, affine CTM transforms,
//! RGB/Gray/CMYK colors, lines/rectangles/cubic Bézier paths, clipping paths, text state
//! with font encoding / ToUnicode CMap decoding, Form XObjects, and JPEG / FlateDecode
//! Image XObjects) and emits Strict-CSP-safe standalone SVG pages with zero scripts and
//! zero external network or plugin dependencies.

use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write as _,
    sync::Arc,
};

use lopdf::{Dictionary, Document, Object, ObjectId, Stream, content::Content};
use serde::{Deserialize, Serialize};

use super::{
    ccitt::{CcittParams, decode_ccitt_to_1bit},
    cff::CffFont,
    cmap::FontTextDecoder,
    color::{
        PdfColorSpace, PdfFunction, cmyk_to_srgb, color_space_from_icc_bytes, resolve_color_space,
        resolve_default_device_cs, unit_to_u8,
    },
    shading::rasterize_mesh_or_function_shading,
    ttf::{TtfFont, extract_opentype_cff, extract_opentype_cff2},
    type1::Type1Font,
};
use crate::util::{decode_pdf_text_string, escape_xml};

const MAX_PAGE_CONTENT_BYTES: usize = 8 * 1024 * 1024;
const MAX_PAGE_DECOMPRESSED_BYTES: usize = 32 * 1024 * 1024;
const MAX_IMAGE_BYTES: usize = 24 * 1024 * 1024;
const MAX_RASTER_PIXELS: usize = 16_000_000;
const MAX_EMBEDDED_FONT_BYTES: usize = 8 * 1024 * 1024;
const MAX_TOTAL_EMBEDDED_FONT_BYTES: usize = 32 * 1024 * 1024;
const MAX_CID_TO_GID_BYTES: usize = 131_072;
const MAX_OPS_PER_PAGE: usize = 150_000;
const MAX_FORM_DEPTH: usize = 8;
const MAX_RENDER_PAGES: usize = 64;
const MAX_SVG_BYTES: usize = 4 * 1024 * 1024;
const MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE: u32 = 1600;
const MAX_ANNOTS_PER_PAGE: usize = 512;

/// Parsed embedded font program supporting CFF 1.0 (`/FontFile3`), TrueType (`/FontFile2`),
/// OpenType (`/FontFile3 /OpenType`), and Adobe Type 1 (`/FontFile` PFB/PFA).
enum EmbeddedFont<'a> {
    Cff(Box<CffFont<'a>>),
    Ttf(TtfFont<'a>),
    Type1(Box<Type1Font>),
}

/// A single PDF page rendered to Strict-CSP-safe vector SVG.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct PdfRenderedPage {
    /// 1-based page number.
    pub page_number: u32,
    /// Page width in PDF points (1/72 inch).
    pub width_pt: f64,
    /// Page height in PDF points (1/72 inch).
    pub height_pt: f64,
    /// Standalone Strict-CSP-safe `<svg>...</svg>` document.
    pub svg: String,
    /// Non-fatal rendering diagnostics (e.g. unsupported shading or exotic image filter).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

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
    page_to_svg: Mat,
}

/// 2D affine matrix `[a, b, c, d, e, f]` matching PDF `cm` / `Tm` convention:
/// `x' = a*x + c*y + e`, `y' = b*x + d*y + f`.
#[derive(Debug, Clone, Copy)]
struct Mat([f64; 6]);

impl Mat {
    const fn identity() -> Self {
        Self([1.0, 0.0, 0.0, 1.0, 0.0, 0.0])
    }

    /// Post-multiply `self * other` (matching PDF `other cm` applying `other` in current user space).
    fn mul(self, other: Self) -> Self {
        let [a1, b1, c1, d1, e1, f1] = self.0;
        let [a2, b2, c2, d2, e2, f2] = other.0;
        Self([
            a1 * a2 + c1 * b2,
            b1 * a2 + d1 * b2,
            a1 * c2 + c1 * d2,
            b1 * c2 + d1 * d2,
            a1 * e2 + c1 * f2 + e1,
            b1 * e2 + d1 * f2 + f1,
        ])
    }

    fn apply(self, x: f64, y: f64) -> (f64, f64) {
        let [a, b, c, d, e, f] = self.0;
        (a * x + c * y + e, b * x + d * y + f)
    }

    fn scale_mag(self) -> f64 {
        let [a, b, c, d, _, _] = self.0;
        ((a.hypot(b) + c.hypot(d)) * 0.5).max(1e-4)
    }
}

#[derive(Debug, Clone)]
struct GraphicsState {
    ctm: Mat,
    fill_cs: Arc<PdfColorSpace>,
    stroke_cs: Arc<PdfColorSpace>,
    fill_rgb: [u8; 3],
    stroke_rgb: [u8; 3],
    fill_pattern: Option<String>,
    stroke_pattern: Option<String>,
    line_width: f64,
    line_cap: u8,
    line_join: u8,
    miter_limit: f64,
    dash_array: Vec<f64>,
    dash_phase: f64,
    fill_alpha: f64,
    stroke_alpha: f64,
    blend_mode: Option<&'static str>,
    smask_id: Option<String>,
    #[allow(dead_code)]
    overprint_fill: bool,
    #[allow(dead_code)]
    overprint_stroke: bool,
    #[allow(dead_code)]
    overprint_mode: i64,
    #[allow(dead_code)]
    black_pt_comp: bool,
    font_key: Vec<u8>,
    font_size: f64,
    char_spacing: f64,
    word_spacing: f64,
    horiz_scale: f64,
    text_leading: f64,
    text_rise: f64,
    render_mode: i64,
    clip_id: Option<String>,
}

impl Default for GraphicsState {
    fn default() -> Self {
        let default_cs = Arc::new(PdfColorSpace::DeviceGray);
        Self {
            ctm: Mat::identity(),
            fill_cs: Arc::clone(&default_cs),
            stroke_cs: default_cs,
            fill_rgb: [0, 0, 0],
            stroke_rgb: [0, 0, 0],
            fill_pattern: None,
            stroke_pattern: None,
            line_width: 1.0,
            line_cap: 0,
            line_join: 0,
            miter_limit: 10.0,
            dash_array: Vec::new(),
            dash_phase: 0.0,
            fill_alpha: 1.0,
            stroke_alpha: 1.0,
            blend_mode: None,
            smask_id: None,
            overprint_fill: false,
            overprint_stroke: false,
            overprint_mode: 0,
            black_pt_comp: false,
            font_key: Vec::new(),
            font_size: 12.0,
            char_spacing: 0.0,
            word_spacing: 0.0,
            horiz_scale: 100.0,
            text_leading: 0.0,
            text_rise: 0.0,
            render_mode: 0,
            clip_id: None,
        }
    }
}

/// Parsed Type 3 font (`/Subtype /Type3`, ISO 32000-1 §9.6.5) glyph procedure dictionary.
struct Type3FontInfo<'a> {
    font_matrix: Mat,
    char_procs: BTreeMap<String, ObjectId>,
    resources: Option<&'a Dictionary>,
}

struct FontInfo<'a> {
    decoder: FontTextDecoder<'a>,
    css_family: &'static str,
    bold: bool,
    italic: bool,
    is_cid: bool,
    is_vertical: bool,
    is_identity_cid: bool,
    embedded_font_id: Option<ObjectId>,
    cid_to_gid_map: Option<Vec<u16>>,
    encoding_names: BTreeMap<u8, String>,
    type3: Option<Type3FontInfo<'a>>,
    has_explicit_widths: bool,
    default_w0: f64,
    w0: BTreeMap<u16, f64>,
    default_vy: f64,
    default_w1: f64,
    w2: BTreeMap<u16, (f64, f64, f64)>,
}

impl FontInfo<'_> {
    fn horiz_width(&self, code: u16, glyph_width: Option<f64>) -> f64 {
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

    fn vert_metrics(&self, code: u16, glyph_width: Option<f64>) -> (f64, f64, f64) {
        if let Some(&(w1, vx, vy)) = self.w2.get(&code) {
            (w1, vx, vy)
        } else {
            let w0 = self.horiz_width(code, glyph_width);
            (self.default_w1, w0 * 0.5, self.default_vy)
        }
    }

    /// Measure exact text run advance in text-space units using `/Widths` or `/W`/`/DW` when present.
    fn measure_run_advance(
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
        let codes: Vec<u16> = if self.is_cid && bytes.len() >= 2 && bytes.len().is_multiple_of(2) {
            bytes
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&c| u16::from_be_bytes(c))
                .collect()
        } else {
            bytes.iter().map(|&b| u16::from(b)).collect()
        };
        let mut total = 0.0;
        for code in codes {
            let ws = if code == 32 { word_spacing } else { 0.0 };
            if self.is_vertical {
                let (w1, _, _) = self.vert_metrics(code, None);
                total += w1.abs() * 0.001 * font_size + char_spacing + ws;
            } else {
                let w0 = self.horiz_width(code, None);
                total += (w0 * 0.001 * font_size + char_spacing + ws) * h_scale;
            }
        }
        Some(total)
    }
}

/// Document-level Optional Content Group (`/OCProperties`) visibility state for viewing
/// (ISO 32000-1 §8.11; ISO 19005-2/3/4 §6.9).
#[derive(Debug, Clone)]
struct OcgState {
    base_on: bool,
    on_ids: BTreeSet<ObjectId>,
    off_ids: BTreeSet<ObjectId>,
}

impl Default for OcgState {
    fn default() -> Self {
        Self {
            base_on: true,
            on_ids: BTreeSet::new(),
            off_ids: BTreeSet::new(),
        }
    }
}

impl OcgState {
    fn from_document(doc: &Document) -> Self {
        let mut state = Self::default();
        let Ok(catalog) = doc.catalog() else {
            return state;
        };
        let Ok(oc_props) = catalog
            .get_deref(b"OCProperties", doc)
            .and_then(Object::as_dict)
        else {
            return state;
        };
        let Ok(default_cfg) = oc_props.get_deref(b"D", doc).and_then(Object::as_dict) else {
            return state;
        };
        if let Ok(base) = default_cfg
            .get_deref(b"BaseState", doc)
            .and_then(Object::as_name)
        {
            state.base_on = base != b"OFF";
        }
        if let Ok(on_arr) = default_cfg.get_deref(b"ON", doc).and_then(Object::as_array) {
            for item in on_arr {
                if let Ok(id) = item.as_reference() {
                    state.on_ids.insert(id);
                }
            }
        }
        if let Ok(off_arr) = default_cfg
            .get_deref(b"OFF", doc)
            .and_then(Object::as_array)
        {
            for item in off_arr {
                if let Ok(id) = item.as_reference() {
                    state.off_ids.insert(id);
                }
            }
        }
        // Honor `/AS` usage application dictionaries for `/Event /View` (ISO 32000-1 §8.11.4.4.3)
        if let Ok(as_arr) = default_cfg.get_deref(b"AS", doc).and_then(Object::as_array) {
            for entry_obj in as_arr {
                let Ok((_, Object::Dictionary(as_dict))) = doc.dereference(entry_obj) else {
                    continue;
                };
                let is_view = as_dict
                    .get_deref(b"Event", doc)
                    .and_then(Object::as_name)
                    .is_ok_and(|e| e == b"View");
                if !is_view {
                    continue;
                }
                let Ok(ocgs) = as_dict.get_deref(b"OCGs", doc).and_then(Object::as_array) else {
                    continue;
                };
                for ocg_ref in ocgs {
                    let Ok(id) = ocg_ref.as_reference() else {
                        continue;
                    };
                    let Ok(ocg_dict) = doc.get_dictionary(id) else {
                        continue;
                    };
                    if let Ok(usage) = ocg_dict.get_deref(b"Usage", doc).and_then(Object::as_dict)
                        && let Ok(view) = usage.get_deref(b"View", doc).and_then(Object::as_dict)
                        && let Ok(vs) = view.get_deref(b"ViewState", doc).and_then(Object::as_name)
                    {
                        if vs == b"OFF" {
                            state.on_ids.remove(&id);
                            state.off_ids.insert(id);
                        } else if vs == b"ON" {
                            state.off_ids.remove(&id);
                            state.on_ids.insert(id);
                        }
                    }
                }
            }
        }
        state
    }

    fn is_ocg_id_visible(&self, id: ObjectId) -> bool {
        if self.off_ids.contains(&id) {
            false
        } else if self.on_ids.contains(&id) {
            true
        } else {
            self.base_on
        }
    }

    /// Evaluate visibility of an OCG reference or OCMD dictionary (ISO 32000-1 §8.11.2.2).
    fn is_oc_visible(&self, doc: &Document, oc_obj: &Object) -> bool {
        match oc_obj {
            Object::Reference(id) => {
                if let Ok(dict) = doc.get_dictionary(*id)
                    && dict
                        .get_deref(b"Type", doc)
                        .and_then(Object::as_name)
                        .is_ok_and(|t| t == b"OCMD")
                {
                    return self.is_ocmd_visible(doc, dict);
                }
                self.is_ocg_id_visible(*id)
            }
            Object::Dictionary(dict)
                if dict
                    .get_deref(b"Type", doc)
                    .and_then(Object::as_name)
                    .is_ok_and(|t| t == b"OCMD") =>
            {
                self.is_ocmd_visible(doc, dict)
            }
            _ => true,
        }
    }

    fn is_ocmd_visible(&self, doc: &Document, dict: &Dictionary) -> bool {
        let Ok(ocgs_obj) = dict.get(b"OCGs") else {
            return true;
        };
        let mut states = Vec::new();
        match ocgs_obj {
            Object::Reference(id) => {
                if let Ok(Object::Array(arr)) = doc.get_object(*id) {
                    for item in arr {
                        if let Ok(gid) = item.as_reference() {
                            states.push(self.is_ocg_id_visible(gid));
                        }
                    }
                } else {
                    states.push(self.is_ocg_id_visible(*id));
                }
            }
            Object::Array(arr) => {
                for item in arr {
                    if let Ok(gid) = item.as_reference() {
                        states.push(self.is_ocg_id_visible(gid));
                    }
                }
            }
            _ => return true,
        }
        if states.is_empty() {
            return true;
        }
        let policy = dict
            .get_deref(b"P", doc)
            .and_then(Object::as_name)
            .unwrap_or(b"AnyOn");
        match policy {
            b"AllOn" => states.iter().all(|&v| v),
            b"AnyOff" => states.iter().any(|&v| !v),
            b"AllOff" => states.iter().all(|&v| !v),
            _ => states.iter().any(|&v| v), // AnyOn (default)
        }
    }
}

struct PageRenderer<'a, 'c> {
    doc: &'a Document,
    embedded_fonts: &'c BTreeMap<ObjectId, EmbeddedFont<'c>>,
    ocg: &'c OcgState,
    geom: PageGeometry,
    body: String,
    defs: String,
    saved_body_bytes: usize,
    decompressed_bytes: usize,
    stream_cache: BTreeMap<ObjectId, Arc<Vec<u8>>>,
    glyph_defs: BTreeMap<(ObjectId, usize), String>,
    glyph_seq: usize,
    diagnostics: Vec<String>,
    ops_executed: usize,
    clip_seq: usize,
    shade_seq: usize,
    pattern_seq: usize,
    mask_seq: usize,
    state: GraphicsState,
    stack: Vec<GraphicsState>,
    path: String,
    path_has_point: bool,
    cur_pt: (f64, f64),
    subpath_start: (f64, f64),
    in_text: bool,
    text_mat: Mat,
    text_line_mat: Mat,
    text_clip_buf: String,
    pending_clip_rule: Option<&'static str>,
    oc_hidden_depth: usize,
    mc_oc_stack: Vec<bool>,
    last_t3_wx: Option<f64>,
}

impl<'a, 'c> PageRenderer<'a, 'c> {
    fn new(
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

    fn svg_budget_exhausted(&self) -> bool {
        self.body
            .len()
            .saturating_add(self.defs.len())
            .saturating_add(self.saved_body_bytes)
            >= MAX_SVG_BYTES
    }

    fn decompress_stream_with_budget(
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

    fn note(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        if self.diagnostics.len() < 16 && !self.diagnostics.contains(&msg) {
            self.diagnostics.push(msg);
        }
    }

    /// Map PDF user-space point `(x, y)` through current CTM and page rotation to SVG viewport coordinates.
    fn to_svg(&self, x: f64, y: f64) -> (f64, f64) {
        self.geom.page_to_svg.mul(self.state.ctm).apply(x, y)
    }

    /// Format optional Strict-CSP-safe compositing attributes (`clip-path`, `mask`, blend-mode `class`).
    fn paint_state_attrs(&self) -> String {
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

    fn fill_paint_attr(&self) -> String {
        if let Some(ref pat) = self.state.fill_pattern {
            pat.clone()
        } else {
            let [r, g, b] = self.state.fill_rgb;
            format!("rgb({r},{g},{b})")
        }
    }

    fn stroke_paint_attr(&self) -> String {
        if let Some(ref pat) = self.state.stroke_pattern {
            pat.clone()
        } else {
            let [r, g, b] = self.state.stroke_rgb;
            format!("rgb({r},{g},{b})")
        }
    }

    /// Intersect the current clipping path with a path `d` using `clip_rule`.
    fn push_clip_path(&mut self, d: &str, clip_rule: &str) {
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
    fn push_clip_rect(&mut self, x0: f64, y0: f64, x1: f64, y1: f64) {
        let (p0x, p0y) = self.to_svg(x0, y0);
        let (p1x, p1y) = self.to_svg(x1, y0);
        let (p2x, p2y) = self.to_svg(x1, y1);
        let (p3x, p3y) = self.to_svg(x0, y1);
        let d = format!(
            "M{p0x:.2} {p0y:.2} L{p1x:.2} {p1y:.2} L{p2x:.2} {p2y:.2} L{p3x:.2} {p3y:.2} Z"
        );
        self.push_clip_path(&d, "nonzero");
    }

    fn run_stream(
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

    fn apply_sc_color(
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

    fn define_pattern(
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
                let png = encode_minimal_png(
                    raster.width_px,
                    raster.height_px,
                    8,
                    6,
                    raster.width_px as usize * 4,
                    &raster.rgba,
                );
                let href = format!("data:image/png;base64,{}", encode_base64(&png));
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

    fn define_shading_gradient(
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

    fn draw_shading(&mut self, resources: Option<&Dictionary>, name: &[u8]) {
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
                let png = encode_minimal_png(
                    raster.width_px,
                    raster.height_px,
                    8,
                    6,
                    raster.width_px as usize * 4,
                    &raster.rgba,
                );
                let href = format!("data:image/png;base64,{}", encode_base64(&png));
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

    fn apply_ext_gstate(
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

    fn flush_text_clip(&mut self) {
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

    fn draw_tj_array(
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

    fn draw_text_bytes(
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
    fn draw_type3_text_run(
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

    fn draw_embedded_text_run(&mut self, bytes: &[u8], font: &FontInfo<'a>, font_id: ObjectId) {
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
            let mut glyph_width: Option<f64> = None;
            let glyph_ref = if let Some(gid) = gid {
                if let Some(existing_id) = self.glyph_defs.get(&(font_id, gid)) {
                    if let EmbeddedFont::Ttf(ttf) = embedded {
                        glyph_width = ttf.advance_width_1000(gid);
                    }
                    Some(existing_id.clone())
                } else {
                    let rendered = match embedded {
                        EmbeddedFont::Cff(cff) => cff.render_gid(gid).map(|g| (g.path_d, g.width)),
                        EmbeddedFont::Ttf(ttf) => ttf.render_gid(gid).map(|g| (g.path_d, g.width)),
                        EmbeddedFont::Type1(t1) => {
                            t1.render_gid(gid).map(|g| (g.path_d, Some(g.width)))
                        }
                    };
                    if let Some((path_d, width)) = rendered {
                        glyph_width = width;
                        if path_d.is_empty() {
                            self.glyph_defs.insert((font_id, gid), String::new());
                            Some(String::new())
                        } else {
                            let id = format!("g{}", self.glyph_seq);
                            self.glyph_seq += 1;
                            let _ =
                                writeln!(self.defs, r#"<path id="{id}" d="{}"/>"#, path_d.trim());
                            self.glyph_defs.insert((font_id, gid), id.clone());
                            Some(id)
                        }
                    } else {
                        None
                    }
                }
            } else {
                None
            };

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
                && let Some(ref gid_name) = glyph_ref
                && !gid_name.is_empty()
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
                        r##"<use href="#{gid_name}" transform="matrix({ma:.5} {mb:.5} {mc:.5} {md:.5} {me:.2} {mf:.2})" fill="{fill_attr}"{fill_op_attr}{stroke_attrs}{state_attrs}/>"##
                    );
                }
                if do_clip {
                    let _ = write!(
                        self.text_clip_buf,
                        r##"<use href="#{gid_name}" transform="matrix({ma:.5} {mb:.5} {mc:.5} {md:.5} {me:.2} {mf:.2})"/>"##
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

    fn emit_svg_text(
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

    fn draw_xobject(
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
        let state_attrs = self.paint_state_attrs();

        let filters = stream.filters().unwrap_or_default();
        let is_dct = filters
            .last()
            .is_some_and(|&f| f == b"DCTDecode" || f == b"DCT");
        if is_dct
            && let Some(jpeg_bytes) = decode_stream_before_terminal_filter(stream, &filters)
            && jpeg_bytes.len() <= MAX_IMAGE_BYTES
        {
            let href = format!("data:image/jpeg;base64,{}", encode_base64(&jpeg_bytes));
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

    fn finish(self, page_number: u32) -> PdfRenderedPage {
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

/// Render up to `max_pages` (capped at 64) of a loaded `lopdf::Document` to standalone SVGs.
pub(crate) fn render_document_pages_svg(doc: &Document, max_pages: usize) -> Vec<PdfRenderedPage> {
    let cap = max_pages.clamp(1, MAX_RENDER_PAGES);
    let all_pages = doc.get_pages();
    let page_id_to_num: BTreeMap<ObjectId, u32> =
        all_pages.iter().map(|(&num, &id)| (id, num)).collect();
    let pages: Vec<(u32, ObjectId)> = all_pages.into_iter().take(cap).collect();
    let page_fonts: Vec<BTreeMap<Vec<u8>, FontInfo<'_>>> = pages
        .iter()
        .map(|&(_, page_id)| build_font_map_for_page(doc, page_id))
        .collect();
    let font_buffers = load_embedded_font_buffers_for_pages(doc, &pages, &page_fonts);
    let embedded_fonts = parse_embedded_fonts(&font_buffers);
    let ocg = OcgState::from_document(doc);

    let mut out = Vec::with_capacity(pages.len());
    for ((page_num, page_id), fonts) in pages.into_iter().zip(page_fonts.iter()) {
        if let Some(rendered) = render_page_with_cache(
            doc,
            page_num,
            page_id,
            fonts,
            &embedded_fonts,
            &ocg,
            &page_id_to_num,
        ) {
            out.push(rendered);
        }
    }
    out
}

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

fn render_page_with_cache<'a, 'c>(
    doc: &'a Document,
    page_num: u32,
    page_id: ObjectId,
    fonts: &BTreeMap<Vec<u8>, FontInfo<'a>>,
    embedded_fonts: &'c BTreeMap<ObjectId, EmbeddedFont<'c>>,
    ocg: &'c OcgState,
    page_id_to_num: &BTreeMap<ObjectId, u32>,
) -> Option<PdfRenderedPage> {
    let geom = page_geometry(doc, page_id);
    let content_bytes = doc
        .get_page_content_with_limit(page_id, MAX_PAGE_CONTENT_BYTES)
        .unwrap_or_default();
    let (res_dict, res_ids) = doc
        .get_page_resources(page_id)
        .unwrap_or((None, Vec::new()));
    let res_dict = res_dict.or_else(|| {
        res_ids
            .into_iter()
            .find_map(|id| doc.get_dictionary(id).ok())
    });

    let mut renderer = PageRenderer::new(doc, embedded_fonts, ocg, geom);
    renderer.run_stream(&content_bytes, res_dict, fonts, 0);
    renderer.render_page_annotations(page_id, res_dict, page_id_to_num);
    Some(renderer.finish(page_num))
}

impl<'a> PageRenderer<'a, '_> {
    fn render_page_annotations(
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
    fn render_synthesized_annotation(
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

/// Convert a PDF color array (1-component Gray, 3-component RGB, or 4-component CMYK) to sRGB.
fn parse_color_array(arr: &[Object]) -> Option<[u8; 3]> {
    let vals: Vec<f64> = arr.iter().filter_map(obj_f64).collect();
    match vals.as_slice() {
        [g] => {
            let v = unit_to_u8(*g);
            Some([v, v, v])
        }
        [r, g, b] => Some([unit_to_u8(*r), unit_to_u8(*g), unit_to_u8(*b)]),
        [c, m, y, k] => Some(cmyk_to_srgb(*c, *m, *y, *k)),
        _ => None,
    }
}

/// Parse font size and fill RGB color from an AcroForm `/DA` (Default Appearance) string
/// (e.g. `"/Helv 11 Tf 0.1 0.2 0.8 rg"` or `"0 g /F1 9 Tf"`).
fn parse_da_style(da: &str) -> (Option<f64>, [u8; 3]) {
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

fn sanitize_link_uri(raw: &str) -> Option<String> {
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

fn resolve_dest_page_number(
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

fn extract_quad_points(doc: &Document, annot_dict: &Dictionary) -> Vec<[f64; 8]> {
    let Ok(arr) = annot_dict
        .get_deref(b"QuadPoints", doc)
        .and_then(Object::as_array)
    else {
        return Vec::new();
    };
    let nums: Vec<f64> = arr.iter().filter_map(obj_f64).collect();
    nums.as_chunks::<8>().0.iter().take(64).copied().collect()
}

fn is_standard_annot_subtype(sub: &[u8]) -> bool {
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

fn load_embedded_font_buffers_for_pages(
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

fn collect_embedded_font_ids_from_resources(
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

fn collect_embedded_font_ids_from_annotations(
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

fn resolve_font_embedded_id(doc: &Document, dict: &Dictionary) -> Option<ObjectId> {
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

fn parse_embedded_fonts<'c>(
    buffers: &'c BTreeMap<ObjectId, Vec<u8>>,
) -> BTreeMap<ObjectId, EmbeddedFont<'c>> {
    let mut fonts = BTreeMap::new();
    for (&id, bytes) in buffers {
        // 1. OpenType container (`OTTO` with `CFF ` or `CFF2` table)
        if let Some(cff_slice) = extract_opentype_cff(bytes)
            && let Some(cff) = CffFont::parse(cff_slice)
        {
            fonts.insert(id, EmbeddedFont::Cff(Box::new(cff)));
            continue;
        }
        if let Some(otf2) = extract_opentype_cff2(bytes)
            && let Some(cff2) = CffFont::parse_cff2(otf2.cff2, otf2.units_per_em, otf2.hmtx_widths)
        {
            fonts.insert(id, EmbeddedFont::Cff(Box::new(cff2)));
            continue;
        }
        // 2. TrueType SFNT (`glyf` + `loca`)
        if let Some(ttf) = TtfFont::parse(bytes) {
            fonts.insert(id, EmbeddedFont::Ttf(ttf));
            continue;
        }
        // 3. Raw CFF 1.0 (`/FontFile3 /CIDFontType0C` or `/Type1C`)
        if let Some(cff) = CffFont::parse(bytes) {
            fonts.insert(id, EmbeddedFont::Cff(Box::new(cff)));
            continue;
        }
        // 4. Legacy Adobe Type 1 (`/FontFile` PFB/PFA)
        if let Some(t1) = Type1Font::parse(bytes) {
            fonts.insert(id, EmbeddedFont::Type1(Box::new(t1)));
        }
    }
    fonts
}

fn resolve_embedded_gid(
    embedded: &EmbeddedFont<'_>,
    font: &FontInfo<'_>,
    code: u16,
) -> Option<usize> {
    match embedded {
        EmbeddedFont::Cff(cff) => cff.resolve_gid(code, font.is_identity_cid),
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

fn inherited_box(doc: &Document, page_id: ObjectId, key: &[u8]) -> Option<(f64, f64, f64, f64)> {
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

fn inherited_rotate(doc: &Document, page_id: ObjectId) -> i64 {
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

fn build_font_map_for_page<'a>(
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

fn build_font_map<'a>(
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

fn classify_font<'a>(doc: &'a Document, dict: &'a Dictionary) -> FontInfo<'a> {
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

    let mut is_identity_cid = false;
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
        if let Ok(csi) = desc_dict
            .get_deref(b"CIDSystemInfo", doc)
            .and_then(Object::as_dict)
            && let Ok(ord) = csi.get_deref(b"Ordering", doc).and_then(Object::as_str)
            && ord.eq_ignore_ascii_case(b"Identity")
        {
            is_identity_cid = true;
        }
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
        is_identity_cid,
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

fn parse_font_encoding_differences(doc: &Document, font_dict: &Dictionary) -> BTreeMap<u8, String> {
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

fn resolve_font_descriptor_stream(doc: &Document, font_dict: &Dictionary) -> Option<ObjectId> {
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

fn parse_cid_widths(doc: &Document, arr: &[Object], out: &mut BTreeMap<u16, f64>) {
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

fn parse_cid_widths_v(doc: &Document, arr: &[Object], out: &mut BTreeMap<u16, (f64, f64, f64)>) {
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

fn decode_pdf_run(bytes: &[u8], font: Option<&FontInfo<'_>>) -> String {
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
        let units: Vec<u16> = bytes[2..]
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect();
        return strip_control_chars(&String::from_utf16_lossy(&units));
    }
    if font.is_some_and(|f| f.is_cid) && bytes.len() >= 2 && bytes.len().is_multiple_of(2) {
        let units: Vec<u16> = bytes
            .as_chunks::<2>()
            .0
            .iter()
            .map(|&c| u16::from_be_bytes(c))
            .collect();
        let s = String::from_utf16_lossy(&units);
        if s.chars().all(|c| !c.is_control() || c == ' ') {
            return strip_control_chars(&s);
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

fn strip_control_chars(s: &str) -> String {
    s.chars()
        .filter(|&c| !c.is_control() || c == ' ' || c == '\t')
        .collect()
}

fn estimate_text_advance(text: &str, font_size: f64, h_scale: f64, char_spacing: f64) -> f64 {
    let mut adv = 0.0;
    for ch in text.chars() {
        let em = if ch.is_ascii() { 0.54 } else { 1.0 };
        adv += (font_size * em + char_spacing) * h_scale;
    }
    adv
}

fn obj_f64(o: &Object) -> Option<f64> {
    match o {
        Object::Integer(i) => Some(*i as f64),
        Object::Real(f) if f.is_finite() => Some(*f),
        _ => None,
    }
}

fn arg_f64(args: &[Object], idx: usize) -> Option<f64> {
    args.get(idx).and_then(obj_f64)
}

fn arg_i64(args: &[Object], idx: usize) -> Option<i64> {
    match args.get(idx) {
        Some(Object::Integer(i)) => Some(*i),
        Some(Object::Real(f)) if f.is_finite() => Some(*f as i64),
        _ => None,
    }
}

fn operands_mat(args: &[Object]) -> Option<Mat> {
    Some(Mat([
        arg_f64(args, 0)?,
        arg_f64(args, 1)?,
        arg_f64(args, 2)?,
        arg_f64(args, 3)?,
        arg_f64(args, 4)?,
        arg_f64(args, 5)?,
    ]))
}

fn default_cs_rgb(cs: &PdfColorSpace) -> [u8; 3] {
    match cs {
        PdfColorSpace::Separation { .. } => cs.to_rgb(&[1.0]).unwrap_or([0, 0, 0]),
        PdfColorSpace::DeviceN { num_components, .. } => {
            let ones = vec![1.0; *num_components];
            cs.to_rgb(&ones).unwrap_or([0, 0, 0])
        }
        PdfColorSpace::Indexed { palette_rgb } => palette_rgb.first().copied().unwrap_or([0, 0, 0]),
        _ => [0, 0, 0],
    }
}

fn resolve_blend_mode_class(bm_obj: &Object) -> Option<&'static str> {
    let map_name = |name: &[u8]| -> Option<&'static str> {
        match name {
            b"Normal" | b"Compatible" => None,
            b"Multiply" => Some("bm-multiply"),
            b"Screen" => Some("bm-screen"),
            b"Overlay" => Some("bm-overlay"),
            b"Darken" => Some("bm-darken"),
            b"Lighten" => Some("bm-lighten"),
            b"ColorDodge" => Some("bm-color-dodge"),
            b"ColorBurn" => Some("bm-color-burn"),
            b"HardLight" => Some("bm-hard-light"),
            b"SoftLight" => Some("bm-soft-light"),
            b"Difference" => Some("bm-difference"),
            b"Exclusion" => Some("bm-exclusion"),
            b"Hue" => Some("bm-hue"),
            b"Saturation" => Some("bm-saturation"),
            b"Color" => Some("bm-color"),
            b"Luminosity" => Some("bm-luminosity"),
            _ => None,
        }
    };
    match bm_obj {
        Object::Name(n) => map_name(n),
        Object::Array(arr) => {
            for item in arr {
                if let Object::Name(n) = item {
                    if n == b"Normal" || n == b"Compatible" {
                        return None;
                    }
                    if let Some(cls) = map_name(n) {
                        return Some(cls);
                    }
                }
            }
            None
        }
        _ => None,
    }
}

fn operands_rgb(args: &[Object]) -> Option<[u8; 3]> {
    Some([
        unit_to_u8(arg_f64(args, 0)?),
        unit_to_u8(arg_f64(args, 1)?),
        unit_to_u8(arg_f64(args, 2)?),
    ])
}

fn operands_cmyk(args: &[Object]) -> Option<[u8; 3]> {
    let c = arg_f64(args, 0)?.clamp(0.0, 1.0);
    let m = arg_f64(args, 1)?.clamp(0.0, 1.0);
    let y = arg_f64(args, 2)?.clamp(0.0, 1.0);
    let k = arg_f64(args, 3)?.clamp(0.0, 1.0);
    Some(cmyk_to_srgb(c, m, y, k))
}

fn operands_auto_color(args: &[Object]) -> Option<[u8; 3]> {
    let nums: Vec<f64> = args.iter().filter_map(obj_f64).collect();
    match nums.as_slice() {
        [g] => {
            let c = unit_to_u8(*g);
            Some([c, c, c])
        }
        [r, g, b] => Some([unit_to_u8(*r), unit_to_u8(*g), unit_to_u8(*b)]),
        [c, m, y, k] => Some(cmyk_to_srgb(
            c.clamp(0.0, 1.0),
            m.clamp(0.0, 1.0),
            y.clamp(0.0, 1.0),
            k.clamp(0.0, 1.0),
        )),
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// PDF Shading Stop Sampler (delegates evaluation to `crate::color`)
// ---------------------------------------------------------------------------

const MAX_SHADING_STOPS: usize = 64;

fn sample_shading_stops(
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

fn expand_inline_name(name: &[u8]) -> Vec<u8> {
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

fn expand_inline_value(obj: &Object) -> Object {
    match obj {
        Object::Name(n) => Object::Name(expand_inline_name(n)),
        Object::Array(arr) => Object::Array(arr.iter().map(expand_inline_value).collect()),
        other => other.clone(),
    }
}

fn normalize_inline_image_stream(stream: &Stream) -> Stream {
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

enum ImageRender {
    SolidRgb([u8; 3]),
    DataUri(String),
}

/// Unwrap any filters that precede a terminal filter (such as `DCTDecode` or `CCITTFaxDecode`),
/// e.g. `[/ASCII85Decode /DCTDecode]` or `[/FlateDecode /CCITTFaxDecode]`.
fn decode_stream_before_terminal_filter(stream: &Stream, filters: &[&[u8]]) -> Option<Vec<u8>> {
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

fn is_decode_inverted(doc: &Document, stream: &Stream) -> bool {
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

fn parse_decode_ranges(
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
fn encode_image_smask_png(doc: &Document, stream: &Stream) -> Option<String> {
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
fn decode_grayscale_mask_samples(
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
fn resample_alpha(src: &[u8], src_w: u32, src_h: u32, dst_w: u32, dst_h: u32) -> Vec<u8> {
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
fn resolve_smask_matte(doc: &Document, stream: &Stream) -> Option<Vec<f64>> {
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
fn resolve_image_alpha_plane(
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
fn resolve_color_key_mask(doc: &Document, stream: &Stream) -> Option<Vec<(u16, u16)>> {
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

fn encode_rgb_or_rgba_image(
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

fn raster_stream_to_image(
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
fn decode_jpx_to_image(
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
fn decode_jbig2_bitmap(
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
fn decode_jbig2_to_image(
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

fn decode_indexed_raster(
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

fn extract_decode_parms<'a>(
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

fn expand_1bit_mask_to_rgba_downsampled(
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

fn downsample_1bit_gray(width: u32, height: u32, packed: &[u8]) -> (u32, u32, Vec<u8>) {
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
fn downsample_if_large(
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

fn encode_minimal_png(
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

fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_ieee(chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

fn crc32_ieee(prefix: &[u8], data: &[u8]) -> u32 {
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

fn zlib_compress(data: &[u8]) -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec_zlib(data, 6)
}

fn encode_base64(input: &[u8]) -> String {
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
