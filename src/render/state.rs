// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

/// 2D affine matrix `[a, b, c, d, e, f]` matching PDF `cm` / `Tm` convention:
/// `x' = a*x + c*y + e`, `y' = b*x + d*y + f`.
#[derive(Debug, Clone, Copy)]
pub(super) struct Mat(pub(super) [f64; 6]);

impl Mat {
    pub(super) const fn identity() -> Self {
        Self([1.0, 0.0, 0.0, 1.0, 0.0, 0.0])
    }

    /// Post-multiply `self * other` (matching PDF `other cm` applying `other` in current user space).
    pub(super) fn mul(self, other: Self) -> Self {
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

    pub(super) fn apply(self, x: f64, y: f64) -> (f64, f64) {
        let [a, b, c, d, e, f] = self.0;
        (a * x + c * y + e, b * x + d * y + f)
    }

    pub(super) fn scale_mag(self) -> f64 {
        let [a, b, c, d, _, _] = self.0;
        ((a.hypot(b) + c.hypot(d)) * 0.5).max(1e-4)
    }
}

#[derive(Debug, Clone)]
pub(super) struct GraphicsState {
    pub(super) ctm: Mat,
    pub(super) fill_cs: Arc<PdfColorSpace>,
    pub(super) stroke_cs: Arc<PdfColorSpace>,
    pub(super) fill_rgb: [u8; 3],
    pub(super) stroke_rgb: [u8; 3],
    pub(super) fill_pattern: Option<String>,
    pub(super) stroke_pattern: Option<String>,
    pub(super) line_width: f64,
    pub(super) line_cap: u8,
    pub(super) line_join: u8,
    pub(super) miter_limit: f64,
    pub(super) dash_array: Vec<f64>,
    pub(super) dash_phase: f64,
    pub(super) fill_alpha: f64,
    pub(super) stroke_alpha: f64,
    pub(super) blend_mode: Option<&'static str>,
    pub(super) smask_id: Option<String>,
    #[allow(dead_code)]
    pub(super) overprint_fill: bool,
    #[allow(dead_code)]
    pub(super) overprint_stroke: bool,
    #[allow(dead_code)]
    pub(super) overprint_mode: i64,
    #[allow(dead_code)]
    pub(super) black_pt_comp: bool,
    pub(super) font_key: Vec<u8>,
    pub(super) font_size: f64,
    pub(super) char_spacing: f64,
    pub(super) word_spacing: f64,
    pub(super) horiz_scale: f64,
    pub(super) text_leading: f64,
    pub(super) text_rise: f64,
    pub(super) render_mode: i64,
    pub(super) clip_id: Option<String>,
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

/// Document-level Optional Content Group (`/OCProperties`) visibility state for viewing
/// (ISO 32000-1 §8.11; ISO 19005-2/3/4 §6.9).
#[derive(Debug, Clone)]
pub(super) struct OcgState {
    pub(super) base_on: bool,
    pub(super) on_ids: BTreeSet<ObjectId>,
    pub(super) off_ids: BTreeSet<ObjectId>,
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
    pub(super) fn from_document(doc: &Document) -> Self {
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

    pub(super) fn is_ocg_id_visible(&self, id: ObjectId) -> bool {
        if self.off_ids.contains(&id) {
            false
        } else if self.on_ids.contains(&id) {
            true
        } else {
            self.base_on
        }
    }

    /// Evaluate visibility of an OCG reference or OCMD dictionary (ISO 32000-1 §8.11.2.2).
    pub(super) fn is_oc_visible(&self, doc: &Document, oc_obj: &Object) -> bool {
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

    pub(super) fn is_ocmd_visible(&self, doc: &Document, dict: &Dictionary) -> bool {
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

pub(super) fn obj_f64(o: &Object) -> Option<f64> {
    match o {
        Object::Integer(i) => Some(*i as f64),
        Object::Real(f) if f.is_finite() => Some(*f),
        _ => None,
    }
}

pub(super) fn arg_f64(args: &[Object], idx: usize) -> Option<f64> {
    args.get(idx).and_then(obj_f64)
}

pub(super) fn arg_i64(args: &[Object], idx: usize) -> Option<i64> {
    match args.get(idx) {
        Some(Object::Integer(i)) => Some(*i),
        Some(Object::Real(f)) if f.is_finite() => Some(*f as i64),
        _ => None,
    }
}

pub(super) fn operands_mat(args: &[Object]) -> Option<Mat> {
    Some(Mat([
        arg_f64(args, 0)?,
        arg_f64(args, 1)?,
        arg_f64(args, 2)?,
        arg_f64(args, 3)?,
        arg_f64(args, 4)?,
        arg_f64(args, 5)?,
    ]))
}

pub(super) fn default_cs_rgb(cs: &PdfColorSpace) -> [u8; 3] {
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

pub(super) fn resolve_blend_mode_class(bm_obj: &Object) -> Option<&'static str> {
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

pub(super) fn operands_rgb(args: &[Object]) -> Option<[u8; 3]> {
    Some([
        unit_to_u8(arg_f64(args, 0)?),
        unit_to_u8(arg_f64(args, 1)?),
        unit_to_u8(arg_f64(args, 2)?),
    ])
}

pub(super) fn operands_cmyk(args: &[Object]) -> Option<[u8; 3]> {
    let c = arg_f64(args, 0)?.clamp(0.0, 1.0);
    let m = arg_f64(args, 1)?.clamp(0.0, 1.0);
    let y = arg_f64(args, 2)?.clamp(0.0, 1.0);
    let k = arg_f64(args, 3)?.clamp(0.0, 1.0);
    Some(cmyk_to_srgb(c, m, y, k))
}

pub(super) fn operands_auto_color(args: &[Object]) -> Option<[u8; 3]> {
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
