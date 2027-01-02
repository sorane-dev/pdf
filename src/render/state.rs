// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

/// Scoped font lookup chain that avoids rebuilding parent resource font maps on nested streams.
#[derive(Clone, Copy)]
pub(super) struct FontScope<'a, 'b> {
    map: &'b BTreeMap<Vec<u8>, FontInfo<'a>>,
    parent: Option<&'b FontScope<'a, 'b>>,
}

impl<'a, 'b> FontScope<'a, 'b> {
    pub(super) fn root(map: &'b BTreeMap<Vec<u8>, FontInfo<'a>>) -> Self {
        Self { map, parent: None }
    }

    pub(super) fn child(
        map: &'b BTreeMap<Vec<u8>, FontInfo<'a>>,
        parent: &'b FontScope<'a, 'b>,
    ) -> Self {
        Self {
            map,
            parent: Some(parent),
        }
    }

    pub(super) fn get(&self, key: &[u8]) -> Option<&FontInfo<'a>> {
        self.map
            .get(key)
            .or_else(|| self.parent.and_then(|p| p.get(key)))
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
            let ones = [1.0f64; 16];
            let n = (*num_components).min(ones.len());
            cs.to_rgb(&ones[..n]).unwrap_or([0, 0, 0])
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

/// Convert a PDF numeric color array (1-component Gray, 3-component RGB, or 4-component CMYK) to sRGB
/// without heap allocation.
pub(super) fn operands_auto_color(args: &[Object]) -> Option<[u8; 3]> {
    let mut nums = [0.0f64; 4];
    let mut count = 0usize;
    for obj in args {
        if let Some(v) = obj_f64(obj) {
            if count >= 4 {
                return None;
            }
            nums[count] = v;
            count += 1;
        }
    }
    match count {
        1 => {
            let c = unit_to_u8(nums[0]);
            Some([c, c, c])
        }
        3 => Some([
            unit_to_u8(nums[0]),
            unit_to_u8(nums[1]),
            unit_to_u8(nums[2]),
        ]),
        4 => Some(cmyk_to_srgb(nums[0], nums[1], nums[2], nums[3])),
        _ => None,
    }
}
