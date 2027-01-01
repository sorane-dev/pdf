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

/// Convert a PDF color array (1-component Gray, 3-component RGB, or 4-component CMYK) to sRGB.
pub(super) fn parse_color_array(arr: &[Object]) -> Option<[u8; 3]> {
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
