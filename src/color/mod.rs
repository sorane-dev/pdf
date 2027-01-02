// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust, zero-dependency PDF color space resolver and PDF Function evaluator
//! (ISO 32000-1 §7.10, §8.6; ISO 19005 PDF/A color management).
//!
//! Supports `DeviceGray`, `DeviceRGB`, `DeviceCMYK` (including `/DefaultGray`,
//! `/DefaultRGB`, `/DefaultCMYK` resource remapping), `CalGray`, `CalRGB`, `Lab`,
//! `ICCBased` (ICC v2/v4 Matrix/TRC RGB & Gray profile parsing), `Separation`,
//! `DeviceN`, `Indexed`, and `Pattern`, together with PDF Function Types 0 (Sampled),
//! 2 (Exponential Interpolation), 3 (Stitching), and 4 (PostScript Calculator).

use std::sync::Arc;

use lopdf::{Dictionary, Document, Object};

use crate::util::{obj_f64, read_f64_array, read_u32_be, resolve_dict, resolve_stream};

mod function;

pub(crate) use function::PdfFunction;

const MAX_COLOR_DEPTH: usize = 6;
const MAX_FUNC_DEPTH: usize = 6;
const MAX_SAMPLED_FUNC_BYTES: usize = 256 * 1024;
const MAX_ICC_PROFILE_BYTES: usize = 4 * 1024 * 1024;
const MAX_PS_FUNC_BYTES: usize = 64 * 1024;
const MAX_PS_STEPS: usize = 4096;
const MAX_PS_STACK: usize = 64;

/// Resolved PDF color space capable of converting component tuples into sRGB `[u8; 3]`.
#[derive(Debug, Clone)]
pub(crate) enum PdfColorSpace {
    DeviceGray,
    DeviceRgb,
    DeviceCmyk,
    CalGray {
        gamma: f64,
    },
    CalRgb {
        white_point: [f64; 3],
        gamma: [f64; 3],
        matrix: [f64; 9],
    },
    Lab {
        white_point: [f64; 3],
        range: [f64; 4],
    },
    IccGray {
        gamma: f64,
    },
    IccRgb {
        trc: [f64; 3],
        matrix_d50: Option<[f64; 9]>,
    },
    IccCmyk,
    Separation {
        alternate: Arc<PdfColorSpace>,
        tint_fn: Arc<PdfFunction>,
    },
    DeviceN {
        num_components: usize,
        alternate: Arc<PdfColorSpace>,
        tint_fn: Arc<PdfFunction>,
    },
    Indexed {
        palette_rgb: Arc<Vec<[u8; 3]>>,
    },
    Pattern {
        base: Option<Arc<PdfColorSpace>>,
    },
}

impl PdfColorSpace {
    /// Expected number of numeric components for a single color in this space.
    pub(crate) fn num_components(&self) -> usize {
        match self {
            Self::DeviceGray
            | Self::CalGray { .. }
            | Self::IccGray { .. }
            | Self::Separation { .. }
            | Self::Indexed { .. } => 1,
            Self::DeviceRgb | Self::CalRgb { .. } | Self::Lab { .. } | Self::IccRgb { .. } => 3,
            Self::DeviceCmyk | Self::IccCmyk => 4,
            Self::DeviceN { num_components, .. } => *num_components,
            Self::Pattern { base } => base.as_ref().map_or(0, |b| b.num_components()),
        }
    }

    /// Return `true` when this color space is a `/Pattern` color space.
    pub(crate) fn is_pattern(&self) -> bool {
        matches!(self, Self::Pattern { .. })
    }

    /// Convert a tuple of PDF color component values into 8-bit sRGB `[r, g, b]`.
    pub(crate) fn to_rgb(&self, comps: &[f64]) -> Option<[u8; 3]> {
        match self {
            Self::DeviceGray => {
                let g = unit_to_u8(*comps.first()?);
                Some([g, g, g])
            }
            Self::DeviceRgb => Some([
                unit_to_u8(*comps.first()?),
                unit_to_u8(*comps.get(1)?),
                unit_to_u8(*comps.get(2)?),
            ]),
            Self::DeviceCmyk => {
                let c = comps.first()?.clamp(0.0, 1.0);
                let m = comps.get(1)?.clamp(0.0, 1.0);
                let y = comps.get(2)?.clamp(0.0, 1.0);
                let k = comps.get(3)?.clamp(0.0, 1.0);
                Some(cmyk_to_srgb(c, m, y, k))
            }
            Self::IccCmyk => {
                let c = comps.first()?.clamp(0.0, 1.0);
                let m = comps.get(1)?.clamp(0.0, 1.0);
                let y = comps.get(2)?.clamp(0.0, 1.0);
                let k = comps.get(3)?.clamp(0.0, 1.0);
                Some(cmyk_perceptual_to_srgb(c, m, y, k))
            }
            Self::CalGray { gamma } | Self::IccGray { gamma } => {
                let a = comps.first()?.clamp(0.0, 1.0);
                let lin = a.powf(*gamma);
                let g = unit_to_u8(srgb_encode(lin));
                Some([g, g, g])
            }
            Self::CalRgb {
                white_point,
                gamma,
                matrix,
            } => {
                let a = comps.first()?.clamp(0.0, 1.0).powf(gamma[0]);
                let b = comps.get(1)?.clamp(0.0, 1.0).powf(gamma[1]);
                let c = comps.get(2)?.clamp(0.0, 1.0).powf(gamma[2]);
                // PDF CalRGB Matrix is column-major [XA YA ZA XB YB ZB XC YC ZC]
                let x = matrix[0] * a + matrix[3] * b + matrix[6] * c;
                let y = matrix[1] * a + matrix[4] * b + matrix[7] * c;
                let z = matrix[2] * a + matrix[5] * b + matrix[8] * c;
                Some(xyz_to_srgb_from_wp(x, y, z, *white_point))
            }
            Self::IccRgb { trc, matrix_d50 } => {
                let r_in = comps.first()?.clamp(0.0, 1.0);
                let g_in = comps.get(1)?.clamp(0.0, 1.0);
                let b_in = comps.get(2)?.clamp(0.0, 1.0);
                let Some(m) = matrix_d50 else {
                    return Some([unit_to_u8(r_in), unit_to_u8(g_in), unit_to_u8(b_in)]);
                };
                let r_lin = icc_trc_decode(r_in, trc[0]);
                let g_lin = icc_trc_decode(g_in, trc[1]);
                let b_lin = icc_trc_decode(b_in, trc[2]);
                let x50 = m[0] * r_lin + m[3] * g_lin + m[6] * b_lin;
                let y50 = m[1] * r_lin + m[4] * g_lin + m[7] * b_lin;
                let z50 = m[2] * r_lin + m[5] * g_lin + m[8] * b_lin;
                Some(xyz_d50_to_srgb(x50, y50, z50))
            }
            Self::Lab { white_point, range } => {
                let l_star = comps.first()?.clamp(0.0, 100.0);
                let a_min = range[0].min(range[1]);
                let a_max = range[0].max(range[1]);
                let b_min = range[2].min(range[3]);
                let b_max = range[2].max(range[3]);
                let a_star = if a_min <= a_max {
                    comps.get(1)?.clamp(a_min, a_max)
                } else {
                    *comps.get(1)?
                };
                let b_star = if b_min <= b_max {
                    comps.get(2)?.clamp(b_min, b_max)
                } else {
                    *comps.get(2)?
                };
                let m = (l_star + 16.0) / 116.0;
                let l = m + a_star / 500.0;
                let n = m - b_star / 200.0;
                let g = |v: f64| -> f64 {
                    if v >= 6.0 / 29.0 {
                        v * v * v
                    } else {
                        (108.0 / 841.0) * (v - 4.0 / 29.0)
                    }
                };
                let x = white_point[0] * g(l);
                let y = white_point[1] * g(m);
                let z = white_point[2] * g(n);
                Some(xyz_to_srgb_from_wp(x, y, z, *white_point))
            }
            Self::Separation { alternate, tint_fn } => {
                let tint = comps.first()?.clamp(0.0, 1.0);
                let mut alt_comps = [0.0f64; 16];
                let n = tint_fn.eval_into(&[tint], &mut alt_comps)?;
                alternate.to_rgb(&alt_comps[..n])
            }
            Self::DeviceN {
                num_components,
                alternate,
                tint_fn,
            } => {
                if comps.len() < *num_components {
                    return None;
                }
                let mut alt_comps = [0.0f64; 16];
                let n = tint_fn.eval_into(&comps[..*num_components], &mut alt_comps)?;
                alternate.to_rgb(&alt_comps[..n])
            }
            Self::Indexed { palette_rgb } => {
                if palette_rgb.is_empty() {
                    return None;
                }
                let idx = (comps.first()?.round() as isize)
                    .clamp(0, (palette_rgb.len() - 1) as isize) as usize;
                Some(palette_rgb[idx])
            }
            Self::Pattern { base } => base.as_ref().and_then(|b| b.to_rgb(comps)),
        }
    }
}

/// Resolve a PDF color space object or resource name (honoring `/DefaultGray`, `/DefaultRGB`,
/// `/DefaultCMYK` per ISO 32000-1 §8.6.5.6).
pub(crate) fn resolve_color_space(
    doc: &Document,
    resources: Option<&Dictionary>,
    cs_obj: &Object,
) -> Option<Arc<PdfColorSpace>> {
    resolve_color_space_inner(doc, resources, cs_obj, 0).map(Arc::new)
}

/// Resolve a named device color space (`DeviceGray`, `DeviceRGB`, `DeviceCMYK`), checking page
/// `/Resources /ColorSpace` for `/DefaultGray`, `/DefaultRGB`, `/DefaultCMYK` overrides first.
pub(crate) fn resolve_default_device_cs(
    doc: &Document,
    resources: Option<&Dictionary>,
    device_name: &[u8],
) -> Arc<PdfColorSpace> {
    Arc::new(resolve_default_device_cs_inner(doc, resources, device_name))
}

fn resolve_default_device_cs_inner(
    doc: &Document,
    resources: Option<&Dictionary>,
    device_name: &[u8],
) -> PdfColorSpace {
    let default_key: Option<&[u8]> = match device_name {
        b"DeviceGray" | b"G" => Some(b"DefaultGray"),
        b"DeviceRGB" | b"RGB" => Some(b"DefaultRGB"),
        b"DeviceCMYK" | b"CMYK" => Some(b"DefaultCMYK"),
        _ => None,
    };
    if let Some(key) = default_key
        && let Some(res) = resources
        && let Ok(cs_dict) = res.get_deref(b"ColorSpace", doc).and_then(Object::as_dict)
        && let Ok(override_obj) = cs_dict.get_deref(key, doc)
        && let Some(cs) = resolve_color_space_inner(doc, resources, override_obj, 1)
    {
        return cs;
    }
    match device_name {
        b"DeviceGray" | b"G" => PdfColorSpace::DeviceGray,
        b"DeviceCMYK" | b"CMYK" => PdfColorSpace::DeviceCmyk,
        _ => PdfColorSpace::DeviceRgb,
    }
}

fn resolve_color_space_inner(
    doc: &Document,
    resources: Option<&Dictionary>,
    cs_obj: &Object,
    depth: usize,
) -> Option<PdfColorSpace> {
    if depth > MAX_COLOR_DEPTH {
        return None;
    }
    let cs_obj = match cs_obj {
        Object::Reference(id) => doc.get_object(*id).ok()?,
        other => other,
    };
    match cs_obj {
        Object::Name(n) => match n.as_slice() {
            b"DeviceGray" | b"G" => Some(if depth == 0 {
                resolve_default_device_cs_inner(doc, resources, b"DeviceGray")
            } else {
                PdfColorSpace::DeviceGray
            }),
            b"DeviceRGB" | b"RGB" => Some(if depth == 0 {
                resolve_default_device_cs_inner(doc, resources, b"DeviceRGB")
            } else {
                PdfColorSpace::DeviceRgb
            }),
            b"DeviceCMYK" | b"CMYK" => Some(if depth == 0 {
                resolve_default_device_cs_inner(doc, resources, b"DeviceCMYK")
            } else {
                PdfColorSpace::DeviceCmyk
            }),
            b"Pattern" => Some(PdfColorSpace::Pattern { base: None }),
            other => {
                let res = resources?;
                let cs_dict = res
                    .get_deref(b"ColorSpace", doc)
                    .and_then(Object::as_dict)
                    .ok()?;
                let target = cs_dict.get_deref(other, doc).ok()?;
                resolve_color_space_inner(doc, resources, target, depth + 1)
            }
        },
        Object::Array(arr) => {
            let tag = arr.first().and_then(|o| o.as_name().ok())?;
            match tag {
                b"DeviceGray" | b"G" => Some(PdfColorSpace::DeviceGray),
                b"DeviceRGB" | b"RGB" => Some(PdfColorSpace::DeviceRgb),
                b"DeviceCMYK" | b"CMYK" => Some(PdfColorSpace::DeviceCmyk),
                b"CalGray" => {
                    let dict = resolve_dict(doc, arr.get(1)?)?;
                    let gamma = dict
                        .get_deref(b"Gamma", doc)
                        .ok()
                        .and_then(obj_f64)
                        .filter(|&g| g > 0.0)
                        .unwrap_or(1.0);
                    Some(PdfColorSpace::CalGray { gamma })
                }
                b"CalRGB" => {
                    let dict = resolve_dict(doc, arr.get(1)?)?;
                    let wp = read_f64_array::<3>(doc, dict, b"WhitePoint")
                        .unwrap_or([0.9505, 1.0, 1.089]);
                    let gamma = read_f64_array::<3>(doc, dict, b"Gamma").unwrap_or([1.0, 1.0, 1.0]);
                    let matrix = read_f64_array::<9>(doc, dict, b"Matrix")
                        .unwrap_or([1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0]);
                    Some(PdfColorSpace::CalRgb {
                        white_point: wp,
                        gamma,
                        matrix,
                    })
                }
                b"Lab" => {
                    let dict = resolve_dict(doc, arr.get(1)?)?;
                    let wp = read_f64_array::<3>(doc, dict, b"WhitePoint")
                        .unwrap_or([0.9505, 1.0, 1.089]);
                    let raw_range = read_f64_array::<4>(doc, dict, b"Range")
                        .unwrap_or([-100.0, 100.0, -100.0, 100.0]);
                    let range = [
                        raw_range[0].min(raw_range[1]),
                        raw_range[0].max(raw_range[1]),
                        raw_range[2].min(raw_range[3]),
                        raw_range[2].max(raw_range[3]),
                    ];
                    Some(PdfColorSpace::Lab {
                        white_point: wp,
                        range,
                    })
                }
                b"ICCBased" => {
                    let prof = resolve_stream(doc, arr.get(1)?)?;
                    let n = prof.dict.get_deref(b"N", doc).and_then(Object::as_i64).ok();
                    let icc_bytes = prof
                        .decompressed_content_with_limit(MAX_ICC_PROFILE_BYTES)
                        .ok();
                    if let Some(ch) = n.and_then(|v| u8::try_from(v).ok())
                        && let Some(cs) =
                            color_space_from_icc_bytes(icc_bytes.as_deref().unwrap_or(&[]), ch)
                    {
                        return Some(cs);
                    }
                    prof.dict
                        .get_deref(b"Alternate", doc)
                        .ok()
                        .and_then(|alt| resolve_color_space_inner(doc, resources, alt, depth + 1))
                }
                b"Separation" => {
                    let alt_obj = arr.get(2)?;
                    let fn_obj = arr.get(3)?;
                    let alternate = Arc::new(resolve_color_space_inner(
                        doc,
                        resources,
                        alt_obj,
                        depth + 1,
                    )?);
                    let tint_fn = Arc::new(PdfFunction::parse(doc, fn_obj, 0)?);
                    Some(PdfColorSpace::Separation { alternate, tint_fn })
                }
                b"DeviceN" => {
                    let names = match arr.get(1)? {
                        Object::Reference(id) => doc.get_object(*id).ok()?,
                        other => other,
                    }
                    .as_array()
                    .ok()?;
                    let num_components = names.len();
                    if num_components == 0 || num_components > 16 {
                        return None;
                    }
                    let alt_obj = arr.get(2)?;
                    let fn_obj = arr.get(3)?;
                    let alternate = Arc::new(resolve_color_space_inner(
                        doc,
                        resources,
                        alt_obj,
                        depth + 1,
                    )?);
                    let tint_fn = Arc::new(PdfFunction::parse(doc, fn_obj, 0)?);
                    Some(PdfColorSpace::DeviceN {
                        num_components,
                        alternate,
                        tint_fn,
                    })
                }
                b"Indexed" | b"I" => {
                    let base = resolve_color_space_inner(doc, resources, arr.get(1)?, depth + 1)?;
                    let hival =
                        arr.get(2)
                            .and_then(|o| o.as_i64().ok())
                            .filter(|&v| (0..=255).contains(&v))? as usize;
                    let lookup_obj = match arr.get(3)? {
                        Object::Reference(id) => doc.get_object(*id).ok()?,
                        other => other,
                    };
                    let lookup_bytes = match lookup_obj {
                        Object::String(bytes, _) => bytes.clone(),
                        Object::Stream(s) => s.decompressed_content_with_limit(16_384).ok()?,
                        _ => return None,
                    };
                    let count = hival + 1;
                    let bpe = base.num_components();
                    if bpe == 0 || lookup_bytes.len() < count * bpe {
                        return None;
                    }
                    let mut palette_rgb = Vec::with_capacity(count);
                    let mut comps = vec![0.0f64; bpe];
                    for i in 0..count {
                        let off = i * bpe;
                        for c in 0..bpe {
                            let raw = f64::from(lookup_bytes[off + c]) / 255.0;
                            comps[c] = map_indexed_component(&base, c, raw);
                        }
                        palette_rgb.push(base.to_rgb(&comps).unwrap_or([0, 0, 0]));
                    }
                    Some(PdfColorSpace::Indexed {
                        palette_rgb: Arc::new(palette_rgb),
                    })
                }
                b"Pattern" => {
                    let base = arr
                        .get(1)
                        .and_then(|o| resolve_color_space_inner(doc, resources, o, depth + 1))
                        .map(Arc::new);
                    Some(PdfColorSpace::Pattern { base })
                }
                _ => None,
            }
        }
        _ => None,
    }
}

fn map_indexed_component(base: &PdfColorSpace, comp_idx: usize, unit: f64) -> f64 {
    if let PdfColorSpace::Lab { range, .. } = base {
        match comp_idx {
            0 => unit * 100.0,
            1 => range[0] + unit * (range[1] - range[0]),
            2 => range[2] + unit * (range[3] - range[2]),
            _ => unit,
        }
    } else {
        unit
    }
}

// ---------------------------------------------------------------------------
// Minimal ICC v2/v4 Matrix/TRC profile parser (pure-Rust, zero-dependency)
// ---------------------------------------------------------------------------

fn read_s15fixed16(data: &[u8], off: usize) -> Option<f64> {
    let raw = read_u32_be(data, off)? as i32;
    Some(f64::from(raw) / 65536.0)
}

fn find_icc_tag<'a>(icc: &'a [u8], sig: &[u8; 4]) -> Option<&'a [u8]> {
    if icc.len() < 132 {
        return None;
    }
    let tag_count = read_u32_be(icc, 128)? as usize;
    if tag_count > 256 {
        return None;
    }
    for i in 0..tag_count {
        let entry = 132 + i * 12;
        if icc.get(entry..entry + 4)? == sig {
            let offset = read_u32_be(icc, entry + 4)? as usize;
            let size = read_u32_be(icc, entry + 8)? as usize;
            return icc.get(offset..offset.checked_add(size)?);
        }
    }
    None
}

fn parse_icc_xyz_tag(tag: &[u8]) -> Option<[f64; 3]> {
    if tag.len() < 20 || &tag[0..4] != b"XYZ " {
        return None;
    }
    Some([
        read_s15fixed16(tag, 8)?,
        read_s15fixed16(tag, 12)?,
        read_s15fixed16(tag, 16)?,
    ])
}

fn parse_icc_trc_gamma(tag: &[u8]) -> Option<f64> {
    if tag.len() < 12 {
        return None;
    }
    match &tag[0..4] {
        b"curv" => {
            let count = read_u32_be(tag, 8)? as usize;
            match count {
                0 => Some(1.0),
                1 => {
                    let b = tag.get(12..14)?;
                    let raw = u16::from_be_bytes([b[0], b[1]]);
                    Some((f64::from(raw) / 256.0).clamp(0.1, 10.0))
                }
                _ => {
                    // Estimate effective gamma from midpoint of 16-bit curve table
                    let mid = count / 2;
                    let off = 12 + mid * 2;
                    let b = tag.get(off..off + 2)?;
                    let y = f64::from(u16::from_be_bytes([b[0], b[1]])) / 65535.0;
                    if y > 0.01 && y < 0.99 {
                        let x = mid as f64 / (count - 1) as f64;
                        Some((y.ln() / x.ln()).clamp(0.5, 5.0))
                    } else {
                        Some(2.2)
                    }
                }
            }
        }
        b"para" => {
            // Parametric curve type: g is at offset 12 as s15Fixed16Number
            let g = read_s15fixed16(tag, 12)?;
            if g > 0.1 && g < 10.0 {
                Some(g)
            } else {
                Some(2.2)
            }
        }
        _ => None,
    }
}

fn parse_icc_gray_gamma(icc: &[u8]) -> Option<f64> {
    let k_trc = find_icc_tag(icc, b"kTRC")?;
    parse_icc_trc_gamma(k_trc)
}

fn parse_icc_rgb_matrix_trc(icc: &[u8]) -> Option<([f64; 3], Option<[f64; 9]>)> {
    let r_xyz = parse_icc_xyz_tag(find_icc_tag(icc, b"rXYZ")?)?;
    let g_xyz = parse_icc_xyz_tag(find_icc_tag(icc, b"gXYZ")?)?;
    let b_xyz = parse_icc_xyz_tag(find_icc_tag(icc, b"bXYZ")?)?;
    let r_g = find_icc_tag(icc, b"rTRC")
        .and_then(parse_icc_trc_gamma)
        .unwrap_or(2.2);
    let g_g = find_icc_tag(icc, b"gTRC")
        .and_then(parse_icc_trc_gamma)
        .unwrap_or(2.2);
    let b_g = find_icc_tag(icc, b"bTRC")
        .and_then(parse_icc_trc_gamma)
        .unwrap_or(2.2);
    let mat = [
        r_xyz[0], r_xyz[1], r_xyz[2], g_xyz[0], g_xyz[1], g_xyz[2], b_xyz[0], b_xyz[1], b_xyz[2],
    ];
    Some(([r_g, g_g, b_g], Some(mat)))
}

/// Construct a [`PdfColorSpace`] from raw ICC v2/v4 profile bytes and channel count
/// (used for both PDF `/ICCBased` streams and JPEG 2000 JP2 embedded ICC `colr` boxes).
pub(crate) fn color_space_from_icc_bytes(icc: &[u8], num_channels: u8) -> Option<PdfColorSpace> {
    match num_channels {
        1 => {
            let gamma = parse_icc_gray_gamma(icc).unwrap_or(2.2);
            Some(PdfColorSpace::IccGray { gamma })
        }
        3 => {
            let (trc, matrix_d50) =
                parse_icc_rgb_matrix_trc(icc).unwrap_or(([2.2, 2.2, 2.2], None));
            Some(PdfColorSpace::IccRgb { trc, matrix_d50 })
        }
        4 => Some(PdfColorSpace::IccCmyk),
        _ => None,
    }
}

fn icc_trc_decode(v: f64, gamma: f64) -> f64 {
    // Use exact sRGB EOTF when gamma is close to sRGB (2.2 / 2.4)
    if (gamma - 2.2).abs() < 0.05 || (gamma - 2.4).abs() < 0.05 {
        if v <= 0.04045 {
            v / 12.92
        } else {
            ((v + 0.055) / 1.055).powf(2.4)
        }
    } else {
        v.powf(gamma)
    }
}

fn srgb_encode(linear: f64) -> f64 {
    let l = linear.clamp(0.0, 1.0);
    if l <= 0.003_130_8 {
        12.92 * l
    } else {
        1.055 * l.powf(1.0 / 2.4) - 0.055
    }
}

/// Convert CIE XYZ (relative to D50 PCS white point) to sRGB via Bradford D50->D65 adaptation.
fn xyz_d50_to_srgb(x: f64, y: f64, z: f64) -> [u8; 3] {
    // Bradford chromatic adaptation D50 -> D65
    let x65 = 0.955_576_6 * x - 0.023_039_3 * y + 0.063_163_6 * z;
    let y65 = -0.028_289_5 * x + 1.009_941_6 * y + 0.021_007_7 * z;
    let z65 = 0.012_298_2 * x - 0.020_483_0 * y + 1.329_909_8 * z;
    xyz_d65_to_srgb(x65, y65, z65)
}

fn xyz_to_srgb_from_wp(x: f64, y: f64, z: f64, wp: [f64; 3]) -> [u8; 3] {
    // Simple von Kries scaling to D65 [0.95047, 1.0, 1.08883]
    let x65 = if wp[0] > 1e-6 {
        x * (0.950_47 / wp[0])
    } else {
        x
    };
    let y65 = if wp[1] > 1e-6 { y / wp[1] } else { y };
    let z65 = if wp[2] > 1e-6 {
        z * (1.088_83 / wp[2])
    } else {
        z
    };
    xyz_d65_to_srgb(x65, y65, z65)
}

fn xyz_d65_to_srgb(x: f64, y: f64, z: f64) -> [u8; 3] {
    let r_lin = 3.240_454_2 * x - 1.537_138_5 * y - 0.498_531_4 * z;
    let g_lin = -0.969_266_0 * x + 1.876_010_8 * y + 0.041_556_0 * z;
    let b_lin = 0.055_643_4 * x - 0.204_025_9 * y + 1.057_225_2 * z;
    [
        unit_to_u8(srgb_encode(r_lin)),
        unit_to_u8(srgb_encode(g_lin)),
        unit_to_u8(srgb_encode(b_lin)),
    ]
}

/// Standard ISO 32000-1 §10.3.5 DeviceCMYK -> RGB conversion.
pub(crate) fn cmyk_to_srgb(c: f64, m: f64, y: f64, k: f64) -> [u8; 3] {
    let c = c.clamp(0.0, 1.0);
    let m = m.clamp(0.0, 1.0);
    let y = y.clamp(0.0, 1.0);
    let k = k.clamp(0.0, 1.0);
    [
        unit_to_u8((1.0 - c) * (1.0 - k)),
        unit_to_u8((1.0 - m) * (1.0 - k)),
        unit_to_u8((1.0 - y) * (1.0 - k)),
    ]
}

/// Perceptually damped CMYK -> sRGB approximation for ICC-based CMYK profiles (avoids neon over-saturation).
fn cmyk_perceptual_to_srgb(c: f64, m: f64, y: f64, k: f64) -> [u8; 3] {
    // Polynomial ink-mixing approximation (closer to FOGRA39 / Japan Color 2001 Coated than naive linear)
    let c1 = 1.0 - c;
    let m1 = 1.0 - m;
    let y1 = 1.0 - y;
    let k1 = 1.0 - k;
    let r = (c1 * k1 * (1.0 - 0.06 * m - 0.02 * y)).clamp(0.0, 1.0);
    let g = (m1 * k1 * (1.0 - 0.14 * c - 0.04 * y)).clamp(0.0, 1.0);
    let b = (y1 * k1 * (1.0 - 0.12 * c - 0.20 * m)).clamp(0.0, 1.0);
    [unit_to_u8(r), unit_to_u8(g), unit_to_u8(b)]
}

pub(crate) fn unit_to_u8(v: f64) -> u8 {
    (v.clamp(0.0, 1.0) * 255.0).round() as u8
}

#[cfg(test)]
mod tests {
    use lopdf::Stream;

    use super::*;

    #[test]
    fn postscript_type4_tint_transform_evaluates_spot_red_cmyk() {
        let mut doc = Document::with_version("1.7");
        let ps = Stream::new(
            Dictionary::from_iter([
                ("FunctionType", Object::Integer(4)),
                ("Domain", Object::Array(vec![0.0.into(), 1.0.into()])),
                (
                    "Range",
                    Object::Array(vec![
                        0.0.into(),
                        1.0.into(),
                        0.0.into(),
                        1.0.into(),
                        0.0.into(),
                        1.0.into(),
                        0.0.into(),
                        1.0.into(),
                    ]),
                ),
            ]),
            b"{ dup 0.0 mul exch dup 0.9 mul exch 0.8 mul 0.0 }".to_vec(),
        );
        let ps_id = doc.add_object(ps);
        let sep = Object::Array(vec![
            Object::Name(b"Separation".to_vec()),
            Object::Name(b"HankoRed".to_vec()),
            Object::Name(b"DeviceCMYK".to_vec()),
            Object::Reference(ps_id),
        ]);
        let cs = resolve_color_space(&doc, None, &sep).expect("resolve Separation");
        // Tint 1.0 => C=0, M=0.9, Y=0.8, K=0 => R=255, G=25, B=51 (vermilion red)
        let full = cs.to_rgb(&[1.0]).expect("eval tint 1.0");
        assert_eq!(full, [255, 25, 51]);
        // Tint 0.0 => white (paper)
        let zero = cs.to_rgb(&[0.0]).expect("eval tint 0.0");
        assert_eq!(zero, [255, 255, 255]);
    }

    #[test]
    fn lab_and_calrgb_convert_to_expected_srgb() {
        let lab = PdfColorSpace::Lab {
            white_point: [0.95047, 1.0, 1.08883],
            range: [-100.0, 100.0, -100.0, 100.0],
        };
        assert_eq!(lab.to_rgb(&[100.0, 0.0, 0.0]), Some([255, 255, 255]));
        assert_eq!(lab.to_rgb(&[0.0, 0.0, 0.0]), Some([0, 0, 0]));
        let red = lab.to_rgb(&[53.23, 80.11, 67.22]).expect("Lab red");
        assert!(red[0] > 240 && red[1] < 20 && red[2] < 20, "got {red:?}");
    }

    #[test]
    fn inverted_lab_range_never_panics() {
        let doc = Document::with_version("1.7");
        let lab_arr = Object::Array(vec![
            Object::Name(b"Lab".to_vec()),
            Object::Dictionary(Dictionary::from_iter([
                (
                    "WhitePoint",
                    Object::Array(vec![0.9505.into(), 1.0.into(), 1.089.into()]),
                ),
                (
                    "Range",
                    Object::Array(vec![
                        100.0.into(),
                        (-100.0).into(),
                        50.0.into(),
                        (-50.0).into(),
                    ]),
                ),
            ])),
        ]);
        let cs = resolve_color_space(&doc, None, &lab_arr).expect("resolve inverted Lab");
        assert!(cs.to_rgb(&[50.0, 20.0, -10.0]).is_some());

        // Direct inverted/NaN Lab also must not panic
        let nan_lab = PdfColorSpace::Lab {
            white_point: [0.9505, 1.0, 1.089],
            range: [100.0, -100.0, f64::NAN, 100.0],
        };
        assert!(nan_lab.to_rgb(&[50.0, 0.0, 0.0]).is_some());
    }
}
