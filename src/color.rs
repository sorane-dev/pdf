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

use lopdf::{Dictionary, Document, Object, Stream};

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
                let alt_comps = tint_fn.eval(&[tint])?;
                alternate.to_rgb(&alt_comps)
            }
            Self::DeviceN {
                num_components,
                alternate,
                tint_fn,
            } => {
                if comps.len() < *num_components {
                    return None;
                }
                let alt_comps = tint_fn.eval(&comps[..*num_components])?;
                alternate.to_rgb(&alt_comps)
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
        return Arc::new(cs);
    }
    Arc::new(match device_name {
        b"DeviceGray" | b"G" => PdfColorSpace::DeviceGray,
        b"DeviceCMYK" | b"CMYK" => PdfColorSpace::DeviceCmyk,
        _ => PdfColorSpace::DeviceRgb,
    })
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
            b"DeviceGray" | b"G" => {
                if depth == 0 {
                    return Some(
                        resolve_default_device_cs(doc, resources, b"DeviceGray")
                            .as_ref()
                            .clone(),
                    );
                }
                Some(PdfColorSpace::DeviceGray)
            }
            b"DeviceRGB" | b"RGB" => {
                if depth == 0 {
                    return Some(
                        resolve_default_device_cs(doc, resources, b"DeviceRGB")
                            .as_ref()
                            .clone(),
                    );
                }
                Some(PdfColorSpace::DeviceRgb)
            }
            b"DeviceCMYK" | b"CMYK" => {
                if depth == 0 {
                    return Some(
                        resolve_default_device_cs(doc, resources, b"DeviceCMYK")
                            .as_ref()
                            .clone(),
                    );
                }
                Some(PdfColorSpace::DeviceCmyk)
            }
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
                    let wp = read_f64_3(doc, dict, b"WhitePoint").unwrap_or([0.9505, 1.0, 1.089]);
                    let gamma = read_f64_3(doc, dict, b"Gamma").unwrap_or([1.0, 1.0, 1.0]);
                    let matrix = read_f64_9(doc, dict, b"Matrix")
                        .unwrap_or([1.0, 0.0, 0.0, 0.0, 1.0, 0.0, 0.0, 0.0, 1.0]);
                    Some(PdfColorSpace::CalRgb {
                        white_point: wp,
                        gamma,
                        matrix,
                    })
                }
                b"Lab" => {
                    let dict = resolve_dict(doc, arr.get(1)?)?;
                    let wp = read_f64_3(doc, dict, b"WhitePoint").unwrap_or([0.9505, 1.0, 1.089]);
                    let raw_range =
                        read_f64_4(doc, dict, b"Range").unwrap_or([-100.0, 100.0, -100.0, 100.0]);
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
                    match n {
                        Some(1) => {
                            let gamma = icc_bytes
                                .as_deref()
                                .and_then(parse_icc_gray_gamma)
                                .unwrap_or(2.2);
                            Some(PdfColorSpace::IccGray { gamma })
                        }
                        Some(3) => {
                            let (trc, matrix_d50) = icc_bytes
                                .as_deref()
                                .and_then(parse_icc_rgb_matrix_trc)
                                .unwrap_or(([2.2, 2.2, 2.2], None));
                            Some(PdfColorSpace::IccRgb { trc, matrix_d50 })
                        }
                        Some(4) => Some(PdfColorSpace::IccCmyk),
                        _ => prof.dict.get_deref(b"Alternate", doc).ok().and_then(|alt| {
                            resolve_color_space_inner(doc, resources, alt, depth + 1)
                        }),
                    }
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

fn read_u32_be(data: &[u8], off: usize) -> Option<u32> {
    let b = data.get(off..off + 4)?;
    Some(u32::from_be_bytes([b[0], b[1], b[2], b[3]]))
}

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

// ---------------------------------------------------------------------------
// PDF Function evaluator: Types 0, 2, 3, and 4 (PostScript Calculator)
// ISO 32000-1 §7.10
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) enum PdfFunction {
    Sampled {
        domain: Vec<(f64, f64)>,
        range: Vec<(f64, f64)>,
        size: Vec<usize>,
        bps: u8,
        encode: Vec<(f64, f64)>,
        decode: Vec<(f64, f64)>,
        data: Vec<u8>,
    },
    Exponential {
        domain: (f64, f64),
        range: Option<Vec<(f64, f64)>>,
        c0: Vec<f64>,
        c1: Vec<f64>,
        n: f64,
    },
    Stitching {
        domain: (f64, f64),
        range: Option<Vec<(f64, f64)>>,
        functions: Vec<PdfFunction>,
        bounds: Vec<f64>,
        encode: Vec<(f64, f64)>,
    },
    PostScript {
        domain: Vec<(f64, f64)>,
        range: Vec<(f64, f64)>,
        program: Vec<PsToken>,
    },
    Composite(Vec<PdfFunction>),
}

impl PdfFunction {
    /// Parse a PDF Function object (single dict/stream or array of 1-input functions).
    pub(crate) fn parse(doc: &Document, func_obj: &Object, depth: usize) -> Option<Self> {
        if depth > MAX_FUNC_DEPTH {
            return None;
        }
        let resolved = match func_obj {
            Object::Reference(id) => doc.get_object(*id).ok()?,
            other => other,
        };
        match resolved {
            Object::Array(funcs) => {
                if funcs.is_empty() || funcs.len() > 8 {
                    return None;
                }
                let mut out = Vec::with_capacity(funcs.len());
                for f in funcs {
                    out.push(Self::parse(doc, f, depth + 1)?);
                }
                Some(Self::Composite(out))
            }
            Object::Dictionary(dict) => Self::parse_dict(doc, dict, None, depth),
            Object::Stream(stream) => Self::parse_dict(doc, &stream.dict, Some(stream), depth),
            _ => None,
        }
    }

    fn parse_dict(
        doc: &Document,
        dict: &Dictionary,
        stream: Option<&Stream>,
        depth: usize,
    ) -> Option<Self> {
        let ftype = dict
            .get_deref(b"FunctionType", doc)
            .and_then(Object::as_i64)
            .ok()?;
        let domain = parse_pairs(doc, dict, b"Domain").unwrap_or_else(|| vec![(0.0, 1.0)]);
        let range = parse_pairs(doc, dict, b"Range");

        match ftype {
            0 => {
                let s = stream?;
                let size_arr = dict
                    .get_deref(b"Size", doc)
                    .and_then(Object::as_array)
                    .ok()?;
                let mut size = Vec::with_capacity(size_arr.len());
                let mut total_samples: usize = 1;
                for item in size_arr {
                    let dim = item.as_i64().ok().filter(|&n| (2..=4096).contains(&n))? as usize;
                    total_samples = total_samples.checked_mul(dim)?;
                    size.push(dim);
                }
                if size.is_empty() || size.len() > 4 || size.len() != domain.len() {
                    return None;
                }
                let bps = dict
                    .get_deref(b"BitsPerSample", doc)
                    .and_then(Object::as_i64)
                    .ok()?;
                if bps != 8 && bps != 16 {
                    return None;
                }
                let range = range?;
                if range.is_empty() {
                    return None;
                }
                let encode = parse_pairs(doc, dict, b"Encode")
                    .filter(|v| v.len() == size.len())
                    .unwrap_or_else(|| size.iter().map(|&sz| (0.0, (sz - 1) as f64)).collect());
                let decode = parse_pairs(doc, dict, b"Decode")
                    .filter(|v| v.len() == range.len())
                    .unwrap_or_else(|| range.clone());
                let data = s
                    .decompressed_content_with_limit(MAX_SAMPLED_FUNC_BYTES)
                    .ok()?;
                let bytes_per_sample = (bps / 8) as usize;
                let needed = total_samples
                    .checked_mul(range.len())?
                    .checked_mul(bytes_per_sample)?;
                if data.len() < needed {
                    return None;
                }
                Some(Self::Sampled {
                    domain,
                    range,
                    size,
                    bps: bps as u8,
                    encode,
                    decode,
                    data,
                })
            }
            2 => {
                let n = dict.get_deref(b"N", doc).ok().and_then(obj_f64)?;
                let c0: Vec<f64> = dict
                    .get_deref(b"C0", doc)
                    .and_then(Object::as_array)
                    .ok()
                    .map(|arr| arr.iter().filter_map(obj_f64).collect())
                    .filter(|v: &Vec<f64>| !v.is_empty())
                    .unwrap_or_else(|| vec![0.0]);
                let c1: Vec<f64> = dict
                    .get_deref(b"C1", doc)
                    .and_then(Object::as_array)
                    .ok()
                    .map(|arr| arr.iter().filter_map(obj_f64).collect())
                    .filter(|v: &Vec<f64>| v.len() == c0.len())
                    .unwrap_or_else(|| vec![1.0; c0.len()]);
                Some(Self::Exponential {
                    domain: *domain.first()?,
                    range,
                    c0,
                    c1,
                    n,
                })
            }
            3 => {
                let sub_arr = dict
                    .get_deref(b"Functions", doc)
                    .and_then(Object::as_array)
                    .ok()?;
                let k = sub_arr.len();
                if k == 0 || k > 64 {
                    return None;
                }
                let mut functions = Vec::with_capacity(k);
                for f in sub_arr {
                    functions.push(Self::parse(doc, f, depth + 1)?);
                }
                let bounds: Vec<f64> = dict
                    .get_deref(b"Bounds", doc)
                    .and_then(Object::as_array)
                    .ok()?
                    .iter()
                    .filter_map(obj_f64)
                    .collect();
                let encode = parse_pairs(doc, dict, b"Encode")?;
                if bounds.len() + 1 != k || encode.len() < k {
                    return None;
                }
                Some(Self::Stitching {
                    domain: *domain.first()?,
                    range,
                    functions,
                    bounds,
                    encode,
                })
            }
            4 => {
                let s = stream?;
                let range = range?;
                if range.is_empty() {
                    return None;
                }
                let raw = s.decompressed_content_with_limit(MAX_PS_FUNC_BYTES).ok()?;
                let src = std::str::from_utf8(&raw).ok()?;
                let program = parse_ps_program(src)?;
                Some(Self::PostScript {
                    domain,
                    range,
                    program,
                })
            }
            _ => None,
        }
    }

    /// Return `true` when this function is a linear Type 2 (`N == 1.0`) ramp.
    pub(crate) fn is_linear_type2(&self) -> bool {
        matches!(self, Self::Exponential { n, .. } if (*n - 1.0).abs() < 1e-6)
    }

    /// Collect stitching boundaries mapped to `[0.0, 1.0]` for shading stop sampling.
    pub(crate) fn collect_stitching_bounds(&self, t0: f64, t1: f64, out: &mut Vec<f64>) {
        if let Self::Stitching { bounds, .. } = self {
            let span = t1 - t0;
            if span.abs() <= f64::EPSILON {
                return;
            }
            for &bv in bounds.iter().take(32) {
                let u = (bv - t0) / span;
                if (0.0..=1.0).contains(&u) {
                    out.push(u);
                }
            }
        }
    }

    /// Evaluate the function on input slice `inputs`.
    pub(crate) fn eval(&self, inputs: &[f64]) -> Option<Vec<f64>> {
        if inputs.iter().any(|x| !x.is_finite()) {
            return None;
        }
        match self {
            Self::Composite(funcs) => {
                let mut out = Vec::with_capacity(funcs.len());
                for f in funcs {
                    out.extend_from_slice(&f.eval(inputs)?);
                }
                Some(out)
            }
            Self::Sampled {
                domain,
                range,
                size,
                bps,
                encode,
                decode,
                data,
            } => eval_sampled(domain, range, size, *bps, encode, decode, data, inputs),
            Self::Exponential {
                domain,
                range,
                c0,
                c1,
                n,
            } => {
                let x = inputs
                    .first()?
                    .clamp(domain.0.min(domain.1), domain.0.max(domain.1));
                let t = x.clamp(0.0, 1.0).powf(*n);
                let out: Vec<f64> = c0
                    .iter()
                    .zip(c1.iter())
                    .map(|(&a, &b)| a + t * (b - a))
                    .collect();
                Some(clamp_range(out, range.as_deref()))
            }
            Self::Stitching {
                domain,
                range,
                functions,
                bounds,
                encode,
            } => {
                let x = inputs
                    .first()?
                    .clamp(domain.0.min(domain.1), domain.0.max(domain.1));
                let k = functions.len();
                let mut seg = k - 1;
                for (i, &b) in bounds.iter().enumerate() {
                    if x < b {
                        seg = i;
                        break;
                    }
                }
                let seg_lo = if seg == 0 { domain.0 } else { bounds[seg - 1] };
                let seg_hi = if seg + 1 == k { domain.1 } else { bounds[seg] };
                let (enc_lo, enc_hi) = encode[seg];
                let sub_x = if (seg_hi - seg_lo).abs() > f64::EPSILON {
                    enc_lo + ((x - seg_lo) / (seg_hi - seg_lo)) * (enc_hi - enc_lo)
                } else {
                    enc_lo
                };
                let out = functions[seg].eval(&[sub_x])?;
                Some(clamp_range(out, range.as_deref()))
            }
            Self::PostScript {
                domain,
                range,
                program,
            } => {
                if inputs.len() < domain.len() {
                    return None;
                }
                let mut stack = Vec::with_capacity(16);
                for (&x, &(d0, d1)) in inputs.iter().zip(domain.iter()) {
                    stack.push(PsVal::Num(x.clamp(d0.min(d1), d0.max(d1))));
                }
                let mut steps = 0usize;
                exec_ps_tokens(program, &mut stack, &mut steps)?;
                if stack.len() < range.len() {
                    return None;
                }
                let start = stack.len() - range.len();
                let mut out = Vec::with_capacity(range.len());
                for (i, val) in stack[start..].iter().enumerate() {
                    let n = val.as_num()?;
                    let (r0, r1) = range[i];
                    out.push(n.clamp(r0.min(r1), r0.max(r1)));
                }
                Some(out)
            }
        }
    }
}

fn clamp_range(mut vals: Vec<f64>, range: Option<&[(f64, f64)]>) -> Vec<f64> {
    if let Some(r) = range
        && r.len() == vals.len()
    {
        for (v, &(lo, hi)) in vals.iter_mut().zip(r.iter()) {
            *v = v.clamp(lo.min(hi), lo.max(hi));
        }
    }
    vals
}

#[allow(clippy::too_many_arguments)]
fn eval_sampled(
    domain: &[(f64, f64)],
    range: &[(f64, f64)],
    size: &[usize],
    bps: u8,
    encode: &[(f64, f64)],
    decode: &[(f64, f64)],
    data: &[u8],
    inputs: &[f64],
) -> Option<Vec<f64>> {
    let dims = size.len();
    if inputs.len() < dims {
        return None;
    }
    let channels = range.len();
    let bytes_per_sample = usize::from(bps / 8);
    let max_sample = if bps == 8 { 255.0 } else { 65_535.0 };

    let mut idx0 = [0usize; 4];
    let mut idx1 = [0usize; 4];
    let mut frac = [0.0f64; 4];
    for d in 0..dims {
        let (d0, d1) = domain[d];
        let x = inputs[d].clamp(d0.min(d1), d0.max(d1));
        let denom = if (d1 - d0).abs() > f64::EPSILON {
            d1 - d0
        } else {
            1.0
        };
        let (e0, e1) = encode[d];
        let e = (e0 + ((x - d0) / denom) * (e1 - e0)).clamp(0.0, (size[d] - 1) as f64);
        idx0[d] = (e.floor() as usize).min(size[d] - 1);
        idx1[d] = (e.ceil() as usize).min(size[d] - 1);
        frac[d] = e - idx0[d] as f64;
    }

    // Stride for dimension d in PDF sampled function layout (first dimension varies fastest)
    let mut strides = [1usize; 4];
    for d in 1..dims {
        strides[d] = strides[d - 1] * size[d - 1];
    }

    let corners = 1usize << dims;
    let mut out = vec![0.0f64; channels];
    for mask in 0..corners {
        let mut weight = 1.0f64;
        let mut flat_idx = 0usize;
        for d in 0..dims {
            if (mask & (1 << d)) != 0 {
                weight *= frac[d];
                flat_idx += idx1[d] * strides[d];
            } else {
                weight *= 1.0 - frac[d];
                flat_idx += idx0[d] * strides[d];
            }
        }
        if weight == 0.0 {
            continue;
        }
        for (ch, acc) in out.iter_mut().enumerate().take(channels) {
            let offset = (flat_idx * channels + ch) * bytes_per_sample;
            let raw_val = if bps == 8 {
                f64::from(*data.get(offset)?)
            } else {
                f64::from(u16::from_be_bytes([
                    *data.get(offset)?,
                    *data.get(offset + 1)?,
                ]))
            };
            let (dec0, dec1) = decode[ch];
            let val = dec0 + (raw_val / max_sample) * (dec1 - dec0);
            *acc += weight * val;
        }
    }
    Some(clamp_range(out, Some(range)))
}

// ---------------------------------------------------------------------------
// PostScript Calculator Function (Type 4) tokenizer & bounded VM
// ---------------------------------------------------------------------------

#[derive(Debug, Clone)]
pub(crate) enum PsToken {
    Num(f64),
    Bool(bool),
    Op(String),
    Proc(Vec<PsToken>),
}

#[derive(Debug, Clone, Copy)]
enum PsVal {
    Num(f64),
    Bool(bool),
}

impl PsVal {
    fn as_num(self) -> Option<f64> {
        match self {
            Self::Num(n) => Some(n),
            Self::Bool(_) => None,
        }
    }
    fn as_bool(self) -> Option<bool> {
        match self {
            Self::Bool(b) => Some(b),
            Self::Num(_) => None,
        }
    }
}

fn parse_ps_program(src: &str) -> Option<Vec<PsToken>> {
    let bytes = src.as_bytes();
    let mut pos = 0usize;
    skip_ps_ws(bytes, &mut pos);
    if bytes.get(pos) != Some(&b'{') {
        return None;
    }
    pos += 1;
    let tokens = parse_ps_proc(bytes, &mut pos, 0)?;
    Some(tokens)
}

fn parse_ps_proc(bytes: &[u8], pos: &mut usize, depth: usize) -> Option<Vec<PsToken>> {
    if depth > 8 {
        return None;
    }
    let mut out = Vec::new();
    while *pos < bytes.len() {
        skip_ps_ws(bytes, pos);
        if *pos >= bytes.len() {
            break;
        }
        match bytes[*pos] {
            b'}' => {
                *pos += 1;
                return Some(out);
            }
            b'{' => {
                *pos += 1;
                out.push(PsToken::Proc(parse_ps_proc(bytes, pos, depth + 1)?));
            }
            _ => {
                let start = *pos;
                while *pos < bytes.len()
                    && !bytes[*pos].is_ascii_whitespace()
                    && !matches!(bytes[*pos], b'{' | b'}' | b'%')
                {
                    *pos += 1;
                }
                let word = std::str::from_utf8(&bytes[start..*pos]).ok()?;
                if word == "true" {
                    out.push(PsToken::Bool(true));
                } else if word == "false" {
                    out.push(PsToken::Bool(false));
                } else if let Ok(n) = word.parse::<f64>()
                    && n.is_finite()
                {
                    out.push(PsToken::Num(n));
                } else {
                    out.push(PsToken::Op(word.to_owned()));
                }
            }
        }
        if out.len() > 2048 {
            return None;
        }
    }
    Some(out)
}

fn skip_ps_ws(bytes: &[u8], pos: &mut usize) {
    while *pos < bytes.len() {
        if bytes[*pos].is_ascii_whitespace() {
            *pos += 1;
        } else if bytes[*pos] == b'%' {
            while *pos < bytes.len() && bytes[*pos] != b'\n' && bytes[*pos] != b'\r' {
                *pos += 1;
            }
        } else {
            break;
        }
    }
}

fn exec_ps_tokens(tokens: &[PsToken], stack: &mut Vec<PsVal>, steps: &mut usize) -> Option<()> {
    let mut i = 0usize;
    while i < tokens.len() {
        *steps += 1;
        if *steps > MAX_PS_STEPS || stack.len() > MAX_PS_STACK {
            return None;
        }
        match &tokens[i] {
            PsToken::Num(n) => stack.push(PsVal::Num(*n)),
            PsToken::Bool(b) => stack.push(PsVal::Bool(*b)),
            PsToken::Proc(p1) => {
                // Procedures in Type 4 PS functions are only used with `if` or `ifelse`.
                if let Some(PsToken::Op(op)) = tokens.get(i + 1)
                    && op == "if"
                {
                    let cond = stack.pop()?.as_bool()?;
                    i += 2;
                    if cond {
                        exec_ps_tokens(p1, stack, steps)?;
                    }
                    continue;
                }
                if let (Some(PsToken::Proc(p2)), Some(PsToken::Op(op))) =
                    (tokens.get(i + 1), tokens.get(i + 2))
                    && op == "ifelse"
                {
                    let cond = stack.pop()?.as_bool()?;
                    i += 3;
                    if cond {
                        exec_ps_tokens(p1, stack, steps)?;
                    } else {
                        exec_ps_tokens(p2, stack, steps)?;
                    }
                    continue;
                }
                return None;
            }
            PsToken::Op(op) => exec_ps_op(op, stack)?,
        }
        i += 1;
    }
    Some(())
}

fn exec_ps_op(op: &str, stack: &mut Vec<PsVal>) -> Option<()> {
    match op {
        // Arithmetic
        "abs" => {
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(a.abs()));
        }
        "add" => {
            let b = stack.pop()?.as_num()?;
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(a + b));
        }
        "sub" => {
            let b = stack.pop()?.as_num()?;
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(a - b));
        }
        "mul" => {
            let b = stack.pop()?.as_num()?;
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(a * b));
        }
        "div" => {
            let b = stack.pop()?.as_num()?;
            let a = stack.pop()?.as_num()?;
            if b == 0.0 {
                return None;
            }
            stack.push(PsVal::Num(a / b));
        }
        "idiv" => {
            let b = stack.pop()?.as_num()? as i64;
            let a = stack.pop()?.as_num()? as i64;
            let q = a.checked_div(b)?;
            stack.push(PsVal::Num(q as f64));
        }
        "mod" => {
            let b = stack.pop()?.as_num()? as i64;
            let a = stack.pop()?.as_num()? as i64;
            let r = a.checked_rem(b)?;
            stack.push(PsVal::Num(r as f64));
        }
        "neg" => {
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(-a));
        }
        "ceiling" => {
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(a.ceil()));
        }
        "floor" => {
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(a.floor()));
        }
        "round" => {
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num((a + 0.5).floor()));
        }
        "truncate" | "cvi" => {
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(a.trunc()));
        }
        "cvr" => {
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(a));
        }
        "sqrt" => {
            let a = stack.pop()?.as_num()?;
            if a < 0.0 {
                return None;
            }
            stack.push(PsVal::Num(a.sqrt()));
        }
        "exp" => {
            let exp = stack.pop()?.as_num()?;
            let base = stack.pop()?.as_num()?;
            let v = base.powf(exp);
            if !v.is_finite() {
                return None;
            }
            stack.push(PsVal::Num(v));
        }
        "ln" => {
            let a = stack.pop()?.as_num()?;
            if a <= 0.0 {
                return None;
            }
            stack.push(PsVal::Num(a.ln()));
        }
        "log" => {
            let a = stack.pop()?.as_num()?;
            if a <= 0.0 {
                return None;
            }
            stack.push(PsVal::Num(a.log10()));
        }
        "sin" => {
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(a.to_radians().sin()));
        }
        "cos" => {
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Num(a.to_radians().cos()));
        }
        "atan" => {
            let den = stack.pop()?.as_num()?;
            let num = stack.pop()?.as_num()?;
            let deg = num.atan2(den).to_degrees().rem_euclid(360.0);
            stack.push(PsVal::Num(deg));
        }
        // Relational & Boolean
        "eq" => {
            let b = stack.pop()?;
            let a = stack.pop()?;
            let eq = match (a, b) {
                (PsVal::Num(x), PsVal::Num(y)) => (x - y).abs() <= f64::EPSILON,
                (PsVal::Bool(x), PsVal::Bool(y)) => x == y,
                _ => false,
            };
            stack.push(PsVal::Bool(eq));
        }
        "ne" => {
            let b = stack.pop()?;
            let a = stack.pop()?;
            let ne = match (a, b) {
                (PsVal::Num(x), PsVal::Num(y)) => (x - y).abs() > f64::EPSILON,
                (PsVal::Bool(x), PsVal::Bool(y)) => x != y,
                _ => true,
            };
            stack.push(PsVal::Bool(ne));
        }
        "gt" => {
            let b = stack.pop()?.as_num()?;
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Bool(a > b));
        }
        "ge" => {
            let b = stack.pop()?.as_num()?;
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Bool(a >= b));
        }
        "lt" => {
            let b = stack.pop()?.as_num()?;
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Bool(a < b));
        }
        "le" => {
            let b = stack.pop()?.as_num()?;
            let a = stack.pop()?.as_num()?;
            stack.push(PsVal::Bool(a <= b));
        }
        "and" => match (stack.pop()?, stack.pop()?) {
            (PsVal::Bool(b), PsVal::Bool(a)) => stack.push(PsVal::Bool(a && b)),
            (PsVal::Num(b), PsVal::Num(a)) => {
                stack.push(PsVal::Num(((a as i64) & (b as i64)) as f64))
            }
            _ => return None,
        },
        "or" => match (stack.pop()?, stack.pop()?) {
            (PsVal::Bool(b), PsVal::Bool(a)) => stack.push(PsVal::Bool(a || b)),
            (PsVal::Num(b), PsVal::Num(a)) => {
                stack.push(PsVal::Num(((a as i64) | (b as i64)) as f64))
            }
            _ => return None,
        },
        "xor" => match (stack.pop()?, stack.pop()?) {
            (PsVal::Bool(b), PsVal::Bool(a)) => stack.push(PsVal::Bool(a ^ b)),
            (PsVal::Num(b), PsVal::Num(a)) => {
                stack.push(PsVal::Num(((a as i64) ^ (b as i64)) as f64))
            }
            _ => return None,
        },
        "not" => match stack.pop()? {
            PsVal::Bool(a) => stack.push(PsVal::Bool(!a)),
            PsVal::Num(a) => stack.push(PsVal::Num((!(a as i64)) as f64)),
        },
        "bitshift" => {
            let shift = stack.pop()?.as_num()? as i32;
            let a = stack.pop()?.as_num()? as i64;
            let res = if shift >= 0 {
                a.wrapping_shl((shift as u32).min(63))
            } else {
                ((a as u64).wrapping_shr(shift.unsigned_abs().min(63))) as i64
            };
            stack.push(PsVal::Num(res as f64));
        }
        // Stack manipulation
        "pop" => {
            stack.pop()?;
        }
        "dup" => {
            let top = *stack.last()?;
            stack.push(top);
        }
        "exch" => {
            let b = stack.pop()?;
            let a = stack.pop()?;
            stack.push(b);
            stack.push(a);
        }
        "copy" => {
            let n = stack.pop()?.as_num()? as isize;
            if n < 0 || (n as usize) > stack.len() || stack.len() + (n as usize) > MAX_PS_STACK {
                return None;
            }
            let start = stack.len() - n as usize;
            let cloned: Vec<PsVal> = stack[start..].to_vec();
            stack.extend_from_slice(&cloned);
        }
        "index" => {
            let n = stack.pop()?.as_num()? as isize;
            if n < 0 || (n as usize) >= stack.len() {
                return None;
            }
            let idx = stack.len() - 1 - n as usize;
            let val = stack[idx];
            stack.push(val);
        }
        "roll" => {
            let j = stack.pop()?.as_num()? as isize;
            let n = stack.pop()?.as_num()? as isize;
            if n < 0 || (n as usize) > stack.len() {
                return None;
            }
            let n = n as usize;
            if n > 1 {
                let start = stack.len() - n;
                let shift = j.rem_euclid(n as isize) as usize;
                stack[start..].rotate_right(shift);
            }
        }
        _ => return None,
    }
    Some(())
}

// ---------------------------------------------------------------------------
// Dictionary helpers
// ---------------------------------------------------------------------------

fn obj_f64(o: &Object) -> Option<f64> {
    match o {
        Object::Integer(i) => Some(*i as f64),
        Object::Real(f) if f.is_finite() => Some(*f),
        _ => None,
    }
}

fn resolve_dict<'a>(doc: &'a Document, obj: &'a Object) -> Option<&'a Dictionary> {
    match obj {
        Object::Reference(id) => doc.get_dictionary(*id).ok(),
        Object::Dictionary(d) => Some(d),
        _ => None,
    }
}

fn resolve_stream<'a>(doc: &'a Document, obj: &'a Object) -> Option<&'a Stream> {
    match obj {
        Object::Reference(id) => doc.get_object(*id).and_then(Object::as_stream).ok(),
        Object::Stream(s) => Some(s),
        _ => None,
    }
}

fn parse_pairs(doc: &Document, dict: &Dictionary, key: &[u8]) -> Option<Vec<(f64, f64)>> {
    let arr = dict.get_deref(key, doc).and_then(Object::as_array).ok()?;
    let vals: Vec<f64> = arr.iter().filter_map(obj_f64).collect();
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

fn read_f64_3(doc: &Document, dict: &Dictionary, key: &[u8]) -> Option<[f64; 3]> {
    let arr = dict.get_deref(key, doc).and_then(Object::as_array).ok()?;
    Some([
        obj_f64(arr.first()?)?,
        obj_f64(arr.get(1)?)?,
        obj_f64(arr.get(2)?)?,
    ])
}

fn read_f64_4(doc: &Document, dict: &Dictionary, key: &[u8]) -> Option<[f64; 4]> {
    let arr = dict.get_deref(key, doc).and_then(Object::as_array).ok()?;
    Some([
        obj_f64(arr.first()?)?,
        obj_f64(arr.get(1)?)?,
        obj_f64(arr.get(2)?)?,
        obj_f64(arr.get(3)?)?,
    ])
}

fn read_f64_9(doc: &Document, dict: &Dictionary, key: &[u8]) -> Option<[f64; 9]> {
    let arr = dict.get_deref(key, doc).and_then(Object::as_array).ok()?;
    if arr.len() < 9 {
        return None;
    }
    Some([
        obj_f64(&arr[0])?,
        obj_f64(&arr[1])?,
        obj_f64(&arr[2])?,
        obj_f64(&arr[3])?,
        obj_f64(&arr[4])?,
        obj_f64(&arr[5])?,
        obj_f64(&arr[6])?,
        obj_f64(&arr[7])?,
        obj_f64(&arr[8])?,
    ])
}

#[cfg(test)]
mod tests {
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
    fn inverted_lab_range_and_ps_arithmetic_extremes_never_panic() {
        let mut doc = Document::with_version("1.7");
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

        // PostScript idiv/mod on i64::MIN / -1 and bitshift on i32::MIN must not panic
        let mut st = vec![PsVal::Num(-1e30), PsVal::Num(-1.0)];
        assert!(exec_ps_op("idiv", &mut st).is_none());
        let mut st = vec![PsVal::Num(-1e30), PsVal::Num(-1.0)];
        assert!(exec_ps_op("mod", &mut st).is_none());
        let mut st = vec![PsVal::Num(12345.0), PsVal::Num(-1e20)];
        assert!(exec_ps_op("bitshift", &mut st).is_some());

        let _ = &mut doc;
    }
}
