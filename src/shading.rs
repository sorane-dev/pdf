// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust offscreen rasterizer for PDF Shading Types 1, 4, 5, 6, and 7
//! (ISO 32000-1 §8.7.4.5):
//! - Type 1: Function-based shading (`Function(x, y)`)
//! - Type 4: Free-form Gouraud-shaded triangle mesh
//! - Type 5: Lattice-form Gouraud-shaded triangle mesh
//! - Type 6: Coons patch mesh (converted to bicubic tensor-product patches)
//! - Type 7: Tensor-product patch mesh
//!
//! Rasterizes into a bounded RGBA buffer that `render.rs` embeds as a Strict-CSP-safe
//! inline PNG `<image>` inside the SVG output.

use lopdf::{Dictionary, Document, Object};

use super::color::{PdfColorSpace, PdfFunction, resolve_color_space};
use crate::util::obj_f64;

const MAX_SHADING_STREAM_BYTES: usize = 4 * 1024 * 1024;
const MAX_SHADING_DIM: u32 = 256;
const MAX_TRIANGLES: usize = 16_384;
const MAX_PATCHES: usize = 512;
const PATCH_SUBDIV: usize = 8;
const MAX_SHADING_STOPS: usize = 64;

/// Sample normalized color stops `(u in [0, 1], sRGB)` along a 1D PDF shading function.
pub(crate) fn sample_shading_stops(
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

/// Rasterized RGBA shading patch in SVG viewport coordinates.
pub(crate) struct RasterShading {
    pub x: f64,
    pub y: f64,
    pub w: f64,
    pub h: f64,
    pub width_px: u32,
    pub height_px: u32,
    pub rgba: Vec<u8>,
}

type PatchGrid = [[(f64, f64); 4]; 4];
type BicubicPatch = (PatchGrid, [Vec<f64>; 4]);

#[derive(Clone)]
struct Vertex {
    x: f64,
    y: f64,
    comps: Vec<f64>,
}

/// Rasterize PDF Shading Types 1, 4, 5, 6, or 7 into a bounded RGBA image in SVG viewport space.
pub(crate) fn rasterize_mesh_or_function_shading(
    doc: &Document,
    resources: Option<&Dictionary>,
    shading_obj: &Object,
    pdf_to_svg: [f64; 6],
    view_w: f64,
    view_h: f64,
) -> Option<RasterShading> {
    let (dict, stream_opt) = match shading_obj {
        Object::Dictionary(d) => (d, None),
        Object::Stream(s) => (&s.dict, Some(s)),
        _ => return None,
    };
    let shading_type = dict
        .get_deref(b"ShadingType", doc)
        .and_then(Object::as_i64)
        .ok()?;
    let cs_obj = dict.get_deref(b"ColorSpace", doc).ok()?;
    let cs = resolve_color_space(doc, resources, cs_obj)?;
    let bg_rgb = dict
        .get_deref(b"Background", doc)
        .and_then(Object::as_array)
        .ok()
        .and_then(|arr| {
            let comps: Vec<f64> = arr.iter().filter_map(obj_f64).collect();
            cs.to_rgb(&comps)
        });

    match shading_type {
        1 => rasterize_type1(doc, dict, &cs, bg_rgb, pdf_to_svg, view_w, view_h),
        4..=7 => {
            let stream = stream_opt?;
            let data = stream
                .decompressed_content_with_limit(MAX_SHADING_STREAM_BYTES)
                .ok()?;
            rasterize_mesh_shading(
                doc,
                dict,
                shading_type,
                &data,
                &cs,
                bg_rgb,
                pdf_to_svg,
                view_w,
                view_h,
            )
        }
        _ => None,
    }
}

fn rasterize_type1(
    doc: &Document,
    dict: &Dictionary,
    cs: &PdfColorSpace,
    bg_rgb: Option<[u8; 3]>,
    pdf_to_svg: [f64; 6],
    view_w: f64,
    view_h: f64,
) -> Option<RasterShading> {
    let func_obj = dict.get_deref(b"Function", doc).ok()?;
    let func = PdfFunction::parse(doc, func_obj, 0)?;

    let domain = dict
        .get_deref(b"Domain", doc)
        .and_then(Object::as_array)
        .ok()
        .and_then(|a| {
            if a.len() >= 4 {
                Some([
                    obj_f64(&a[0])?,
                    obj_f64(&a[1])?,
                    obj_f64(&a[2])?,
                    obj_f64(&a[3])?,
                ])
            } else {
                None
            }
        })
        .unwrap_or([0.0, 1.0, 0.0, 1.0]);

    let mat = dict
        .get_deref(b"Matrix", doc)
        .and_then(Object::as_array)
        .ok()
        .and_then(|a| {
            if a.len() >= 6 {
                Some([
                    obj_f64(&a[0])?,
                    obj_f64(&a[1])?,
                    obj_f64(&a[2])?,
                    obj_f64(&a[3])?,
                    obj_f64(&a[4])?,
                    obj_f64(&a[5])?,
                ])
            } else {
                None
            }
        })
        .unwrap_or([1.0, 0.0, 0.0, 1.0, 0.0, 0.0]);

    let domain_to_svg = mul_mat(pdf_to_svg, mat);
    let inv = invert_mat(domain_to_svg)?;

    let (min_x, min_y, max_x, max_y) = compute_svg_bounds(
        doc,
        dict,
        pdf_to_svg,
        &[
            apply_mat(domain_to_svg, domain[0], domain[2]),
            apply_mat(domain_to_svg, domain[1], domain[2]),
            apply_mat(domain_to_svg, domain[1], domain[3]),
            apply_mat(domain_to_svg, domain[0], domain[3]),
        ],
        view_w,
        view_h,
    )?;

    let w_svg = max_x - min_x;
    let h_svg = max_y - min_y;
    let (width_px, height_px) = choose_raster_dims(w_svg, h_svg, 192);
    let mut rgba = vec![0u8; (width_px as usize) * (height_px as usize) * 4];

    for py in 0..height_px {
        let sy = min_y + (f64::from(py) + 0.5) * h_svg / f64::from(height_px);
        for px in 0..width_px {
            let sx = min_x + (f64::from(px) + 0.5) * w_svg / f64::from(width_px);
            let (u, v) = apply_mat(inv, sx, sy);
            let off = ((py * width_px + px) as usize) * 4;
            if u >= domain[0] && u <= domain[1] && v >= domain[2] && v <= domain[3] {
                if let Some(vals) = func.eval(&[u, v])
                    && let Some([r, g, b]) = cs.to_rgb(&vals)
                {
                    rgba[off] = r;
                    rgba[off + 1] = g;
                    rgba[off + 2] = b;
                    rgba[off + 3] = 255;
                }
            } else if let Some([r, g, b]) = bg_rgb {
                rgba[off] = r;
                rgba[off + 1] = g;
                rgba[off + 2] = b;
                rgba[off + 3] = 255;
            }
        }
    }

    Some(RasterShading {
        x: min_x,
        y: min_y,
        w: w_svg,
        h: h_svg,
        width_px,
        height_px,
        rgba,
    })
}

#[allow(clippy::too_many_arguments)]
fn rasterize_mesh_shading(
    doc: &Document,
    dict: &Dictionary,
    shading_type: i64,
    data: &[u8],
    cs: &PdfColorSpace,
    bg_rgb: Option<[u8; 3]>,
    pdf_to_svg: [f64; 6],
    view_w: f64,
    view_h: f64,
) -> Option<RasterShading> {
    let bpc_coord = dict
        .get_deref(b"BitsPerCoordinate", doc)
        .and_then(Object::as_i64)
        .ok()
        .filter(|&v| matches!(v, 1 | 2 | 4 | 8 | 12 | 16 | 24 | 32))? as usize;
    let bpc_comp = dict
        .get_deref(b"BitsPerComponent", doc)
        .and_then(Object::as_i64)
        .ok()
        .filter(|&v| matches!(v, 1 | 2 | 4 | 8 | 12 | 16))? as usize;
    let decode_arr = dict
        .get_deref(b"Decode", doc)
        .and_then(Object::as_array)
        .ok()?;
    let decode: Vec<f64> = decode_arr.iter().filter_map(obj_f64).collect();
    if decode.len() < 6 {
        return None;
    }

    let func = dict
        .get_deref(b"Function", doc)
        .ok()
        .and_then(|f| PdfFunction::parse(doc, f, 0));
    let n_comp = if func.is_some() {
        1usize
    } else {
        cs.num_components()
    };
    if n_comp == 0 || decode.len() < 4 + n_comp * 2 {
        return None;
    }

    let x_range = (decode[0], decode[1]);
    let y_range = (decode[2], decode[3]);
    let comp_ranges: Vec<(f64, f64)> = (0..n_comp)
        .map(|i| (decode[4 + i * 2], decode[5 + i * 2]))
        .collect();

    let mut br = BitReader::new(data);
    let mut triangles: Vec<[Vertex; 3]> = Vec::new();

    match shading_type {
        4 => {
            let bpf = dict
                .get_deref(b"BitsPerFlag", doc)
                .and_then(Object::as_i64)
                .ok()
                .filter(|&v| matches!(v, 2 | 4 | 8))? as usize;
            let mut prev: Vec<Vertex> = Vec::new();
            while triangles.len() < MAX_TRIANGLES {
                let Some(flag) = br.read_bits(bpf) else {
                    break;
                };
                match flag {
                    0 => {
                        let Some(v0) = read_vertex(
                            &mut br,
                            bpc_coord,
                            bpc_comp,
                            x_range,
                            y_range,
                            &comp_ranges,
                            pdf_to_svg,
                        ) else {
                            break;
                        };
                        let Some(v1) = read_vertex(
                            &mut br,
                            bpc_coord,
                            bpc_comp,
                            x_range,
                            y_range,
                            &comp_ranges,
                            pdf_to_svg,
                        ) else {
                            break;
                        };
                        let Some(v2) = read_vertex(
                            &mut br,
                            bpc_coord,
                            bpc_comp,
                            x_range,
                            y_range,
                            &comp_ranges,
                            pdf_to_svg,
                        ) else {
                            break;
                        };
                        triangles.push([v0.clone(), v1.clone(), v2.clone()]);
                        prev = vec![v0, v1, v2];
                    }
                    1 if prev.len() == 3 => {
                        let Some(vn) = read_vertex(
                            &mut br,
                            bpc_coord,
                            bpc_comp,
                            x_range,
                            y_range,
                            &comp_ranges,
                            pdf_to_svg,
                        ) else {
                            break;
                        };
                        let tri = [prev[1].clone(), prev[2].clone(), vn.clone()];
                        triangles.push(tri.clone());
                        prev = tri.to_vec();
                    }
                    2 if prev.len() == 3 => {
                        let Some(vn) = read_vertex(
                            &mut br,
                            bpc_coord,
                            bpc_comp,
                            x_range,
                            y_range,
                            &comp_ranges,
                            pdf_to_svg,
                        ) else {
                            break;
                        };
                        let tri = [prev[0].clone(), prev[2].clone(), vn.clone()];
                        triangles.push(tri.clone());
                        prev = tri.to_vec();
                    }
                    _ => break,
                }
            }
        }
        5 => {
            let vpr = dict
                .get_deref(b"VerticesPerRow", doc)
                .and_then(Object::as_i64)
                .ok()
                .filter(|v| (2..=4096).contains(v))? as usize;
            let mut rows: Vec<Vec<Vertex>> = Vec::new();
            while rows.len() * vpr < MAX_TRIANGLES {
                let mut row = Vec::with_capacity(vpr);
                for _ in 0..vpr {
                    let Some(v) = read_vertex(
                        &mut br,
                        bpc_coord,
                        bpc_comp,
                        x_range,
                        y_range,
                        &comp_ranges,
                        pdf_to_svg,
                    ) else {
                        break;
                    };
                    row.push(v);
                }
                if row.len() < vpr {
                    break;
                }
                rows.push(row);
            }
            for r in 0..rows.len().saturating_sub(1) {
                for c in 0..(vpr - 1) {
                    if triangles.len() + 2 > MAX_TRIANGLES {
                        break;
                    }
                    let v00 = rows[r][c].clone();
                    let v10 = rows[r][c + 1].clone();
                    let v01 = rows[r + 1][c].clone();
                    let v11 = rows[r + 1][c + 1].clone();
                    triangles.push([v00.clone(), v10.clone(), v11.clone()]);
                    triangles.push([v00, v11, v01]);
                }
            }
        }
        6 | 7 => {
            let is_tensor = shading_type == 7;
            let bpf = dict
                .get_deref(b"BitsPerFlag", doc)
                .and_then(Object::as_i64)
                .ok()
                .filter(|&v| matches!(v, 2 | 4 | 8))? as usize;
            let mut prev_patch: Option<BicubicPatch> = None;
            let mut patch_count = 0usize;
            while patch_count < MAX_PATCHES && triangles.len() < MAX_TRIANGLES {
                let Some(flag) = br.read_bits(bpf) else {
                    break;
                };
                let Some((grid, colors)) = read_bicubic_patch(
                    &mut br,
                    flag,
                    is_tensor,
                    prev_patch.as_ref(),
                    bpc_coord,
                    bpc_comp,
                    x_range,
                    y_range,
                    &comp_ranges,
                    pdf_to_svg,
                ) else {
                    break;
                };
                tessellate_tensor_patch(&grid, &colors, &mut triangles);
                prev_patch = Some((grid, colors));
                patch_count += 1;
            }
        }
        _ => return None,
    }

    if triangles.is_empty() {
        return None;
    }

    let pts: Vec<(f64, f64)> = triangles
        .iter()
        .flat_map(|t| t.iter().map(|v| (v.x, v.y)))
        .collect();
    let (min_x, min_y, max_x, max_y) =
        compute_svg_bounds(doc, dict, pdf_to_svg, &pts, view_w, view_h)?;

    let w_svg = max_x - min_x;
    let h_svg = max_y - min_y;
    let (width_px, height_px) = choose_raster_dims(w_svg, h_svg, MAX_SHADING_DIM);
    let mut rgba = vec![0u8; (width_px as usize) * (height_px as usize) * 4];
    if let Some([r, g, b]) = bg_rgb {
        for px in rgba.as_chunks_mut::<4>().0 {
            px[0] = r;
            px[1] = g;
            px[2] = b;
            px[3] = 255;
        }
    }

    let sx = f64::from(width_px) / w_svg;
    let sy = f64::from(height_px) / h_svg;
    let mut interp = vec![0.0f64; n_comp];

    for tri in &triangles {
        let p0x = (tri[0].x - min_x) * sx;
        let p0y = (tri[0].y - min_y) * sy;
        let p1x = (tri[1].x - min_x) * sx;
        let p1y = (tri[1].y - min_y) * sy;
        let p2x = (tri[2].x - min_x) * sx;
        let p2y = (tri[2].y - min_y) * sy;

        let area = edge_fn(p0x, p0y, p1x, p1y, p2x, p2y);
        if area.abs() < 1e-6 {
            continue;
        }
        let inv_area = 1.0 / area;

        let x0 = p0x.min(p1x).min(p2x).floor().max(0.0) as u32;
        let x1 = p0x.max(p1x).max(p2x).ceil().min(f64::from(width_px - 1)) as u32;
        let y0 = p0y.min(p1y).min(p2y).floor().max(0.0) as u32;
        let y1 = p0y.max(p1y).max(p2y).ceil().min(f64::from(height_px - 1)) as u32;

        for py in y0..=y1 {
            let cy = f64::from(py) + 0.5;
            for px in x0..=x1 {
                let cx = f64::from(px) + 0.5;
                let w0 = edge_fn(p1x, p1y, p2x, p2y, cx, cy) * inv_area;
                let w1 = edge_fn(p2x, p2y, p0x, p0y, cx, cy) * inv_area;
                let w2 = 1.0 - w0 - w1;
                if w0 >= -1e-4 && w1 >= -1e-4 && w2 >= -1e-4 {
                    for (c, out_c) in interp.iter_mut().enumerate().take(n_comp) {
                        *out_c = w0 * tri[0].comps[c] + w1 * tri[1].comps[c] + w2 * tri[2].comps[c];
                    }
                    let rgb = if let Some(ref f) = func {
                        f.eval(&interp[..1]).and_then(|v| cs.to_rgb(&v))
                    } else {
                        cs.to_rgb(&interp)
                    };
                    if let Some([r, g, b]) = rgb {
                        let off = ((py * width_px + px) as usize) * 4;
                        rgba[off] = r;
                        rgba[off + 1] = g;
                        rgba[off + 2] = b;
                        rgba[off + 3] = 255;
                    }
                }
            }
        }
    }

    Some(RasterShading {
        x: min_x,
        y: min_y,
        w: w_svg,
        h: h_svg,
        width_px,
        height_px,
        rgba,
    })
}

#[allow(clippy::too_many_arguments)]
fn read_bicubic_patch(
    br: &mut BitReader<'_>,
    flag: u64,
    is_tensor: bool,
    prev: Option<&BicubicPatch>,
    bpc_coord: usize,
    bpc_comp: usize,
    x_range: (f64, f64),
    y_range: (f64, f64),
    comp_ranges: &[(f64, f64)],
    pdf_to_svg: [f64; 6],
) -> Option<BicubicPatch> {
    let read_pt = |br: &mut BitReader<'_>| -> Option<(f64, f64)> {
        let rx = br.read_bits(bpc_coord)?;
        let ry = br.read_bits(bpc_coord)?;
        let denom = ((1u64 << bpc_coord) - 1) as f64;
        let x = x_range.0 + (rx as f64 / denom) * (x_range.1 - x_range.0);
        let y = y_range.0 + (ry as f64 / denom) * (y_range.1 - y_range.0);
        Some(apply_mat(pdf_to_svg, x, y))
    };
    let read_col = |br: &mut BitReader<'_>| -> Option<Vec<f64>> {
        let denom = ((1u64 << bpc_comp) - 1) as f64;
        let mut out = Vec::with_capacity(comp_ranges.len());
        for &(lo, hi) in comp_ranges {
            let rv = br.read_bits(bpc_comp)?;
            out.push(lo + (rv as f64 / denom) * (hi - lo));
        }
        Some(out)
    };

    let mut boundary = [(0.0, 0.0); 12];
    let mut colors: [Vec<f64>; 4] = [Vec::new(), Vec::new(), Vec::new(), Vec::new()];

    match flag {
        0 => {
            for pt in &mut boundary {
                *pt = read_pt(br)?;
            }
            let interior = if is_tensor {
                Some([read_pt(br)?, read_pt(br)?, read_pt(br)?, read_pt(br)?])
            } else {
                None
            };
            for c in &mut colors {
                *c = read_col(br)?;
            }
            Some((build_tensor_grid(&boundary, interior), colors))
        }
        1..=3 => {
            let (pg, pc) = prev?;
            // Share edge from previous patch per ISO 32000-1 Table 81 / 82
            let (shared_pts, c0, c1) = match flag {
                1 => (
                    [pg[0][3], pg[1][3], pg[2][3], pg[3][3]],
                    pc[1].clone(),
                    pc[2].clone(),
                ),
                2 => (
                    [pg[3][3], pg[3][2], pg[3][1], pg[3][0]],
                    pc[2].clone(),
                    pc[3].clone(),
                ),
                _ => (
                    [pg[3][0], pg[2][0], pg[1][0], pg[0][0]],
                    pc[3].clone(),
                    pc[0].clone(),
                ),
            };
            boundary[0..4].copy_from_slice(&shared_pts);
            for pt in &mut boundary[4..12] {
                *pt = read_pt(br)?;
            }
            let interior = if is_tensor {
                Some([read_pt(br)?, read_pt(br)?, read_pt(br)?, read_pt(br)?])
            } else {
                None
            };
            colors[0] = c0;
            colors[1] = c1;
            colors[2] = read_col(br)?;
            colors[3] = read_col(br)?;
            Some((build_tensor_grid(&boundary, interior), colors))
        }
        _ => None,
    }
}

/// Map the 12 boundary points (+ 4 optional interior points for Type 7) into a 4×4 bicubic
/// control-point grid `P[u_idx][v_idx]` (computing Coons interior points when `interior` is `None`).
fn build_tensor_grid(
    b: &[(f64, f64); 12],
    interior: Option<[(f64, f64); 4]>,
) -> [[(f64, f64); 4]; 4] {
    let mut g = [[(0.0, 0.0); 4]; 4];
    // ISO 32000-1 Figure 23 / 24 boundary mapping:
    // Bottom-left=b[0], left edge up to top-left=b[3], top edge to top-right=b[6],
    // right edge down to bottom-right=b[9], bottom edge back to b[0] via b[10], b[11].
    g[0][0] = b[0];
    g[0][1] = b[1];
    g[0][2] = b[2];
    g[0][3] = b[3];
    g[1][3] = b[4];
    g[2][3] = b[5];
    g[3][3] = b[6];
    g[3][2] = b[7];
    g[3][1] = b[8];
    g[3][0] = b[9];
    g[2][0] = b[10];
    g[1][0] = b[11];

    if let Some(inp) = interior {
        g[1][1] = inp[0];
        g[1][2] = inp[1];
        g[2][2] = inp[2];
        g[2][1] = inp[3];
    } else {
        // Coons interior control points (ISO 32000-1 §8.7.4.5.8)
        let coons = |i: usize, j: usize| -> (f64, f64) {
            let u = i as f64 / 3.0;
            let v = j as f64 / 3.0;
            let lx = (1.0 - u) * g[0][j].0 + u * g[3][j].0;
            let ly = (1.0 - u) * g[0][j].1 + u * g[3][j].1;
            let rx = (1.0 - v) * g[i][0].0 + v * g[i][3].0;
            let ry = (1.0 - v) * g[i][0].1 + v * g[i][3].1;
            let bx = (1.0 - u) * ((1.0 - v) * g[0][0].0 + v * g[0][3].0)
                + u * ((1.0 - v) * g[3][0].0 + v * g[3][3].0);
            let by = (1.0 - u) * ((1.0 - v) * g[0][0].1 + v * g[0][3].1)
                + u * ((1.0 - v) * g[3][0].1 + v * g[3][3].1);
            (lx + rx - bx, ly + ry - by)
        };
        let (p11, p12, p21, p22) = (coons(1, 1), coons(1, 2), coons(2, 1), coons(2, 2));
        g[1][1] = p11;
        g[1][2] = p12;
        g[2][1] = p21;
        g[2][2] = p22;
    }
    g
}

fn tessellate_tensor_patch(
    grid: &[[(f64, f64); 4]; 4],
    colors: &[Vec<f64>; 4],
    out: &mut Vec<[Vertex; 3]>,
) {
    let n = PATCH_SUBDIV;
    let mut verts: Vec<Vec<Vertex>> = Vec::with_capacity(n + 1);
    for iu in 0..=n {
        let u = iu as f64 / n as f64;
        let bu = bernstein3(u);
        let mut row = Vec::with_capacity(n + 1);
        for iv in 0..=n {
            let v = iv as f64 / n as f64;
            let bv = bernstein3(v);
            let mut sx = 0.0;
            let mut sy = 0.0;
            for i in 0..4 {
                for j in 0..4 {
                    let w = bu[i] * bv[j];
                    sx += w * grid[i][j].0;
                    sy += w * grid[i][j].1;
                }
            }
            // Corner colors: c0=(0,0), c1=(0,1), c2=(1,1), c3=(1,0)
            let [c0, c1, c2, c3] = colors;
            let comps: Vec<f64> = c0
                .iter()
                .zip(c1.iter())
                .zip(c2.iter())
                .zip(c3.iter())
                .map(|(((&v0, &v1), &v2), &v3)| {
                    (1.0 - u) * ((1.0 - v) * v0 + v * v1) + u * ((1.0 - v) * v3 + v * v2)
                })
                .collect();
            row.push(Vertex {
                x: sx,
                y: sy,
                comps,
            });
        }
        verts.push(row);
    }

    for iu in 0..n {
        for iv in 0..n {
            if out.len() + 2 > MAX_TRIANGLES {
                return;
            }
            let v00 = verts[iu][iv].clone();
            let v10 = verts[iu + 1][iv].clone();
            let v01 = verts[iu][iv + 1].clone();
            let v11 = verts[iu + 1][iv + 1].clone();
            out.push([v00.clone(), v10.clone(), v11.clone()]);
            out.push([v00, v11, v01]);
        }
    }
}

fn bernstein3(t: f64) -> [f64; 4] {
    let mt = 1.0 - t;
    [mt * mt * mt, 3.0 * mt * mt * t, 3.0 * mt * t * t, t * t * t]
}

fn read_vertex(
    br: &mut BitReader<'_>,
    bpc_coord: usize,
    bpc_comp: usize,
    x_range: (f64, f64),
    y_range: (f64, f64),
    comp_ranges: &[(f64, f64)],
    pdf_to_svg: [f64; 6],
) -> Option<Vertex> {
    let rx = br.read_bits(bpc_coord)?;
    let ry = br.read_bits(bpc_coord)?;
    let coord_denom = ((1u64 << bpc_coord) - 1) as f64;
    let x = x_range.0 + (rx as f64 / coord_denom) * (x_range.1 - x_range.0);
    let y = y_range.0 + (ry as f64 / coord_denom) * (y_range.1 - y_range.0);
    let (sx, sy) = apply_mat(pdf_to_svg, x, y);

    let comp_denom = ((1u64 << bpc_comp) - 1) as f64;
    let mut comps = Vec::with_capacity(comp_ranges.len());
    for &(lo, hi) in comp_ranges {
        let rv = br.read_bits(bpc_comp)?;
        comps.push(lo + (rv as f64 / comp_denom) * (hi - lo));
    }
    Some(Vertex {
        x: sx,
        y: sy,
        comps,
    })
}

fn compute_svg_bounds(
    doc: &Document,
    dict: &Dictionary,
    pdf_to_svg: [f64; 6],
    fallback_pts: &[(f64, f64)],
    view_w: f64,
    view_h: f64,
) -> Option<(f64, f64, f64, f64)> {
    let (mut min_x, mut min_y, mut max_x, mut max_y) = if let Ok(bbox) =
        dict.get_deref(b"BBox", doc).and_then(Object::as_array)
        && bbox.len() >= 4
        && let (Some(bx0), Some(by0), Some(bx1), Some(by1)) = (
            obj_f64(&bbox[0]),
            obj_f64(&bbox[1]),
            obj_f64(&bbox[2]),
            obj_f64(&bbox[3]),
        ) {
        let corners = [
            apply_mat(pdf_to_svg, bx0, by0),
            apply_mat(pdf_to_svg, bx1, by0),
            apply_mat(pdf_to_svg, bx1, by1),
            apply_mat(pdf_to_svg, bx0, by1),
        ];
        (
            corners.iter().map(|c| c.0).fold(f64::INFINITY, f64::min),
            corners.iter().map(|c| c.1).fold(f64::INFINITY, f64::min),
            corners
                .iter()
                .map(|c| c.0)
                .fold(f64::NEG_INFINITY, f64::max),
            corners
                .iter()
                .map(|c| c.1)
                .fold(f64::NEG_INFINITY, f64::max),
        )
    } else {
        (
            fallback_pts
                .iter()
                .map(|p| p.0)
                .fold(f64::INFINITY, f64::min),
            fallback_pts
                .iter()
                .map(|p| p.1)
                .fold(f64::INFINITY, f64::min),
            fallback_pts
                .iter()
                .map(|p| p.0)
                .fold(f64::NEG_INFINITY, f64::max),
            fallback_pts
                .iter()
                .map(|p| p.1)
                .fold(f64::NEG_INFINITY, f64::max),
        )
    };
    min_x = min_x.clamp(0.0, view_w);
    min_y = min_y.clamp(0.0, view_h);
    max_x = max_x.clamp(0.0, view_w);
    max_y = max_y.clamp(0.0, view_h);
    if max_x - min_x < 0.5 || max_y - min_y < 0.5 {
        return None;
    }
    Some((min_x, min_y, max_x, max_y))
}

fn choose_raster_dims(w_svg: f64, h_svg: f64, max_dim: u32) -> (u32, u32) {
    let max_f = f64::from(max_dim);
    let scale = (max_f / w_svg.max(h_svg)).clamp(0.1, 2.0);
    let wp = (w_svg * scale).round().clamp(2.0, max_f) as u32;
    let hp = (h_svg * scale).round().clamp(2.0, max_f) as u32;
    (wp, hp)
}

fn edge_fn(ax: f64, ay: f64, bx: f64, by: f64, px: f64, py: f64) -> f64 {
    (px - ax) * (by - ay) - (py - ay) * (bx - ax)
}

fn apply_mat(m: [f64; 6], x: f64, y: f64) -> (f64, f64) {
    (m[0] * x + m[2] * y + m[4], m[1] * x + m[3] * y + m[5])
}

fn mul_mat(a: [f64; 6], b: [f64; 6]) -> [f64; 6] {
    [
        a[0] * b[0] + a[2] * b[1],
        a[1] * b[0] + a[3] * b[1],
        a[0] * b[2] + a[2] * b[3],
        a[1] * b[2] + a[3] * b[3],
        a[0] * b[4] + a[2] * b[5] + a[4],
        a[1] * b[4] + a[3] * b[5] + a[5],
    ]
}

fn invert_mat(m: [f64; 6]) -> Option<[f64; 6]> {
    let det = m[0] * m[3] - m[1] * m[2];
    if det.abs() < 1e-12 {
        return None;
    }
    let inv_det = 1.0 / det;
    Some([
        m[3] * inv_det,
        -m[1] * inv_det,
        -m[2] * inv_det,
        m[0] * inv_det,
        (m[2] * m[5] - m[3] * m[4]) * inv_det,
        (m[1] * m[4] - m[0] * m[5]) * inv_det,
    ])
}

struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    fn read_bits(&mut self, count: usize) -> Option<u64> {
        if count == 0 || count > 32 {
            return None;
        }
        let total_bits = self.data.len().checked_mul(8)?;
        if self.bit_pos.checked_add(count)? > total_bits {
            return None;
        }
        let mut val = 0u64;
        for _ in 0..count {
            let byte = self.data[self.bit_pos >> 3];
            let bit = (byte >> (7 - (self.bit_pos & 7))) & 1;
            val = (val << 1) | u64::from(bit);
            self.bit_pos += 1;
        }
        Some(val)
    }
}
