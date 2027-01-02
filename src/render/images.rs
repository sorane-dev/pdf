// SPDX-License-Identifier: MIT OR Apache-2.0

use super::*;

// ---------------------------------------------------------------------------
// Inline Image abbreviation normalization (ISO 32000-1 Tables 93 & 94)
// ---------------------------------------------------------------------------

pub(super) fn expand_inline_name(name: &[u8]) -> Vec<u8> {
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

pub(super) fn expand_inline_value(obj: &Object) -> Object {
    match obj {
        Object::Name(n) => Object::Name(expand_inline_name(n)),
        Object::Array(arr) => Object::Array(arr.iter().map(expand_inline_value).collect()),
        other => other.clone(),
    }
}

pub(super) fn normalize_inline_image_stream(stream: &Stream) -> Stream {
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

pub(super) enum ImageRender {
    SolidRgb([u8; 3]),
    DataUri(String),
}

/// Unwrap any filters that precede a terminal filter (such as `DCTDecode` or `CCITTFaxDecode`),
/// e.g. `[/ASCII85Decode /DCTDecode]` or `[/FlateDecode /CCITTFaxDecode]`.
pub(super) fn decode_stream_before_terminal_filter(
    stream: &Stream,
    filters: &[&[u8]],
) -> Option<Vec<u8>> {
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

pub(super) fn is_decode_inverted(doc: &Document, stream: &Stream) -> bool {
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

pub(super) fn parse_decode_ranges(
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
pub(super) fn encode_image_smask_png(doc: &Document, stream: &Stream) -> Option<String> {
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
    Some(encode_png_data_uri(
        out_w,
        out_h,
        8,
        0,
        out_w as usize,
        &out_pixels,
    ))
}

/// Decode a grayscale `/SMask` or 1-bit `/Mask` stream into 8-bit alpha values (`width * height`).
pub(super) fn decode_grayscale_mask_samples(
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
pub(super) fn resample_alpha(
    src: &[u8],
    src_w: u32,
    src_h: u32,
    dst_w: u32,
    dst_h: u32,
) -> Vec<u8> {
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
pub(super) fn resolve_smask_matte(doc: &Document, stream: &Stream) -> Option<Vec<f64>> {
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
pub(super) fn resolve_image_alpha_plane(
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
pub(super) fn resolve_color_key_mask(doc: &Document, stream: &Stream) -> Option<Vec<(u16, u16)>> {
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

pub(super) fn encode_rgb_or_rgba_image(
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
        return ImageRender::DataUri(encode_png_data_uri(
            out_w,
            out_h,
            8,
            6,
            out_w as usize * 4,
            &out_pixels,
        ));
    }
    if let Some(first) = rgb.as_chunks::<3>().0.first().copied()
        && rgb.as_chunks::<3>().0.iter().all(|&p| p == first)
    {
        return ImageRender::SolidRgb(first);
    }
    let (out_w, out_h, out_pixels) = downsample_if_large(width, height, 3, rgb, false);
    ImageRender::DataUri(encode_png_data_uri(
        out_w,
        out_h,
        8,
        2,
        out_w as usize * 3,
        &out_pixels,
    ))
}

pub(super) fn raster_stream_to_image(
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
            return Some(ImageRender::DataUri(encode_png_data_uri(
                out_w,
                out_h,
                8,
                6,
                out_w as usize * 4,
                &rgba,
            )));
        }
        if packed.len() < row_bytes * rows {
            packed.resize(row_bytes * rows, 0xFF);
        }
        let uri = if columns > MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE as usize
            || rows > MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE as usize
        {
            let (out_w, out_h, gray) =
                downsample_1bit_gray(columns as u32, rows as u32, &packed[..row_bytes * rows]);
            encode_png_data_uri(out_w, out_h, 8, 0, out_w as usize, &gray)
        } else {
            encode_png_data_uri(
                columns as u32,
                rows as u32,
                1,
                0,
                row_bytes,
                &packed[..row_bytes * rows],
            )
        };
        return Some(ImageRender::DataUri(uri));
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
        return Some(ImageRender::DataUri(encode_png_data_uri(
            out_w,
            out_h,
            8,
            6,
            out_w as usize * 4,
            &rgba,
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
        let uri = if width > MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE
            || height > MAX_IMAGE_DIM_BEFORE_DOWNSAMPLE
        {
            let (out_w, out_h, gray) = downsample_1bit_gray(width, height, &packed);
            encode_png_data_uri(out_w, out_h, 8, 0, out_w as usize, &gray)
        } else {
            encode_png_data_uri(width, height, 1, 0, row_bytes, &packed)
        };
        return Some(ImageRender::DataUri(uri));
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
                return Some(ImageRender::DataUri(encode_png_data_uri(
                    out_w,
                    out_h,
                    8,
                    0,
                    out_w as usize,
                    &out_pixels,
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
                return Some(ImageRender::DataUri(encode_png_data_uri(
                    out_w,
                    out_h,
                    8,
                    2,
                    out_w as usize * 3,
                    &out_pixels,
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
pub(super) fn decode_jpx_to_image(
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
pub(super) fn decode_jbig2_bitmap(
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
pub(super) fn decode_jbig2_to_image(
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
        return Some(ImageRender::DataUri(encode_png_data_uri(
            out_w,
            out_h,
            8,
            6,
            out_w as usize * 4,
            &rgba,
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
    Some(ImageRender::DataUri(encode_png_data_uri(
        out_w,
        out_h,
        8,
        0,
        out_w as usize,
        &out_pixels,
    )))
}

pub(super) fn decode_indexed_raster(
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

pub(super) fn extract_decode_parms<'a>(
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

pub(super) fn expand_1bit_mask_to_rgba_downsampled(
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

pub(super) fn downsample_1bit_gray(width: u32, height: u32, packed: &[u8]) -> (u32, u32, Vec<u8>) {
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
pub(super) fn downsample_if_large(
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

pub(super) fn encode_png_data_uri(
    width: u32,
    height: u32,
    bit_depth: u8,
    color_type: u8,
    row_bytes: usize,
    pixels: &[u8],
) -> String {
    let png = encode_minimal_png(width, height, bit_depth, color_type, row_bytes, pixels);
    format!("data:image/png;base64,{}", base64_encode(&png))
}

pub(super) fn encode_minimal_png(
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

pub(super) fn write_png_chunk(out: &mut Vec<u8>, chunk_type: &[u8; 4], data: &[u8]) {
    out.extend_from_slice(&(data.len() as u32).to_be_bytes());
    out.extend_from_slice(chunk_type);
    out.extend_from_slice(data);
    let crc = crc32_ieee(chunk_type, data);
    out.extend_from_slice(&crc.to_be_bytes());
}

const CRC32_IEEE_TABLE: [u32; 256] = {
    let mut table = [0u32; 256];
    let mut i = 0usize;
    while i < 256 {
        let mut crc = i as u32;
        let mut bit = 0;
        while bit < 8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            bit += 1;
        }
        table[i] = crc;
        i += 1;
    }
    table
};

pub(super) fn crc32_ieee(prefix: &[u8], data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in prefix.iter().chain(data.iter()) {
        let idx = ((crc ^ u32::from(b)) & 0xFF) as usize;
        crc = (crc >> 8) ^ CRC32_IEEE_TABLE[idx];
    }
    !crc
}

pub(super) fn zlib_compress(data: &[u8]) -> Vec<u8> {
    miniz_oxide::deflate::compress_to_vec_zlib(data, 6)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn crc32_ieee_matches_standard_vector_and_splits() {
        assert_eq!(crc32_ieee(b"", b"123456789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b"1234", b"56789"), 0xCBF4_3926);
        assert_eq!(crc32_ieee(b"IEND", b""), 0xAE42_6082);
    }

    #[test]
    fn encode_png_data_uri_produces_valid_prefixed_base64() {
        let uri = encode_png_data_uri(1, 1, 8, 2, 3, &[255, 0, 128]);
        assert!(uri.starts_with("data:image/png;base64,"));
    }
}
