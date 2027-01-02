// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust, zero-dependency TrueType (`/FontFile2`, `CIDFontType2`) and OpenType
//! (`/FontFile3 /OpenType`) outline parser and SVG path generator.
//!
//! Converts embedded TrueType `glyf` simple and composite glyph outlines directly
//! into SVG `<path d="...">` strings normalized to 1000-unit em space (Y-up),
//! matching [`crate::cff::CffFont`] so PDF/A-1/2/3/4 documents with embedded
//! TrueType or OpenType fonts render faithfully without system font substitution.

use std::fmt::Write as _;

use crate::util::{Mat, read_i16_be, read_u16_be, read_u32_be};

const MAX_GLYPH_POINTS: usize = 8192;
const MAX_COMPOSITE_DEPTH: usize = 8;
const MAX_COMPOSITE_COMPONENTS: usize = 64;
const MAX_TABLES: usize = 128;

/// Rendered TrueType glyph outline in 1000-unit em space (Y-up).
#[derive(Debug, Clone)]
pub(crate) struct TtfGlyph {
    /// SVG path `d` attribute (empty for whitespace/blank glyphs).
    pub path_d: String,
    /// Horizontal advance width normalized to 1000-unit em space.
    pub width: Option<f64>,
}

/// Extract the raw `CFF ` table slice from an OpenType (`OTTO`) font container, if present.
pub(crate) fn extract_opentype_cff(data: &[u8]) -> Option<&[u8]> {
    let tables = parse_sfnt_tables(data)?;
    find_table(data, &tables, b"CFF ")
}

/// Extracted OpenType `CFF2` table slice with `head` `unitsPerEm` and `hmtx` advance widths
/// (normalized to 1000-unit em space).
pub(crate) struct OpenTypeCff2<'a> {
    pub cff2: &'a [u8],
    pub units_per_em: u16,
    pub hmtx_widths: Vec<f64>,
}

/// Extract an OpenType `CFF2` table (OpenType 1.8+ / Variable Fonts) along with `head`
/// `unitsPerEm` and `hmtx` advance widths, if present.
pub(crate) fn extract_opentype_cff2(data: &[u8]) -> Option<OpenTypeCff2<'_>> {
    let tables = parse_sfnt_tables(data)?;
    let cff2 = find_table(data, &tables, b"CFF2")?;
    let units_per_em = find_table(data, &tables, b"head")
        .filter(|h| h.len() >= 20)
        .map(|h| u16::from_be_bytes([h[18], h[19]]))
        .filter(|&u| u > 0)
        .unwrap_or(1000);
    let mut hmtx_widths = Vec::new();
    if let (Some(hhea), Some(hmtx)) = (
        find_table(data, &tables, b"hhea").filter(|h| h.len() >= 36),
        find_table(data, &tables, b"hmtx"),
    ) {
        let num_hmetrics = usize::from(u16::from_be_bytes([hhea[34], hhea[35]]));
        let scale = 1000.0 / f64::from(units_per_em);
        hmtx_widths.reserve(num_hmetrics.min(65_536));
        for idx in 0..num_hmetrics.min(65_536) {
            let off = idx * 4;
            let Some(bytes) = hmtx.get(off..off + 2) else {
                break;
            };
            let adv = u16::from_be_bytes([bytes[0], bytes[1]]);
            hmtx_widths.push(f64::from(adv) * scale);
        }
    }
    Some(OpenTypeCff2 {
        cff2,
        units_per_em,
        hmtx_widths,
    })
}

/// Parsed TrueType (`glyf`/`loca`) font capable of mapping character codes or GIDs to SVG paths.
#[derive(Debug)]
pub(crate) struct TtfFont<'a> {
    units_per_em: f64,
    index_to_loc_format: i16,
    num_glyphs: usize,
    num_hmetrics: usize,
    loca: &'a [u8],
    glyf: &'a [u8],
    hmtx: &'a [u8],
    /// Pre-resolved `cmap` subtables ordered by Unicode preference `(3,10), (0,4), (3,1), (0,3), (0,1), (1,0)`.
    unicode_cmaps: Vec<&'a [u8]>,
    /// Pre-resolved `cmap` subtables for single-byte fallback `(symbol_f000_prefix, subtable)`.
    simple_cmaps: Vec<(bool, &'a [u8])>,
}

impl<'a> TtfFont<'a> {
    /// Parse a TrueType SFNT binary (`0x00010000` or `true`). Returns `None` for CFF-only OpenType
    /// or malformed inputs.
    pub(crate) fn parse(data: &'a [u8]) -> Option<Self> {
        let tables = parse_sfnt_tables(data)?;
        let head = find_table(data, &tables, b"head")?;
        let maxp = find_table(data, &tables, b"maxp")?;
        let loca = find_table(data, &tables, b"loca")?;
        let glyf = find_table(data, &tables, b"glyf")?;
        let hhea = find_table(data, &tables, b"hhea")?;
        let hmtx = find_table(data, &tables, b"hmtx")?;
        let cmap = find_table(data, &tables, b"cmap");

        if head.len() < 54 || maxp.len() < 6 || hhea.len() < 36 {
            return None;
        }
        let units_per_em = u16::from_be_bytes([head[18], head[19]]);
        if units_per_em == 0 {
            return None;
        }
        let index_to_loc_format = i16::from_be_bytes([head[50], head[51]]);
        if index_to_loc_format != 0 && index_to_loc_format != 1 {
            return None;
        }
        let num_glyphs = usize::from(u16::from_be_bytes([maxp[4], maxp[5]]));
        if num_glyphs == 0 {
            return None;
        }
        let num_hmetrics = usize::from(u16::from_be_bytes([hhea[34], hhea[35]]));

        let mut unicode_cmaps = Vec::new();
        let mut simple_cmaps = Vec::new();
        if let Some(cmap) = cmap {
            for &(pid, eid) in &[(3, 10), (0, 4), (3, 1), (0, 3), (0, 1), (1, 0)] {
                collect_cmap_subtables(cmap, pid, eid, &mut unicode_cmaps);
            }
            let mut sym = Vec::new();
            collect_cmap_subtables(cmap, 3, 0, &mut sym);
            for &sub in &sym {
                simple_cmaps.push((true, sub));
            }
            for &sub in &sym {
                simple_cmaps.push((false, sub));
            }
            for &(pid, eid) in &[(1, 0), (3, 1)] {
                let mut subs = Vec::new();
                collect_cmap_subtables(cmap, pid, eid, &mut subs);
                for sub in subs {
                    simple_cmaps.push((false, sub));
                }
            }
        }

        Some(Self {
            units_per_em: f64::from(units_per_em),
            index_to_loc_format,
            num_glyphs,
            num_hmetrics,
            loca,
            glyf,
            hmtx,
            unicode_cmaps,
            simple_cmaps,
        })
    }

    /// Map a Unicode scalar value to a GID via the embedded `cmap` table (Format 12 / Format 4 / Format 6 / Format 0).
    pub(crate) fn lookup_unicode_gid(&self, ch: char) -> Option<usize> {
        let cp = ch as u32;
        for &sub in &self.unicode_cmaps {
            if let Some(gid) = lookup_cmap_subtable(sub, cp) {
                return (gid < self.num_glyphs).then_some(gid);
            }
        }
        None
    }

    /// Map a single-byte PDF character code (e.g. from a Symbol TrueType font `(3, 0)` or Mac `(1, 0)`)
    /// to a GID.
    pub(crate) fn lookup_simple_code_gid(&self, byte: u8) -> Option<usize> {
        let code = u32::from(byte);
        for &(symbol_prefix, sub) in &self.simple_cmaps {
            let cp = if symbol_prefix { 0xF000 | code } else { code };
            if let Some(gid) = lookup_cmap_subtable(sub, cp) {
                return (gid < self.num_glyphs).then_some(gid);
            }
        }
        None
    }

    /// Horizontal advance width in 1000-unit em space for `gid`.
    pub(crate) fn advance_width_1000(&self, gid: usize) -> Option<f64> {
        if self.num_hmetrics == 0 || gid >= self.num_glyphs {
            return None;
        }
        let idx = gid.min(self.num_hmetrics - 1);
        let off = idx.checked_mul(4)?;
        let raw = u16::from_be_bytes([*self.hmtx.get(off)?, *self.hmtx.get(off + 1)?]);
        Some(f64::from(raw) * 1000.0 / self.units_per_em)
    }

    /// Render glyph `gid` into an SVG path string in 1000-unit em space (Y-up).
    pub(crate) fn render_gid(&self, gid: usize) -> Option<TtfGlyph> {
        if gid >= self.num_glyphs {
            return None;
        }
        let width = self.advance_width_1000(gid);
        let mut path_d = String::new();
        let scale = 1000.0 / self.units_per_em;
        let base_mat = [scale, 0.0, 0.0, scale, 0.0, 0.0];
        self.emit_glyph_into(gid, base_mat, 0, &mut path_d)?;
        Some(TtfGlyph { path_d, width })
    }

    fn glyph_slice(&self, gid: usize) -> Option<&'a [u8]> {
        let (start, end) = if self.index_to_loc_format == 0 {
            let off0 = gid.checked_mul(2)?;
            let off1 = off0.checked_add(2)?;
            let s = usize::from(u16::from_be_bytes([
                *self.loca.get(off0)?,
                *self.loca.get(off0 + 1)?,
            ])) * 2;
            let e = usize::from(u16::from_be_bytes([
                *self.loca.get(off1)?,
                *self.loca.get(off1 + 1)?,
            ])) * 2;
            (s, e)
        } else {
            let off0 = gid.checked_mul(4)?;
            let off1 = off0.checked_add(4)?;
            let s = u32::from_be_bytes([
                *self.loca.get(off0)?,
                *self.loca.get(off0 + 1)?,
                *self.loca.get(off0 + 2)?,
                *self.loca.get(off0 + 3)?,
            ]) as usize;
            let e = u32::from_be_bytes([
                *self.loca.get(off1)?,
                *self.loca.get(off1 + 1)?,
                *self.loca.get(off1 + 2)?,
                *self.loca.get(off1 + 3)?,
            ]) as usize;
            (s, e)
        };
        if end < start {
            return None;
        }
        if start == end {
            return Some(&[]);
        }
        self.glyf.get(start..end)
    }

    fn emit_glyph_into(
        &self,
        gid: usize,
        mat: [f64; 6],
        depth: usize,
        out: &mut String,
    ) -> Option<()> {
        if depth > MAX_COMPOSITE_DEPTH {
            return Some(());
        }
        let slice = self.glyph_slice(gid)?;
        if slice.is_empty() {
            return Some(());
        }
        if slice.len() < 10 {
            return None;
        }
        let num_contours = i16::from_be_bytes([slice[0], slice[1]]);
        if num_contours >= 0 {
            emit_simple_glyph(slice, num_contours as usize, mat, out)
        } else {
            self.emit_composite_glyph(slice, mat, depth, out)
        }
    }

    fn emit_composite_glyph(
        &self,
        slice: &[u8],
        parent_mat: [f64; 6],
        depth: usize,
        out: &mut String,
    ) -> Option<()> {
        let mut pos = 10usize;
        let mut components = 0usize;
        loop {
            if components >= MAX_COMPOSITE_COMPONENTS {
                break;
            }
            components += 1;
            let flags = read_u16_be(slice, pos)?;
            let comp_gid = usize::from(read_u16_be(slice, pos + 2)?);
            pos += 4;

            let arg1_and_2_words = (flags & 0x0001) != 0;
            let args_are_xy = (flags & 0x0002) != 0;
            let we_have_scale = (flags & 0x0008) != 0;
            let more_components = (flags & 0x0020) != 0;
            let we_have_xy_scale = (flags & 0x0040) != 0;
            let we_have_2x2 = (flags & 0x0080) != 0;

            let (dx, dy) = if arg1_and_2_words {
                let a1 = read_i16_be(slice, pos)?;
                let a2 = read_i16_be(slice, pos + 2)?;
                pos += 4;
                if args_are_xy {
                    (f64::from(a1), f64::from(a2))
                } else {
                    (0.0, 0.0)
                }
            } else {
                let a1 = *slice.get(pos)? as i8;
                let a2 = *slice.get(pos + 1)? as i8;
                pos += 2;
                if args_are_xy {
                    (f64::from(a1), f64::from(a2))
                } else {
                    (0.0, 0.0)
                }
            };

            let (a, b, c, d) = if we_have_scale {
                let s = f64::from(read_i16_be(slice, pos)?) / 16384.0;
                pos += 2;
                (s, 0.0, 0.0, s)
            } else if we_have_xy_scale {
                let sx = f64::from(read_i16_be(slice, pos)?) / 16384.0;
                let sy = f64::from(read_i16_be(slice, pos + 2)?) / 16384.0;
                pos += 4;
                (sx, 0.0, 0.0, sy)
            } else if we_have_2x2 {
                let xx = f64::from(read_i16_be(slice, pos)?) / 16384.0;
                let xy = f64::from(read_i16_be(slice, pos + 2)?) / 16384.0;
                let yx = f64::from(read_i16_be(slice, pos + 4)?) / 16384.0;
                let yy = f64::from(read_i16_be(slice, pos + 6)?) / 16384.0;
                pos += 8;
                (xx, xy, yx, yy)
            } else {
                (1.0, 0.0, 0.0, 1.0)
            };

            // Combine parent_mat * [a, b, c, d, dx, dy]
            let local = [a, b, c, d, dx, dy];
            let combined = Mat(parent_mat).mul(Mat(local)).0;
            if comp_gid < self.num_glyphs {
                let _ = self.emit_glyph_into(comp_gid, combined, depth + 1, out);
            }

            if !more_components {
                break;
            }
        }
        Some(())
    }
}

fn emit_simple_glyph(
    slice: &[u8],
    num_contours: usize,
    mat: [f64; 6],
    out: &mut String,
) -> Option<()> {
    if num_contours == 0 {
        return Some(());
    }
    let mut pos = 10usize;
    let mut end_pts = Vec::with_capacity(num_contours);
    for _ in 0..num_contours {
        end_pts.push(usize::from(read_u16_be(slice, pos)?));
        pos += 2;
    }
    let num_points = end_pts.last()?.checked_add(1)?;
    if num_points > MAX_GLYPH_POINTS {
        return None;
    }
    let instr_len = usize::from(read_u16_be(slice, pos)?);
    pos = pos.checked_add(2)?.checked_add(instr_len)?;
    if pos > slice.len() {
        return None;
    }

    // Read flags
    let mut flags = Vec::with_capacity(num_points);
    while flags.len() < num_points {
        let f = *slice.get(pos)?;
        pos += 1;
        flags.push(f);
        if (f & 0x08) != 0 {
            let repeat = usize::from(*slice.get(pos)?);
            pos += 1;
            if flags.len() + repeat > num_points {
                return None;
            }
            for _ in 0..repeat {
                flags.push(f);
            }
        }
    }

    // Read X coordinates
    let mut xs = Vec::with_capacity(num_points);
    let mut cur_x = 0i32;
    for &f in &flags {
        if (f & 0x02) != 0 {
            let dx = i32::from(*slice.get(pos)?);
            pos += 1;
            cur_x += if (f & 0x10) != 0 { dx } else { -dx };
        } else if (f & 0x10) == 0 {
            let dx = i32::from(read_i16_be(slice, pos)?);
            pos += 2;
            cur_x += dx;
        }
        xs.push(cur_x);
    }

    // Read Y coordinates
    let mut ys = Vec::with_capacity(num_points);
    let mut cur_y = 0i32;
    for &f in &flags {
        if (f & 0x04) != 0 {
            let dy = i32::from(*slice.get(pos)?);
            pos += 1;
            cur_y += if (f & 0x20) != 0 { dy } else { -dy };
        } else if (f & 0x20) == 0 {
            let dy = i32::from(read_i16_be(slice, pos)?);
            pos += 2;
            cur_y += dy;
        }
        ys.push(cur_y);
    }

    let xform = |x: f64, y: f64| -> (f64, f64) {
        (
            mat[0] * x + mat[2] * y + mat[4],
            mat[1] * x + mat[3] * y + mat[5],
        )
    };

    let mut start_idx = 0usize;
    for &end_idx in &end_pts {
        if end_idx < start_idx || end_idx >= num_points {
            return None;
        }
        let count = end_idx - start_idx + 1;
        if count < 2 {
            start_idx = end_idx + 1;
            continue;
        }

        let pt = |k: usize| -> (f64, f64, bool) {
            let idx = start_idx + (k % count);
            let (tx, ty) = xform(f64::from(xs[idx]), f64::from(ys[idx]));
            (tx, ty, (flags[idx] & 0x01) != 0)
        };

        // Find starting on-curve point (or midpoint between last and first off-curve points)
        let first_on = (0..count).find(|&k| pt(k).2);
        let (start_x, start_y, iter_start) = match first_on {
            Some(k) => {
                let (x, y, _) = pt(k);
                (x, y, k + 1)
            }
            None => {
                let (lx, ly, _) = pt(count - 1);
                let (fx, fy, _) = pt(0);
                ((lx + fx) * 0.5, (ly + fy) * 0.5, 0)
            }
        };

        let _ = write!(out, "M{start_x:.1} {start_y:.1} ");
        let mut pending_ctrl: Option<(f64, f64)> = None;
        for step in 0..count {
            let (px, py, on_curve) = pt(iter_start + step);
            match (pending_ctrl, on_curve) {
                (None, true) => {
                    let _ = write!(out, "L{px:.1} {py:.1} ");
                }
                (None, false) => {
                    pending_ctrl = Some((px, py));
                }
                (Some((cx, cy)), true) => {
                    let _ = write!(out, "Q{cx:.1} {cy:.1} {px:.1} {py:.1} ");
                    pending_ctrl = None;
                }
                (Some((cx, cy)), false) => {
                    let mx = (cx + px) * 0.5;
                    let my = (cy + py) * 0.5;
                    let _ = write!(out, "Q{cx:.1} {cy:.1} {mx:.1} {my:.1} ");
                    pending_ctrl = Some((px, py));
                }
            }
        }
        if let Some((cx, cy)) = pending_ctrl {
            let _ = write!(out, "Q{cx:.1} {cy:.1} {start_x:.1} {start_y:.1} ");
        }
        out.push_str("Z ");
        start_idx = end_idx + 1;
    }

    Some(())
}

// ---------------------------------------------------------------------------
// SFNT table directory & cmap helpers
// ---------------------------------------------------------------------------

struct TableRecord {
    tag: [u8; 4],
    offset: usize,
    length: usize,
}

fn parse_sfnt_tables(data: &[u8]) -> Option<Vec<TableRecord>> {
    if data.len() < 12 {
        return None;
    }
    let sfnt = &data[0..4];
    if !matches!(sfnt, b"\x00\x01\x00\x00" | b"true" | b"OTTO" | b"typ1") {
        return None;
    }
    let num_tables = usize::from(read_u16_be(data, 4)?);
    if num_tables == 0 || num_tables > MAX_TABLES {
        return None;
    }
    let mut records = Vec::with_capacity(num_tables);
    for i in 0..num_tables {
        let off = 12 + i * 16;
        let rec = data.get(off..off + 16)?;
        let tag = [rec[0], rec[1], rec[2], rec[3]];
        let offset = u32::from_be_bytes([rec[8], rec[9], rec[10], rec[11]]) as usize;
        let length = u32::from_be_bytes([rec[12], rec[13], rec[14], rec[15]]) as usize;
        records.push(TableRecord {
            tag,
            offset,
            length,
        });
    }
    Some(records)
}

fn find_table<'a>(data: &'a [u8], tables: &[TableRecord], tag: &[u8; 4]) -> Option<&'a [u8]> {
    let rec = tables.iter().find(|t| &t.tag == tag)?;
    let end = rec.offset.checked_add(rec.length)?;
    data.get(rec.offset..end)
}

fn collect_cmap_subtables<'a>(
    cmap: &'a [u8],
    platform_id: u16,
    encoding_id: u16,
    out: &mut Vec<&'a [u8]>,
) {
    let Some(num_tables) = read_u16_be(cmap, 2).map(usize::from) else {
        return;
    };
    if num_tables > 64 {
        return;
    }
    for i in 0..num_tables {
        let rec_off = 4 + i * 8;
        let (Some(pid), Some(eid)) = (read_u16_be(cmap, rec_off), read_u16_be(cmap, rec_off + 2))
        else {
            break;
        };
        if pid == platform_id
            && eid == encoding_id
            && let Some(sub_off) = read_u32_be(cmap, rec_off + 4).map(|v| v as usize)
            && let Some(sub) = cmap.get(sub_off..)
        {
            out.push(sub);
        }
    }
}

fn lookup_cmap_subtable(sub: &[u8], codepoint: u32) -> Option<usize> {
    let format = read_u16_be(sub, 0)?;
    match format {
        0 => {
            if codepoint < 256 && sub.len() >= 262 {
                let gid = usize::from(sub[6 + codepoint as usize]);
                return (gid != 0).then_some(gid);
            }
            None
        }
        4 => {
            if codepoint > 0xFFFF || sub.len() < 14 {
                return None;
            }
            let cp = codepoint as u16;
            let seg_count_x2 = usize::from(read_u16_be(sub, 6)?);
            if !seg_count_x2.is_multiple_of(2) || seg_count_x2 == 0 {
                return None;
            }
            let seg_count = seg_count_x2 / 2;
            let end_base = 14usize;
            let start_base = end_base + seg_count_x2 + 2;
            let delta_base = start_base + seg_count_x2;
            let range_base = delta_base + seg_count_x2;
            if range_base + seg_count_x2 > sub.len() {
                return None;
            }
            // Binary search for the first segment with endCode >= cp (ISO/IEC 14496-22 §5.2.1.3.3).
            let mut lo = 0usize;
            let mut hi = seg_count;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let end_code = read_u16_be(sub, end_base + mid * 2)?;
                if cp > end_code {
                    lo = mid + 1;
                } else {
                    hi = mid;
                }
            }
            if lo >= seg_count {
                return None;
            }
            let i = lo;
            let start_code = read_u16_be(sub, start_base + i * 2)?;
            if cp < start_code {
                return None;
            }
            let id_delta = read_i16_be(sub, delta_base + i * 2)?;
            let ro_off = range_base + i * 2;
            let id_range_offset = usize::from(read_u16_be(sub, ro_off)?);
            let gid = if id_range_offset == 0 {
                cp.wrapping_add(id_delta as u16)
            } else {
                let glyph_off = ro_off + id_range_offset + usize::from(cp - start_code) * 2;
                let raw = read_u16_be(sub, glyph_off)?;
                if raw == 0 {
                    0
                } else {
                    raw.wrapping_add(id_delta as u16)
                }
            };
            (gid != 0).then_some(usize::from(gid))
        }
        6 => {
            if codepoint > 0xFFFF || sub.len() < 10 {
                return None;
            }
            let first = u32::from(read_u16_be(sub, 6)?);
            let count = u32::from(read_u16_be(sub, 8)?);
            if codepoint < first || codepoint >= first + count {
                return None;
            }
            let gid = usize::from(read_u16_be(sub, 10 + (codepoint - first) as usize * 2)?);
            (gid != 0).then_some(gid)
        }
        12 => {
            if sub.len() < 16 {
                return None;
            }
            let num_groups = read_u32_be(sub, 12)? as usize;
            if num_groups > 65_536 {
                return None;
            }
            let mut lo = 0usize;
            let mut hi = num_groups;
            while lo < hi {
                let mid = lo + (hi - lo) / 2;
                let off = 16 + mid * 12;
                let start = read_u32_be(sub, off)?;
                let end = read_u32_be(sub, off + 4)?;
                if codepoint < start {
                    hi = mid;
                } else if codepoint > end {
                    lo = mid + 1;
                } else {
                    let start_gid = read_u32_be(sub, off + 8)?;
                    let gid = start_gid
                        .checked_add(codepoint - start)
                        .and_then(|v| usize::try_from(v).ok())?;
                    return (gid != 0).then_some(gid);
                }
            }
            None
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build a minimal valid TrueType font binary with 2 glyphs (`.notdef` empty, GID 1 = triangle for 'A').
    pub(crate) fn build_minimal_test_ttf() -> Vec<u8> {
        let mut head = vec![0u8; 54];
        head[18..20].copy_from_slice(&1000u16.to_be_bytes()); // unitsPerEm = 1000
        head[50..52].copy_from_slice(&1i16.to_be_bytes()); // indexToLocFormat = 1 (long)

        let mut maxp = vec![0u8; 6];
        maxp[0..4].copy_from_slice(&[0x00, 0x01, 0x00, 0x00]);
        maxp[4..6].copy_from_slice(&2u16.to_be_bytes()); // numGlyphs = 2

        let mut hhea = vec![0u8; 36];
        hhea[34..36].copy_from_slice(&2u16.to_be_bytes()); // numberOfHMetrics = 2

        let mut hmtx = Vec::new();
        hmtx.extend_from_slice(&500u16.to_be_bytes()); // GID 0 width
        hmtx.extend_from_slice(&0i16.to_be_bytes());
        hmtx.extend_from_slice(&650u16.to_be_bytes()); // GID 1 width ('A')
        hmtx.extend_from_slice(&0i16.to_be_bytes());

        // Simple triangle glyph for GID 1: (0,0) -> (300,700) -> (600,0)
        let mut glyf = Vec::new();
        glyf.extend_from_slice(&1i16.to_be_bytes()); // numberOfContours = 1
        glyf.extend_from_slice(&0i16.to_be_bytes()); // xMin
        glyf.extend_from_slice(&0i16.to_be_bytes()); // yMin
        glyf.extend_from_slice(&600i16.to_be_bytes()); // xMax
        glyf.extend_from_slice(&700i16.to_be_bytes()); // yMax
        glyf.extend_from_slice(&2u16.to_be_bytes()); // endPtsOfContours[0] = 2 (3 points)
        glyf.extend_from_slice(&0u16.to_be_bytes()); // instructionLength = 0
        // Flags: all on-curve (0x01), 16-bit deltas (0x00)
        glyf.extend_from_slice(&[0x01, 0x01, 0x01]);
        // X deltas: 0, +300, +300
        glyf.extend_from_slice(&0i16.to_be_bytes());
        glyf.extend_from_slice(&300i16.to_be_bytes());
        glyf.extend_from_slice(&300i16.to_be_bytes());
        // Y deltas: 0, +700, -700
        glyf.extend_from_slice(&0i16.to_be_bytes());
        glyf.extend_from_slice(&700i16.to_be_bytes());
        glyf.extend_from_slice(&(-700i16).to_be_bytes());
        while !glyf.len().is_multiple_of(4) {
            glyf.push(0);
        }

        // loca (long format): GID 0 empty (0..0), GID 1 = 0..glyf.len()
        let mut loca = Vec::new();
        loca.extend_from_slice(&0u32.to_be_bytes());
        loca.extend_from_slice(&0u32.to_be_bytes());
        loca.extend_from_slice(&(glyf.len() as u32).to_be_bytes());

        // cmap Format 4 mapping U+0041 ('A') -> GID 1
        let mut cmap = Vec::new();
        cmap.extend_from_slice(&0u16.to_be_bytes()); // version
        cmap.extend_from_slice(&1u16.to_be_bytes()); // numTables
        cmap.extend_from_slice(&3u16.to_be_bytes()); // platformID = 3 (Windows)
        cmap.extend_from_slice(&1u16.to_be_bytes()); // encodingID = 1 (Unicode BMP)
        cmap.extend_from_slice(&12u32.to_be_bytes()); // offset = 12
        // Format 4 subtable (2 segments: 'A'..'A' and 0xFFFF..0xFFFF)
        cmap.extend_from_slice(&4u16.to_be_bytes()); // format
        cmap.extend_from_slice(&32u16.to_be_bytes()); // length
        cmap.extend_from_slice(&0u16.to_be_bytes()); // language
        cmap.extend_from_slice(&4u16.to_be_bytes()); // segCountX2 = 4
        cmap.extend_from_slice(&4u16.to_be_bytes()); // searchRange
        cmap.extend_from_slice(&1u16.to_be_bytes()); // entrySelector
        cmap.extend_from_slice(&0u16.to_be_bytes()); // rangeShift
        cmap.extend_from_slice(&0x0041u16.to_be_bytes()); // endCode[0]
        cmap.extend_from_slice(&0xFFFFu16.to_be_bytes()); // endCode[1]
        cmap.extend_from_slice(&0u16.to_be_bytes()); // reservedPad
        cmap.extend_from_slice(&0x0041u16.to_be_bytes()); // startCode[0]
        cmap.extend_from_slice(&0xFFFFu16.to_be_bytes()); // startCode[1]
        cmap.extend_from_slice(&(-0x0040i16).to_be_bytes()); // idDelta[0]: 0x41 - 0x40 = 1
        cmap.extend_from_slice(&1i16.to_be_bytes()); // idDelta[1]
        cmap.extend_from_slice(&0u16.to_be_bytes()); // idRangeOffset[0]
        cmap.extend_from_slice(&0u16.to_be_bytes()); // idRangeOffset[1]

        let tables: [(&[u8; 4], &[u8]); 7] = [
            (b"cmap", &cmap),
            (b"glyf", &glyf),
            (b"head", &head),
            (b"hhea", &hhea),
            (b"hmtx", &hmtx),
            (b"loca", &loca),
            (b"maxp", &maxp),
        ];
        let mut out = Vec::new();
        out.extend_from_slice(&[0x00, 0x01, 0x00, 0x00]); // sfnt version
        out.extend_from_slice(&(tables.len() as u16).to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());
        out.extend_from_slice(&0u16.to_be_bytes());

        let mut offset = 12 + tables.len() * 16;
        for (tag, payload) in &tables {
            out.extend_from_slice(*tag);
            out.extend_from_slice(&0u32.to_be_bytes()); // checksum
            out.extend_from_slice(&(offset as u32).to_be_bytes());
            out.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            offset += (payload.len() + 3) & !3;
        }
        for (_, payload) in &tables {
            out.extend_from_slice(payload);
            while !out.len().is_multiple_of(4) {
                out.push(0);
            }
        }
        out
    }

    #[test]
    fn parses_truetype_cmap_hmtx_and_renders_triangle_outline() {
        let data = build_minimal_test_ttf();
        let ttf = TtfFont::parse(&data).expect("parse minimal TTF");
        assert_eq!(ttf.lookup_unicode_gid('A'), Some(1));
        assert_eq!(ttf.advance_width_1000(1), Some(650.0));
        let glyph = ttf.render_gid(1).expect("render GID 1");
        assert!(glyph.path_d.contains("M0.0 0.0"), "path={}", glyph.path_d);
        assert!(glyph.path_d.contains("L300.0 700.0"));
        assert!(glyph.path_d.contains("L600.0 0.0"));
        assert!(glyph.path_d.contains('Z'));
    }
}
