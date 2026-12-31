// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust, zero-dependency CFF 1.0 (`CIDFontType0C` / `Type1C`) font parser
//! and Type 2 Charstring interpreter (Adobe Technical Notes #5176 & #5177).
//!
//! Converts embedded PDF CFF glyph programs directly into SVG `<path d="...">`
//! strings normalized to 1000-unit em coordinates (Y-up) so Japanese public
//! documents (such as Kanpo / Acrobat Distiller CIDFontType0C PDFs without
//! `/ToUnicode` CMaps) render with exact vector outlines in any browser.

use std::{collections::BTreeMap, fmt::Write as _};

const MAX_CALL_DEPTH: usize = 12;
const MAX_CHARSTRING_STEPS: usize = 4096;
const MAX_STACK: usize = 513;
const MAX_GLYPH_COUNT: usize = 65_536;

/// Parsed CFF 1.0 or OpenType CFF2 font capable of rendering glyphs by CID or GID to SVG path data.
#[derive(Debug)]
pub(crate) struct CffFont<'a> {
    data: &'a [u8],
    is_cid: bool,
    is_cff2: bool,
    font_matrix: [f64; 6],
    charstrings: CffIndex<'a>,
    global_subrs: CffIndex<'a>,
    cid_to_gid: BTreeMap<u16, usize>,
    fd_select: FdSelect<'a>,
    fd_privates: Vec<PrivateDict<'a>>,
    top_private: PrivateDict<'a>,
    vstore_region_counts: Vec<usize>,
    hmtx_widths: Vec<f64>,
}

/// Rendered glyph outline in 1000-unit em space (Y-up).
#[derive(Debug, Clone)]
pub(crate) struct CffGlyph {
    /// SVG path `d` attribute (empty for whitespace/blank glyphs).
    pub path_d: String,
    /// Horizontal advance width in 1000-unit em space (if specified in charstring / Private DICT / `hmtx`).
    pub width: Option<f64>,
}

#[derive(Debug, Clone, Copy)]
struct CffIndex<'a> {
    count: usize,
    off_size: usize,
    offsets: &'a [u8],
    payload: &'a [u8],
}

impl<'a> CffIndex<'a> {
    fn empty() -> Self {
        Self {
            count: 0,
            off_size: 1,
            offsets: &[],
            payload: &[],
        }
    }

    fn parse(data: &'a [u8], offset: usize) -> Option<(Self, usize)> {
        let end = offset.checked_add(2)?;
        let count_bytes = data.get(offset..end)?;
        let count = usize::from(u16::from_be_bytes([count_bytes[0], count_bytes[1]]));
        if count == 0 {
            return Some((Self::empty(), end));
        }
        Self::parse_body(data, end, count)
    }

    fn parse_cff2(data: &'a [u8], offset: usize) -> Option<(Self, usize)> {
        let end = offset.checked_add(4)?;
        let count_bytes = data.get(offset..end)?;
        let count = u32::from_be_bytes([
            count_bytes[0],
            count_bytes[1],
            count_bytes[2],
            count_bytes[3],
        ]) as usize;
        if count == 0 {
            return Some((Self::empty(), end));
        }
        Self::parse_body(data, end, count)
    }

    fn parse_body(data: &'a [u8], off_size_pos: usize, count: usize) -> Option<(Self, usize)> {
        if count > MAX_GLYPH_COUNT {
            return None;
        }
        let off_size = usize::from(*data.get(off_size_pos)?);
        if !(1..=4).contains(&off_size) {
            return None;
        }
        let offsets_start = off_size_pos.checked_add(1)?;
        let offsets_len = count.checked_add(1)?.checked_mul(off_size)?;
        let offsets_end = offsets_start.checked_add(offsets_len)?;
        let offsets = data.get(offsets_start..offsets_end)?;
        let last_off = read_offset(offsets, count, off_size)?;
        if last_off < 1 {
            return None;
        }
        let data_len = last_off - 1;
        let payload_end = offsets_end.checked_add(data_len)?;
        let payload = data.get(offsets_end..payload_end)?;
        Some((
            Self {
                count,
                off_size,
                offsets,
                payload,
            },
            payload_end,
        ))
    }

    fn get(&self, idx: usize) -> Option<&'a [u8]> {
        if idx >= self.count {
            return None;
        }
        let start = read_offset(self.offsets, idx, self.off_size)?.checked_sub(1)?;
        let end = read_offset(self.offsets, idx.checked_add(1)?, self.off_size)?.checked_sub(1)?;
        if end < start {
            return None;
        }
        self.payload.get(start..end)
    }
}

fn read_offset(offsets: &[u8], idx: usize, off_size: usize) -> Option<usize> {
    let base = idx.checked_mul(off_size)?;
    let end = base.checked_add(off_size)?;
    let slice = offsets.get(base..end)?;
    let mut val = 0usize;
    for &b in slice {
        val = (val << 8) | usize::from(b);
    }
    Some(val)
}

#[derive(Debug, Clone)]
enum FdSelect<'a> {
    None,
    Format0(&'a [u8]),
    Format3 {
        ranges: Vec<(u16, u8)>,
        sentinel: u16,
    },
    Format4 {
        ranges: Vec<(u32, u16)>,
        sentinel: u32,
    },
}

impl<'a> FdSelect<'a> {
    fn parse(data: &'a [u8], offset: usize, num_glyphs: usize) -> Self {
        let Some(&fmt) = data.get(offset) else {
            return Self::None;
        };
        match fmt {
            0 => offset
                .checked_add(1)
                .and_then(|start| start.checked_add(num_glyphs).map(|end| (start, end)))
                .and_then(|(start, end)| data.get(start..end))
                .map_or(Self::None, Self::Format0),
            3 => {
                let Some((s1, s3)) = offset
                    .checked_add(1)
                    .and_then(|a| offset.checked_add(3).map(|b| (a, b)))
                else {
                    return Self::None;
                };
                let Some(n_bytes) = data.get(s1..s3) else {
                    return Self::None;
                };
                let n_ranges = usize::from(u16::from_be_bytes([n_bytes[0], n_bytes[1]]));
                let mut pos = s3;
                let mut ranges = Vec::with_capacity(n_ranges.min(4096));
                for _ in 0..n_ranges {
                    let Some(next_pos) = pos.checked_add(3) else {
                        return Self::None;
                    };
                    let Some(entry) = data.get(pos..next_pos) else {
                        return Self::None;
                    };
                    let first = u16::from_be_bytes([entry[0], entry[1]]);
                    let fd = entry[2];
                    ranges.push((first, fd));
                    pos = next_pos;
                }
                let Some(sent_end) = pos.checked_add(2) else {
                    return Self::None;
                };
                let Some(sent_bytes) = data.get(pos..sent_end) else {
                    return Self::None;
                };
                let sentinel = u16::from_be_bytes([sent_bytes[0], sent_bytes[1]]);
                Self::Format3 { ranges, sentinel }
            }
            4 => {
                let Some((s1, s5)) = offset
                    .checked_add(1)
                    .and_then(|a| offset.checked_add(5).map(|b| (a, b)))
                else {
                    return Self::None;
                };
                let Some(n_bytes) = data.get(s1..s5) else {
                    return Self::None;
                };
                let n_ranges =
                    u32::from_be_bytes([n_bytes[0], n_bytes[1], n_bytes[2], n_bytes[3]]) as usize;
                let mut pos = s5;
                let mut ranges = Vec::with_capacity(n_ranges.min(4096));
                for _ in 0..n_ranges.min(MAX_GLYPH_COUNT) {
                    let Some(next_pos) = pos.checked_add(6) else {
                        return Self::None;
                    };
                    let Some(entry) = data.get(pos..next_pos) else {
                        return Self::None;
                    };
                    let first = u32::from_be_bytes([entry[0], entry[1], entry[2], entry[3]]);
                    let fd = u16::from_be_bytes([entry[4], entry[5]]);
                    ranges.push((first, fd));
                    pos = next_pos;
                }
                let Some(sent_end) = pos.checked_add(4) else {
                    return Self::None;
                };
                let Some(sent_bytes) = data.get(pos..sent_end) else {
                    return Self::None;
                };
                let sentinel = u32::from_be_bytes([
                    sent_bytes[0],
                    sent_bytes[1],
                    sent_bytes[2],
                    sent_bytes[3],
                ]);
                Self::Format4 { ranges, sentinel }
            }
            _ => Self::None,
        }
    }

    fn lookup(&self, gid: usize) -> usize {
        match self {
            Self::None => 0,
            Self::Format0(bytes) => bytes.get(gid).copied().map_or(0, usize::from),
            Self::Format3 { ranges, sentinel } => {
                let Ok(gid16) = u16::try_from(gid) else {
                    return 0;
                };
                if gid16 >= *sentinel || ranges.is_empty() {
                    return 0;
                }
                let idx = ranges.partition_point(|&(first, _)| first <= gid16);
                if idx == 0 {
                    0
                } else {
                    usize::from(ranges[idx - 1].1)
                }
            }
            Self::Format4 { ranges, sentinel } => {
                let Ok(gid32) = u32::try_from(gid) else {
                    return 0;
                };
                if gid32 >= *sentinel || ranges.is_empty() {
                    return 0;
                }
                let idx = ranges.partition_point(|&(first, _)| first <= gid32);
                if idx == 0 {
                    0
                } else {
                    usize::from(ranges[idx - 1].1)
                }
            }
        }
    }
}

#[derive(Debug, Clone)]
struct PrivateDict<'a> {
    local_subrs: CffIndex<'a>,
    default_width_x: f64,
    nominal_width_x: f64,
    default_vsindex: usize,
}

impl<'a> Default for PrivateDict<'a> {
    fn default() -> Self {
        Self {
            local_subrs: CffIndex::empty(),
            default_width_x: 0.0,
            nominal_width_x: 0.0,
            default_vsindex: 0,
        }
    }
}

impl<'a> PrivateDict<'a> {
    fn parse(
        data: &'a [u8],
        size: usize,
        offset: usize,
        is_cff2: bool,
        vstore_region_counts: &[usize],
    ) -> Self {
        let Some(slice) = offset
            .checked_add(size)
            .and_then(|end| data.get(offset..end))
        else {
            return Self::default();
        };
        let mut out = Self::default();
        let mut subrs_rel: Option<usize> = None;
        for (op, vals) in parse_dict_with_vstore(slice, is_cff2, vstore_region_counts) {
            match op {
                19 => {
                    if let Some(&v) = vals.first()
                        && v >= 0.0
                    {
                        subrs_rel = Some(v as usize);
                    }
                }
                20 => {
                    if let Some(&v) = vals.first() {
                        out.default_width_x = v;
                    }
                }
                21 => {
                    if let Some(&v) = vals.first() {
                        out.nominal_width_x = v;
                    }
                }
                22 if is_cff2 => {
                    if let Some(&v) = vals.first()
                        && v >= 0.0
                    {
                        out.default_vsindex = v as usize;
                    }
                }
                _ => {}
            }
        }
        if let Some(rel) = subrs_rel
            && let Some(subr_off) = offset.checked_add(rel)
        {
            let parsed = if is_cff2 {
                CffIndex::parse_cff2(data, subr_off)
            } else {
                CffIndex::parse(data, subr_off)
            };
            if let Some((idx, _)) = parsed {
                out.local_subrs = idx;
            }
        }
        out
    }
}

/// Parse CFF2 VariationStore (`length: u16` prefix + OpenType `ItemVariationStore` format 1)
/// and return the region index count `K` for each `ItemVariationData` subtable (`vsindex`).
fn parse_vstore_region_counts(data: &[u8], offset: usize) -> Vec<usize> {
    // CFF2 VariationStore starts with a 2-byte length preceding the OpenType ItemVariationStore.
    let ivs_start = match offset.checked_add(2) {
        Some(p) if p.checked_add(8).is_some_and(|e| e <= data.len()) => p,
        _ => return Vec::new(),
    };
    let Some(hdr_end) = ivs_start.checked_add(8) else {
        return Vec::new();
    };
    let Some(hdr) = data.get(ivs_start..hdr_end) else {
        return Vec::new();
    };
    let format = u16::from_be_bytes([hdr[0], hdr[1]]);
    if format != 1 {
        return Vec::new();
    }
    let data_count = usize::from(u16::from_be_bytes([hdr[6], hdr[7]])).min(256);
    let mut counts = Vec::with_capacity(data_count);
    for idx in 0..data_count {
        let Some(off_pos) = hdr_end.checked_add(idx.saturating_mul(4)) else {
            break;
        };
        let Some(off_end) = off_pos.checked_add(4) else {
            break;
        };
        let Some(off_bytes) = data.get(off_pos..off_end) else {
            break;
        };
        let rel =
            u32::from_be_bytes([off_bytes[0], off_bytes[1], off_bytes[2], off_bytes[3]]) as usize;
        if rel == 0 {
            counts.push(0);
            continue;
        }
        let Some(sub_off) = ivs_start.checked_add(rel) else {
            counts.push(0);
            continue;
        };
        let region_count = sub_off
            .checked_add(4)
            .and_then(|s| sub_off.checked_add(6).map(|e| (s, e)))
            .and_then(|(s, e)| data.get(s..e))
            .map_or(0, |b| usize::from(u16::from_be_bytes([b[0], b[1]])));
        counts.push(region_count);
    }
    counts
}

impl<'a> CffFont<'a> {
    /// Parse a CFF 1.0 stream (`CIDFontType0C` or `Type1C`).
    pub(crate) fn parse(data: &'a [u8]) -> Option<Self> {
        if data.len() < 4 || data[0] != 1 {
            return None;
        }
        let hdr_size = usize::from(data[2]);
        if hdr_size < 4 || hdr_size > data.len() {
            return None;
        }
        // Name INDEX
        let (_name_idx, pos) = CffIndex::parse(data, hdr_size)?;
        // Top DICT INDEX (use first font)
        let (top_dict_idx, pos) = CffIndex::parse(data, pos)?;
        let top_dict_bytes = top_dict_idx.get(0)?;
        // String INDEX
        let (_string_idx, pos) = CffIndex::parse(data, pos)?;
        // Global Subrs INDEX
        let (global_subrs, _) = CffIndex::parse(data, pos)?;

        let mut is_cid = false;
        let mut font_matrix = [0.001, 0.0, 0.0, 0.001, 0.0, 0.0];
        let mut charset_off: Option<usize> = None;
        let mut charstrings_off: Option<usize> = None;
        let mut private_spec: Option<(usize, usize)> = None;
        let mut fd_array_off: Option<usize> = None;
        let mut fd_select_off: Option<usize> = None;

        for (op, vals) in parse_dict(top_dict_bytes) {
            match op {
                15 => {
                    if let Some(&v) = vals.first()
                        && v >= 0.0
                    {
                        charset_off = Some(v as usize);
                    }
                }
                17 => {
                    if let Some(&v) = vals.first()
                        && v >= 0.0
                    {
                        charstrings_off = Some(v as usize);
                    }
                }
                18 => {
                    if vals.len() >= 2 && vals[0] >= 0.0 && vals[1] >= 0.0 {
                        private_spec = Some((vals[0] as usize, vals[1] as usize));
                    }
                }
                0x0C07 => {
                    if vals.len() >= 6 {
                        font_matrix = [vals[0], vals[1], vals[2], vals[3], vals[4], vals[5]];
                    }
                }
                0x0C1E => {
                    is_cid = true;
                }
                0x0C24 => {
                    if let Some(&v) = vals.first()
                        && v >= 0.0
                    {
                        fd_array_off = Some(v as usize);
                    }
                }
                0x0C25 => {
                    if let Some(&v) = vals.first()
                        && v >= 0.0
                    {
                        fd_select_off = Some(v as usize);
                    }
                }
                _ => {}
            }
        }

        let (charstrings, _) = CffIndex::parse(data, charstrings_off?)?;
        let num_glyphs = charstrings.count;

        let mut cid_to_gid = BTreeMap::new();
        if is_cid {
            cid_to_gid.insert(0, 0);
            if let Some(off) = charset_off
                && off > 2
            {
                parse_cid_charset(data, off, num_glyphs, &mut cid_to_gid);
            }
        }

        let fd_select = fd_select_off
            .map(|off| FdSelect::parse(data, off, num_glyphs))
            .unwrap_or(FdSelect::None);

        let mut fd_privates = Vec::new();
        if let Some(fda_off) = fd_array_off
            && let Some((fda_idx, _)) = CffIndex::parse(data, fda_off)
        {
            for i in 0..fda_idx.count {
                let mut priv_dict = PrivateDict::default();
                if let Some(fd_bytes) = fda_idx.get(i) {
                    for (op, vals) in parse_dict(fd_bytes) {
                        if op == 18 && vals.len() >= 2 && vals[0] >= 0.0 && vals[1] >= 0.0 {
                            priv_dict = PrivateDict::parse(
                                data,
                                vals[0] as usize,
                                vals[1] as usize,
                                false,
                                &[],
                            );
                        }
                    }
                }
                fd_privates.push(priv_dict);
            }
        }

        let top_private = private_spec
            .map(|(sz, off)| PrivateDict::parse(data, sz, off, false, &[]))
            .unwrap_or_default();

        Some(Self {
            data,
            is_cid,
            is_cff2: false,
            font_matrix,
            charstrings,
            global_subrs,
            cid_to_gid,
            fd_select,
            fd_privates,
            top_private,
            vstore_region_counts: Vec::new(),
            hmtx_widths: Vec::new(),
        })
    }

    /// Parse an OpenType `CFF2` table (OpenType 1.8+ / PDF 2.0, including Variable Font
    /// `ItemVariationStore` default instance evaluation with `vsindex` / `blend`).
    pub(crate) fn parse_cff2(
        data: &'a [u8],
        units_per_em: u16,
        hmtx_widths: Vec<f64>,
    ) -> Option<Self> {
        if data.len() < 5 || data[0] != 2 {
            return None;
        }
        let hdr_size = usize::from(data[2]);
        let top_dict_len = usize::from(u16::from_be_bytes([data[3], data[4]]));
        let top_dict_end = hdr_size.checked_add(top_dict_len)?;
        if hdr_size < 5 || top_dict_end > data.len() {
            return None;
        }
        let top_dict_bytes = data.get(hdr_size..top_dict_end)?;
        let (global_subrs, _) = CffIndex::parse_cff2(data, top_dict_end)?;

        let inv_upm = if units_per_em > 0 {
            1.0 / f64::from(units_per_em)
        } else {
            0.001
        };
        let mut font_matrix = [inv_upm, 0.0, 0.0, inv_upm, 0.0, 0.0];
        let mut charstrings_off: Option<usize> = None;
        let mut fd_array_off: Option<usize> = None;
        let mut fd_select_off: Option<usize> = None;
        let mut vstore_off: Option<usize> = None;

        for (op, vals) in parse_dict_with_vstore(top_dict_bytes, true, &[]) {
            match op {
                17 => {
                    if let Some(&v) = vals.first()
                        && v >= 0.0
                    {
                        charstrings_off = Some(v as usize);
                    }
                }
                24 => {
                    if let Some(&v) = vals.first()
                        && v >= 0.0
                    {
                        vstore_off = Some(v as usize);
                    }
                }
                0x0C07 => {
                    if vals.len() >= 6 {
                        font_matrix = [vals[0], vals[1], vals[2], vals[3], vals[4], vals[5]];
                    }
                }
                0x0C24 => {
                    if let Some(&v) = vals.first()
                        && v >= 0.0
                    {
                        fd_array_off = Some(v as usize);
                    }
                }
                0x0C25 => {
                    if let Some(&v) = vals.first()
                        && v >= 0.0
                    {
                        fd_select_off = Some(v as usize);
                    }
                }
                _ => {}
            }
        }

        let vstore_region_counts = vstore_off
            .map(|off| parse_vstore_region_counts(data, off))
            .unwrap_or_default();

        let (charstrings, _) = CffIndex::parse_cff2(data, charstrings_off?)?;
        let num_glyphs = charstrings.count;

        let fd_select = fd_select_off
            .map(|off| FdSelect::parse(data, off, num_glyphs))
            .unwrap_or(FdSelect::None);

        let mut fd_privates = Vec::new();
        if let Some(fda_off) = fd_array_off
            && let Some((fda_idx, _)) = CffIndex::parse_cff2(data, fda_off)
        {
            for i in 0..fda_idx.count {
                let mut priv_dict = PrivateDict::default();
                if let Some(fd_bytes) = fda_idx.get(i) {
                    for (op, vals) in parse_dict_with_vstore(fd_bytes, true, &vstore_region_counts)
                    {
                        if op == 18 && vals.len() >= 2 && vals[0] >= 0.0 && vals[1] >= 0.0 {
                            priv_dict = PrivateDict::parse(
                                data,
                                vals[0] as usize,
                                vals[1] as usize,
                                true,
                                &vstore_region_counts,
                            );
                        }
                    }
                }
                fd_privates.push(priv_dict);
            }
        }

        Some(Self {
            data,
            is_cid: false,
            is_cff2: true,
            font_matrix,
            charstrings,
            global_subrs,
            cid_to_gid: BTreeMap::new(),
            fd_select,
            fd_privates,
            top_private: PrivateDict::default(),
            vstore_region_counts,
            hmtx_widths,
        })
    }

    pub(crate) fn is_cid(&self) -> bool {
        self.is_cid
    }

    /// Look up GID for a CID (or direct GID when `identity_gid` is true or non-CID).
    pub(crate) fn resolve_gid(&self, code: u16, identity_gid: bool) -> Option<usize> {
        if self.is_cid {
            if !identity_gid && let Some(&gid) = self.cid_to_gid.get(&code) {
                return Some(gid);
            }
            if let Some(&gid) = self.cid_to_gid.get(&code) {
                return Some(gid);
            }
            let gid = usize::from(code);
            if gid < self.charstrings.count {
                return Some(gid);
            }
            None
        } else {
            let gid = usize::from(code);
            (gid < self.charstrings.count).then_some(gid)
        }
    }

    /// Render glyph `gid` to an SVG path normalized to 1000-unit em coordinates (Y-up).
    pub(crate) fn render_gid(&self, gid: usize) -> Option<CffGlyph> {
        let cs = self.charstrings.get(gid)?;
        let private = if !self.fd_privates.is_empty() && (self.is_cid || self.is_cff2) {
            let fd_idx = self.fd_select.lookup(gid);
            self.fd_privates.get(fd_idx).unwrap_or(&self.top_private)
        } else {
            &self.top_private
        };
        let scale_x = self.font_matrix[0] * 1000.0;
        let scale_y = self.font_matrix[3] * 1000.0;
        let mut vm = Type2Vm {
            global_subrs: &self.global_subrs,
            local_subrs: &private.local_subrs,
            default_width_x: private.default_width_x,
            nominal_width_x: private.nominal_width_x,
            scale_x,
            scale_y,
            stack: Vec::with_capacity(32),
            transients: [0.0; 32],
            stems: 0,
            has_width: self.is_cff2,
            width: None,
            is_cff2: self.is_cff2,
            vsindex: private.default_vsindex,
            vstore_region_counts: &self.vstore_region_counts,
            cur_x: 0.0,
            cur_y: 0.0,
            path_open: false,
            path: String::new(),
            steps: 0,
            finished: false,
        };
        vm.exec(cs, 0);
        if vm.path_open {
            vm.path.push('Z');
        }
        let _ = self.data.len();
        let hmtx_w = self.hmtx_widths.get(gid).copied().or_else(|| {
            if self.is_cff2 {
                self.hmtx_widths.last().copied()
            } else {
                None
            }
        });
        Some(CffGlyph {
            path_d: vm.path,
            width: vm.width.or(hmtx_w).or(if private.default_width_x > 0.0 {
                Some(private.default_width_x * scale_x)
            } else {
                None
            }),
        })
    }
}

fn parse_cid_charset(
    data: &[u8],
    offset: usize,
    num_glyphs: usize,
    out: &mut BTreeMap<u16, usize>,
) {
    let Some(&fmt) = data.get(offset) else {
        return;
    };
    let Some(mut pos) = offset.checked_add(1) else {
        return;
    };
    let mut gid = 1usize;
    match fmt {
        0 => {
            while gid < num_glyphs {
                let Some(next_pos) = pos.checked_add(2) else {
                    break;
                };
                let Some(b) = data.get(pos..next_pos) else {
                    break;
                };
                let cid = u16::from_be_bytes([b[0], b[1]]);
                out.insert(cid, gid);
                gid += 1;
                pos = next_pos;
            }
        }
        1 => {
            while gid < num_glyphs {
                let Some(next_pos) = pos.checked_add(3) else {
                    break;
                };
                let Some(b) = data.get(pos..next_pos) else {
                    break;
                };
                let first = u16::from_be_bytes([b[0], b[1]]);
                let n_left = usize::from(b[2]);
                for i in 0..=n_left {
                    if gid >= num_glyphs {
                        break;
                    }
                    if let Some(cid) = first.checked_add(i as u16) {
                        out.insert(cid, gid);
                    }
                    gid += 1;
                }
                pos = next_pos;
            }
        }
        2 => {
            while gid < num_glyphs {
                let Some(next_pos) = pos.checked_add(4) else {
                    break;
                };
                let Some(b) = data.get(pos..next_pos) else {
                    break;
                };
                let first = u16::from_be_bytes([b[0], b[1]]);
                let n_left = usize::from(u16::from_be_bytes([b[2], b[3]]));
                for i in 0..=n_left {
                    if gid >= num_glyphs {
                        break;
                    }
                    if let Some(cid) = first.checked_add(i as u16) {
                        out.insert(cid, gid);
                    }
                    gid += 1;
                }
                pos = next_pos;
            }
        }
        _ => {}
    }
}

fn parse_dict(bytes: &[u8]) -> Vec<(u16, Vec<f64>)> {
    parse_dict_with_vstore(bytes, false, &[])
}

fn parse_dict_with_vstore(
    bytes: &[u8],
    is_cff2: bool,
    vstore_region_counts: &[usize],
) -> Vec<(u16, Vec<f64>)> {
    let mut entries = Vec::new();
    let mut operands: Vec<f64> = Vec::new();
    let mut vsindex = 0usize;
    let mut i = 0usize;
    while i < bytes.len() {
        let b0 = bytes[i];
        if is_cff2 && b0 == 23 {
            // CFF2 DICT blend operator: pops N and N*K deltas, leaving N base values on operands
            if let Some(n_f) = operands.pop() {
                let n = (n_f.max(0.0) as usize).min(MAX_STACK);
                let k = vstore_region_counts.get(vsindex).copied().unwrap_or(0);
                let delta_count = n.saturating_mul(k);
                if operands.len() >= n.saturating_add(delta_count) {
                    operands.truncate(operands.len() - delta_count);
                }
            }
            i += 1;
        } else if b0 <= 21 || (is_cff2 && (22..=27).contains(&b0)) {
            if b0 == 12 {
                if let Some(&b1) = bytes.get(i + 1) {
                    let op = 0x0C00u16 | u16::from(b1);
                    entries.push((op, std::mem::take(&mut operands)));
                    i += 2;
                } else {
                    break;
                }
            } else {
                let vals = std::mem::take(&mut operands);
                if is_cff2
                    && b0 == 22
                    && let Some(&v) = vals.first()
                    && v >= 0.0
                {
                    vsindex = v as usize;
                }
                entries.push((u16::from(b0), vals));
                i += 1;
            }
        } else if b0 == 28 {
            if let Some(s) = bytes.get(i + 1..i + 3) {
                operands.push(f64::from(i16::from_be_bytes([s[0], s[1]])));
                i += 3;
            } else {
                break;
            }
        } else if b0 == 29 {
            if let Some(s) = bytes.get(i + 1..i + 5) {
                operands.push(f64::from(i32::from_be_bytes([s[0], s[1], s[2], s[3]])));
                i += 5;
            } else {
                break;
            }
        } else if b0 == 30 {
            let (val, next_i) = parse_bcd_real(bytes, i + 1);
            operands.push(val);
            i = next_i;
        } else if (32..=246).contains(&b0) {
            operands.push(f64::from(i32::from(b0) - 139));
            i += 1;
        } else if (247..=250).contains(&b0) {
            if let Some(&b1) = bytes.get(i + 1) {
                let v = (i32::from(b0) - 247) * 256 + i32::from(b1) + 108;
                operands.push(f64::from(v));
                i += 2;
            } else {
                break;
            }
        } else if (251..=254).contains(&b0) {
            if let Some(&b1) = bytes.get(i + 1) {
                let v = -(i32::from(b0) - 251) * 256 - i32::from(b1) - 108;
                operands.push(f64::from(v));
                i += 2;
            } else {
                break;
            }
        } else {
            i += 1;
        }
    }
    entries
}

fn parse_bcd_real(bytes: &[u8], start: usize) -> (f64, usize) {
    let mut s = String::with_capacity(24);
    let mut i = start;
    'outer: while i < bytes.len() {
        let byte = bytes[i];
        i += 1;
        for nib in [(byte >> 4) & 0x0F, byte & 0x0F] {
            match nib {
                0..=9 => s.push(char::from(b'0' + nib)),
                0xA => s.push('.'),
                0xB => s.push('E'),
                0xC => s.push_str("E-"),
                0xE => s.push('-'),
                0xF => break 'outer,
                _ => {}
            }
        }
    }
    (s.parse::<f64>().unwrap_or(0.0), i)
}

fn subr_bias(count: usize) -> i32 {
    if count < 1240 {
        107
    } else if count < 33_900 {
        1131
    } else {
        32_768
    }
}

struct Type2Vm<'a> {
    global_subrs: &'a CffIndex<'a>,
    local_subrs: &'a CffIndex<'a>,
    default_width_x: f64,
    nominal_width_x: f64,
    scale_x: f64,
    scale_y: f64,
    stack: Vec<f64>,
    transients: [f64; 32],
    stems: usize,
    has_width: bool,
    width: Option<f64>,
    is_cff2: bool,
    vsindex: usize,
    vstore_region_counts: &'a [usize],
    cur_x: f64,
    cur_y: f64,
    path_open: bool,
    path: String,
    steps: usize,
    finished: bool,
}

impl<'a> Type2Vm<'a> {
    fn push(&mut self, v: f64) {
        if self.stack.len() < MAX_STACK {
            self.stack.push(v);
        }
    }

    fn take_width_if_odd(&mut self) {
        if !self.has_width {
            self.has_width = true;
            if self.stack.len() % 2 == 1 && !self.stack.is_empty() {
                let w = self.stack.remove(0);
                self.width = Some((self.nominal_width_x + w) * self.scale_x);
            } else {
                self.width = Some(self.default_width_x * self.scale_x);
            }
        }
    }

    fn take_width_if_gt(&mut self, expected: usize) {
        if !self.has_width {
            self.has_width = true;
            if self.stack.len() > expected && !self.stack.is_empty() {
                let w = self.stack.remove(0);
                self.width = Some((self.nominal_width_x + w) * self.scale_x);
            } else {
                self.width = Some(self.default_width_x * self.scale_x);
            }
        }
    }

    fn move_rel(&mut self, dx: f64, dy: f64) {
        if self.path_open {
            self.path.push_str("Z ");
        }
        self.cur_x += dx;
        self.cur_y += dy;
        self.path_open = true;
        let _ = write!(
            self.path,
            "M{:.1} {:.1} ",
            self.cur_x * self.scale_x,
            self.cur_y * self.scale_y
        );
    }

    fn line_rel(&mut self, dx: f64, dy: f64) {
        self.cur_x += dx;
        self.cur_y += dy;
        if !self.path_open {
            self.path_open = true;
            let _ = write!(
                self.path,
                "M{:.1} {:.1} ",
                self.cur_x * self.scale_x,
                self.cur_y * self.scale_y
            );
        } else {
            let _ = write!(
                self.path,
                "L{:.1} {:.1} ",
                self.cur_x * self.scale_x,
                self.cur_y * self.scale_y
            );
        }
    }

    fn curve_rel(&mut self, dx1: f64, dy1: f64, dx2: f64, dy2: f64, dx3: f64, dy3: f64) {
        let x1 = self.cur_x + dx1;
        let y1 = self.cur_y + dy1;
        let x2 = x1 + dx2;
        let y2 = y1 + dy2;
        let x3 = x2 + dx3;
        let y3 = y2 + dy3;
        self.cur_x = x3;
        self.cur_y = y3;
        if !self.path_open {
            self.path_open = true;
            let _ = write!(
                self.path,
                "M{:.1} {:.1} ",
                x1 * self.scale_x,
                y1 * self.scale_y
            );
        }
        let _ = write!(
            self.path,
            "C{:.1} {:.1} {:.1} {:.1} {:.1} {:.1} ",
            x1 * self.scale_x,
            y1 * self.scale_y,
            x2 * self.scale_x,
            y2 * self.scale_y,
            x3 * self.scale_x,
            y3 * self.scale_y
        );
    }

    fn exec(&mut self, code: &[u8], depth: usize) {
        if depth > MAX_CALL_DEPTH || self.finished {
            return;
        }
        let mut i = 0usize;
        while i < code.len() && !self.finished {
            if self.steps >= MAX_CHARSTRING_STEPS {
                self.finished = true;
                return;
            }
            self.steps += 1;
            let b0 = code[i];
            match b0 {
                // Stem hints
                1 | 3 | 18 | 23 => {
                    self.take_width_if_odd();
                    self.stems = self.stems.saturating_add(self.stack.len() / 2);
                    self.stack.clear();
                    i += 1;
                }
                // hintmask / cntrmask
                19 | 20 => {
                    self.take_width_if_odd();
                    self.stems = self.stems.saturating_add(self.stack.len() / 2);
                    self.stack.clear();
                    let mask_bytes = self.stems.div_ceil(8);
                    i = i.saturating_add(1).saturating_add(mask_bytes);
                }
                // vmoveto
                4 => {
                    self.take_width_if_gt(1);
                    if let Some(&dy) = self.stack.first() {
                        self.move_rel(0.0, dy);
                    }
                    self.stack.clear();
                    i += 1;
                }
                // rlineto
                5 => {
                    let args = std::mem::take(&mut self.stack);
                    for pair in args.as_chunks::<2>().0 {
                        self.line_rel(pair[0], pair[1]);
                    }
                    i += 1;
                }
                // hlineto
                6 => {
                    let args = std::mem::take(&mut self.stack);
                    let mut horiz = true;
                    for &d in &args {
                        if horiz {
                            self.line_rel(d, 0.0);
                        } else {
                            self.line_rel(0.0, d);
                        }
                        horiz = !horiz;
                    }
                    i += 1;
                }
                // vlineto
                7 => {
                    let args = std::mem::take(&mut self.stack);
                    let mut vert = true;
                    for &d in &args {
                        if vert {
                            self.line_rel(0.0, d);
                        } else {
                            self.line_rel(d, 0.0);
                        }
                        vert = !vert;
                    }
                    i += 1;
                }
                // rrcurveto
                8 => {
                    let args = std::mem::take(&mut self.stack);
                    for c in args.as_chunks::<6>().0 {
                        self.curve_rel(c[0], c[1], c[2], c[3], c[4], c[5]);
                    }
                    i += 1;
                }
                // callsubr
                10 => {
                    i += 1;
                    if let Some(raw) = self.stack.pop()
                        && let Some(idx) =
                            (raw as i32).checked_add(subr_bias(self.local_subrs.count))
                        && let Ok(u_idx) = usize::try_from(idx)
                        && let Some(sub) = self.local_subrs.get(u_idx)
                    {
                        self.exec(sub, depth + 1);
                    }
                }
                // return
                11 => {
                    return;
                }
                // escape 12 xx
                12 => {
                    let Some(&b1) = code.get(i + 1) else {
                        return;
                    };
                    i += 2;
                    self.exec_escape(b1);
                }
                // endchar
                14 => {
                    self.take_width_if_odd();
                    self.stack.clear();
                    self.finished = true;
                    return;
                }
                // CFF2 vsindex
                15 if self.is_cff2 => {
                    if let Some(v) = self.stack.pop()
                        && v >= 0.0
                    {
                        self.vsindex = v as usize;
                    }
                    self.stack.clear();
                    i += 1;
                }
                // CFF2 blend (evaluates default instance by consuming N*K deltas, leaving N base operands)
                16 if self.is_cff2 => {
                    if let Some(n_f) = self.stack.pop() {
                        let n = (n_f.max(0.0) as usize).min(MAX_STACK);
                        let k = self
                            .vstore_region_counts
                            .get(self.vsindex)
                            .copied()
                            .unwrap_or(0);
                        let delta_count = n.saturating_mul(k);
                        if self.stack.len() >= n.saturating_add(delta_count) {
                            self.stack.truncate(self.stack.len() - delta_count);
                        }
                    }
                    i += 1;
                }
                // rmoveto
                21 => {
                    self.take_width_if_gt(2);
                    if self.stack.len() >= 2 {
                        let dx = self.stack[0];
                        let dy = self.stack[1];
                        self.move_rel(dx, dy);
                    }
                    self.stack.clear();
                    i += 1;
                }
                // hmoveto
                22 => {
                    self.take_width_if_gt(1);
                    if let Some(&dx) = self.stack.first() {
                        self.move_rel(dx, 0.0);
                    }
                    self.stack.clear();
                    i += 1;
                }
                // rcurveline
                24 => {
                    let args = std::mem::take(&mut self.stack);
                    if args.len() >= 8 {
                        let curve_len = args.len() - 2;
                        for c in args[..curve_len].as_chunks::<6>().0 {
                            self.curve_rel(c[0], c[1], c[2], c[3], c[4], c[5]);
                        }
                        self.line_rel(args[args.len() - 2], args[args.len() - 1]);
                    }
                    i += 1;
                }
                // rlinecurve
                25 => {
                    let args = std::mem::take(&mut self.stack);
                    if args.len() >= 8 {
                        let line_len = args.len() - 6;
                        for p in args[..line_len].as_chunks::<2>().0 {
                            self.line_rel(p[0], p[1]);
                        }
                        let c = &args[line_len..];
                        self.curve_rel(c[0], c[1], c[2], c[3], c[4], c[5]);
                    }
                    i += 1;
                }
                // vvcurveto
                26 => {
                    let args = std::mem::take(&mut self.stack);
                    let mut idx = 0usize;
                    let mut dx1 = if args.len() % 4 == 1 {
                        idx = 1;
                        args[0]
                    } else {
                        0.0
                    };
                    while idx + 4 <= args.len() {
                        self.curve_rel(
                            dx1,
                            args[idx],
                            args[idx + 1],
                            args[idx + 2],
                            0.0,
                            args[idx + 3],
                        );
                        dx1 = 0.0;
                        idx += 4;
                    }
                    i += 1;
                }
                // hhcurveto
                27 => {
                    let args = std::mem::take(&mut self.stack);
                    let mut idx = 0usize;
                    let mut dy1 = if args.len() % 4 == 1 {
                        idx = 1;
                        args[0]
                    } else {
                        0.0
                    };
                    while idx + 4 <= args.len() {
                        self.curve_rel(
                            args[idx],
                            dy1,
                            args[idx + 1],
                            args[idx + 2],
                            args[idx + 3],
                            0.0,
                        );
                        dy1 = 0.0;
                        idx += 4;
                    }
                    i += 1;
                }
                // shortint (16-bit signed)
                28 => {
                    if let Some(s) = code.get(i + 1..i + 3) {
                        self.push(f64::from(i16::from_be_bytes([s[0], s[1]])));
                        i += 3;
                    } else {
                        return;
                    }
                }
                // callgsubr
                29 => {
                    i += 1;
                    if let Some(raw) = self.stack.pop()
                        && let Some(idx) =
                            (raw as i32).checked_add(subr_bias(self.global_subrs.count))
                        && let Ok(u_idx) = usize::try_from(idx)
                        && let Some(sub) = self.global_subrs.get(u_idx)
                    {
                        self.exec(sub, depth + 1);
                    }
                }
                // vhcurveto
                30 => {
                    let args = std::mem::take(&mut self.stack);
                    let mut idx = 0usize;
                    let mut vertical_start = true;
                    while idx + 4 <= args.len() {
                        let rem = args.len() - idx;
                        let extra = if rem == 5 { args[idx + 4] } else { 0.0 };
                        if vertical_start {
                            self.curve_rel(
                                0.0,
                                args[idx],
                                args[idx + 1],
                                args[idx + 2],
                                args[idx + 3],
                                extra,
                            );
                        } else {
                            self.curve_rel(
                                args[idx],
                                0.0,
                                args[idx + 1],
                                args[idx + 2],
                                extra,
                                args[idx + 3],
                            );
                        }
                        idx += if rem == 5 { 5 } else { 4 };
                        vertical_start = !vertical_start;
                    }
                    i += 1;
                }
                // hvcurveto
                31 => {
                    let args = std::mem::take(&mut self.stack);
                    let mut idx = 0usize;
                    let mut horiz_start = true;
                    while idx + 4 <= args.len() {
                        let rem = args.len() - idx;
                        let extra = if rem == 5 { args[idx + 4] } else { 0.0 };
                        if horiz_start {
                            self.curve_rel(
                                args[idx],
                                0.0,
                                args[idx + 1],
                                args[idx + 2],
                                extra,
                                args[idx + 3],
                            );
                        } else {
                            self.curve_rel(
                                0.0,
                                args[idx],
                                args[idx + 1],
                                args[idx + 2],
                                args[idx + 3],
                                extra,
                            );
                        }
                        idx += if rem == 5 { 5 } else { 4 };
                        horiz_start = !horiz_start;
                    }
                    i += 1;
                }
                // 1-byte integer
                32..=246 => {
                    self.push(f64::from(i32::from(b0) - 139));
                    i += 1;
                }
                // 2-byte positive integer
                247..=250 => {
                    if let Some(&b1) = code.get(i + 1) {
                        self.push(f64::from((i32::from(b0) - 247) * 256 + i32::from(b1) + 108));
                        i += 2;
                    } else {
                        return;
                    }
                }
                // 2-byte negative integer
                251..=254 => {
                    if let Some(&b1) = code.get(i + 1) {
                        self.push(f64::from(
                            -(i32::from(b0) - 251) * 256 - i32::from(b1) - 108,
                        ));
                        i += 2;
                    } else {
                        return;
                    }
                }
                // 16.16 fixed-point number
                255 => {
                    if let Some(s) = code.get(i + 1..i + 5) {
                        let raw = i32::from_be_bytes([s[0], s[1], s[2], s[3]]);
                        self.push(f64::from(raw) / 65_536.0);
                        i += 5;
                    } else {
                        return;
                    }
                }
                _ => {
                    i += 1;
                }
            }
        }
    }

    fn exec_escape(&mut self, b1: u8) {
        match b1 {
            // hflex: dx1 dx2 dy2 dx3 dx4 dx5 dx6
            34 => {
                let a = std::mem::take(&mut self.stack);
                if a.len() >= 7 {
                    self.curve_rel(a[0], 0.0, a[1], a[2], a[3], 0.0);
                    self.curve_rel(a[4], 0.0, a[5], -a[2], a[6], 0.0);
                }
            }
            // flex: dx1 dy1 dx2 dy2 dx3 dy3 dx4 dy4 dx5 dy5 dx6 dy6 fd
            35 => {
                let a = std::mem::take(&mut self.stack);
                if a.len() >= 12 {
                    self.curve_rel(a[0], a[1], a[2], a[3], a[4], a[5]);
                    self.curve_rel(a[6], a[7], a[8], a[9], a[10], a[11]);
                }
            }
            // hflex1: dx1 dy1 dx2 dy2 dx3 dx4 dx5 dy5 dx6
            36 => {
                let a = std::mem::take(&mut self.stack);
                if a.len() >= 9 {
                    let dy6 = -(a[1] + a[3] + a[7]);
                    self.curve_rel(a[0], a[1], a[2], a[3], a[4], 0.0);
                    self.curve_rel(a[5], 0.0, a[6], a[7], a[8], dy6);
                }
            }
            // flex1: dx1 dy1 dx2 dy2 dx3 dy3 dx4 dy4 dx5 dy5 d6
            37 => {
                let a = std::mem::take(&mut self.stack);
                if a.len() >= 11 {
                    let sum_x = a[0] + a[2] + a[4] + a[6] + a[8];
                    let sum_y = a[1] + a[3] + a[5] + a[7] + a[9];
                    let (dx6, dy6) = if sum_x.abs() > sum_y.abs() {
                        (a[10], -sum_y)
                    } else {
                        (-sum_x, a[10])
                    };
                    self.curve_rel(a[0], a[1], a[2], a[3], a[4], a[5]);
                    self.curve_rel(a[6], a[7], a[8], a[9], dx6, dy6);
                }
            }
            // Arithmetic / logical / storage
            9 => {
                if let Some(a) = self.stack.pop() {
                    self.push(a.abs());
                }
            }
            10 => {
                if let (Some(b), Some(a)) = (self.stack.pop(), self.stack.pop()) {
                    self.push(a + b);
                }
            }
            11 => {
                if let (Some(b), Some(a)) = (self.stack.pop(), self.stack.pop()) {
                    self.push(a - b);
                }
            }
            12 => {
                if let (Some(b), Some(a)) = (self.stack.pop(), self.stack.pop()) {
                    self.push(if b.abs() > 1e-12 { a / b } else { 0.0 });
                }
            }
            14 => {
                if let Some(a) = self.stack.pop() {
                    self.push(-a);
                }
            }
            18 => {
                let _ = self.stack.pop();
            }
            20 => {
                if let (Some(idx), Some(val)) = (self.stack.pop(), self.stack.pop()) {
                    let u = idx as usize;
                    if u < self.transients.len() {
                        self.transients[u] = val;
                    }
                }
            }
            21 => {
                if let Some(idx) = self.stack.pop() {
                    let u = idx as usize;
                    self.push(self.transients.get(u).copied().unwrap_or(0.0));
                }
            }
            24 => {
                if let (Some(b), Some(a)) = (self.stack.pop(), self.stack.pop()) {
                    self.push(a * b);
                }
            }
            26 => {
                if let Some(&a) = self.stack.last() {
                    self.push(a);
                }
            }
            27 => {
                let len = self.stack.len();
                if len >= 2 {
                    self.stack.swap(len - 1, len - 2);
                }
            }
            _ => {}
        }
    }
}
