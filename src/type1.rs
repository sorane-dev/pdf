// SPDX-License-Identifier: MIT OR Apache-2.0

//! Pure-Rust, zero-dependency Adobe Type 1 (`/FontFile`, PFB / PFA) font parser
//! and CharString-to-SVG-path interpreter (Adobe Type 1 Font Format specification).
//!
//! Supports PFB binary segments and PFA ASCII/hex streams, standard `eexec` decryption
//! (`R = 55665`), `/lenIV` CharString decryption (`R = 4330`), `/Subrs`, `seac`
//! accented composites, Flex `callothersubr` sequences, and `/FontMatrix` normalization
//! into 1000-unit em space matching `cff.rs` and `ttf.rs`.

use std::{collections::BTreeMap, fmt::Write as _};

const MAX_T1_STEPS: usize = 4096;
const MAX_T1_CALL_DEPTH: usize = 16;
const MAX_T1_CHARSTRINGS: usize = 4096;
const MAX_T1_SUBRS: usize = 4096;
const MAX_T1_PATH_BYTES: usize = 256 * 1024;
const MAX_T1_SEAC_DEPTH: usize = 2;

/// Rendered Type 1 glyph outline normalized to 1000-unit em space (Y-up).
#[derive(Debug, Clone)]
pub(crate) struct Type1Glyph {
    pub path_d: String,
    pub width: f64,
}

/// Parsed Type 1 font program.
#[derive(Debug)]
pub(crate) struct Type1Font {
    /// Horizontal scale factor to convert font space -> 1000-unit em space (`FontMatrix[0] * 1000`).
    scale_x: f64,
    /// Vertical scale factor (`FontMatrix[3] * 1000`).
    scale_y: f64,
    /// Built-in font encoding (character code 0..=255 -> glyph name).
    encoding: BTreeMap<u8, String>,
    /// Decrypted `/Subrs` indexed by subroutine number.
    subrs: Vec<Option<Vec<u8>>>,
    /// Decrypted `/CharStrings` keyed by PostScript glyph name.
    charstrings: BTreeMap<String, Vec<u8>>,
    /// Ordered list of glyph names so numeric GIDs can index cleanly.
    glyph_names: Vec<String>,
    /// Reverse map from glyph name to GID (`0..glyph_names.len()`).
    name_to_gid: BTreeMap<String, usize>,
}

impl Type1Font {
    /// Parse a Type 1 font program from raw `/FontFile` bytes (PFB binary or PFA ASCII/hex).
    pub(crate) fn parse(data: &[u8]) -> Option<Self> {
        let (ascii_part, encrypted_part) = split_type1_segments(data)?;
        let font_matrix =
            parse_font_matrix(&ascii_part).unwrap_or([0.001, 0.0, 0.0, 0.001, 0.0, 0.0]);
        let scale_x = if font_matrix[0].abs() > 1e-9 {
            font_matrix[0] * 1000.0
        } else {
            1.0
        };
        let scale_y = if font_matrix[3].abs() > 1e-9 {
            font_matrix[3] * 1000.0
        } else {
            1.0
        };
        let encoding = parse_encoding(&ascii_part);

        let decrypted = decrypt_eexec(&encrypted_part)?;
        let len_iv = parse_len_iv(&decrypted).unwrap_or(4);
        let subrs = parse_subrs(&decrypted, len_iv);
        let charstrings = parse_charstrings(&decrypted, len_iv);
        if charstrings.is_empty() {
            return None;
        }

        let mut glyph_names = Vec::with_capacity(charstrings.len());
        let mut name_to_gid = BTreeMap::new();
        for name in charstrings.keys() {
            let gid = glyph_names.len();
            glyph_names.push(name.clone());
            name_to_gid.insert(name.clone(), gid);
        }

        Some(Self {
            scale_x,
            scale_y,
            encoding,
            subrs,
            charstrings,
            glyph_names,
            name_to_gid,
        })
    }

    /// Resolve a character code (with optional PDF `/Encoding` glyph name override) to a GID.
    pub(crate) fn resolve_gid(&self, code: u16, pdf_glyph_name: Option<&str>) -> Option<usize> {
        if let Some(name) = pdf_glyph_name
            && let Some(&gid) = self.name_to_gid.get(name)
        {
            return Some(gid);
        }
        if let Ok(b) = u8::try_from(code) {
            if let Some(name) = self.encoding.get(&b)
                && let Some(&gid) = self.name_to_gid.get(name)
            {
                return Some(gid);
            }
            if let Some(name) = standard_encoding_name(b)
                && let Some(&gid) = self.name_to_gid.get(name)
            {
                return Some(gid);
            }
        }
        None
    }

    /// Render a glyph by GID to an SVG path string in 1000-unit em space (Y-up).
    pub(crate) fn render_gid(&self, gid: usize) -> Option<Type1Glyph> {
        let name = self.glyph_names.get(gid)?;
        let cs = self.charstrings.get(name)?;
        let mut vm = Type1Vm::new(self);
        vm.run(cs, 0)?;
        Some(Type1Glyph {
            path_d: vm.path,
            width: vm.width * self.scale_x,
        })
    }
}

/// Split PFB (binary segment headers `0x80 <type> <u32le len>`) or PFA (`eexec` marker) into
/// `(cleartext_ascii, eexec_ciphertext)`.
fn split_type1_segments(data: &[u8]) -> Option<(Vec<u8>, Vec<u8>)> {
    if data.len() >= 6 && data[0] == 0x80 && matches!(data[1], 1 | 2) {
        let mut ascii = Vec::new();
        let mut binary = Vec::new();
        let mut pos = 0usize;
        while pos + 2 <= data.len() && data[pos] == 0x80 {
            let seg_type = data[pos + 1];
            if seg_type == 3 {
                break;
            }
            if pos + 6 > data.len() {
                break;
            }
            let len =
                u32::from_le_bytes([data[pos + 2], data[pos + 3], data[pos + 4], data[pos + 5]])
                    as usize;
            pos += 6;
            let end = pos.checked_add(len)?.min(data.len());
            match seg_type {
                1 => {
                    if binary.is_empty() {
                        ascii.extend_from_slice(&data[pos..end]);
                    }
                }
                2 => binary.extend_from_slice(&data[pos..end]),
                _ => break,
            }
            pos = end;
        }
        if !binary.is_empty() {
            return Some((ascii, binary));
        }
    }

    // PFA or raw stream: locate `eexec` followed by whitespace.
    let eexec_pos = find_bytes(data, b"eexec")?;
    let ascii = data[..eexec_pos].to_vec();
    let mut start = eexec_pos + 5;
    while start < data.len() && data[start].is_ascii_whitespace() {
        start += 1;
    }
    let rest = &data[start..];
    // Detect ASCII-hex eexec vs raw binary eexec (per Adobe Type 1 spec: first 4 non-ws bytes
    // are all hex digits for PFA).
    let is_hex = rest
        .iter()
        .filter(|b| !b.is_ascii_whitespace())
        .take(8)
        .all(|b| b.is_ascii_hexdigit());
    let encrypted = if is_hex {
        decode_hex_eexec(rest)
    } else {
        rest.to_vec()
    };
    if encrypted.len() <= 4 {
        return None;
    }
    Some((ascii, encrypted))
}

fn decode_hex_eexec(data: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(data.len() / 2);
    let mut hi: Option<u8> = None;
    for &b in data {
        let nibble = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            b' ' | b'\t' | b'\r' | b'\n' => continue,
            _ => break,
        };
        if let Some(h) = hi.take() {
            out.push((h << 4) | nibble);
        } else {
            hi = Some(nibble);
        }
    }
    out
}

/// Decrypt Adobe Type 1 `eexec` ciphertext (`R = 55665`, skipping first 4 random salt bytes).
fn decrypt_eexec(cipher: &[u8]) -> Option<Vec<u8>> {
    if cipher.len() <= 4 {
        return None;
    }
    let mut r: u16 = 55665;
    let mut plain = Vec::with_capacity(cipher.len() - 4);
    for (i, &c) in cipher.iter().enumerate() {
        let p = c ^ (r >> 8) as u8;
        r = (u16::from(c).wrapping_add(r))
            .wrapping_mul(52845)
            .wrapping_add(22719);
        if i >= 4 {
            plain.push(p);
        }
    }
    Some(plain)
}

/// Decrypt a Type 1 CharString or Subr (`R = 4330`, skipping `len_iv` salt bytes).
fn decrypt_charstring(cipher: &[u8], len_iv: usize) -> Vec<u8> {
    if len_iv == 0 {
        return cipher.to_vec();
    }
    if cipher.len() <= len_iv {
        return Vec::new();
    }
    let mut r: u16 = 4330;
    let mut plain = Vec::with_capacity(cipher.len() - len_iv);
    for (i, &c) in cipher.iter().enumerate() {
        let p = c ^ (r >> 8) as u8;
        r = (u16::from(c).wrapping_add(r))
            .wrapping_mul(52845)
            .wrapping_add(22719);
        if i >= len_iv {
            plain.push(p);
        }
    }
    plain
}

fn parse_font_matrix(ascii: &[u8]) -> Option<[f64; 6]> {
    let pos = find_bytes(ascii, b"/FontMatrix")?;
    let rest = &ascii[pos + 11..];
    let lb = rest.iter().position(|&b| b == b'[' || b == b'{')?;
    let rb = rest[lb + 1..]
        .iter()
        .position(|&b| b == b']' || b == b'}')?;
    let inside = std::str::from_utf8(&rest[lb + 1..lb + 1 + rb]).ok()?;
    let nums: Vec<f64> = inside
        .split_whitespace()
        .filter_map(|s| s.parse::<f64>().ok())
        .collect();
    if nums.len() >= 6 {
        Some([nums[0], nums[1], nums[2], nums[3], nums[4], nums[5]])
    } else {
        None
    }
}

fn parse_encoding(ascii: &[u8]) -> BTreeMap<u8, String> {
    let mut map = BTreeMap::new();
    let Ok(text) = std::str::from_utf8(ascii) else {
        return map;
    };
    let tokens: Vec<&str> = text.split_whitespace().collect();
    let mut i = 0usize;
    while i + 3 < tokens.len() {
        if tokens[i] == "dup"
            && let Ok(code) = tokens[i + 1].parse::<u8>()
            && let Some(name) = tokens[i + 2].strip_prefix('/')
            && tokens[i + 3] == "put"
        {
            map.insert(code, name.to_owned());
            i += 4;
            continue;
        }
        i += 1;
    }
    map
}

fn parse_len_iv(decrypted: &[u8]) -> Option<usize> {
    let pos = find_bytes(decrypted, b"/lenIV")?;
    let rest = &decrypted[pos + 6..];
    let s = skip_ws(rest);
    let end = s
        .iter()
        .position(|b| !b.is_ascii_digit() && *b != b'-')
        .unwrap_or(s.len());
    let val = std::str::from_utf8(&s[..end]).ok()?.parse::<i32>().ok()?;
    if val < 0 { Some(0) } else { Some(val as usize) }
}

fn parse_subrs(decrypted: &[u8], len_iv: usize) -> Vec<Option<Vec<u8>>> {
    let mut subrs = Vec::new();
    let Some(start) = find_bytes(decrypted, b"/Subrs") else {
        return subrs;
    };
    let mut pos = start + 6;
    let end_limit = find_bytes(&decrypted[pos..], b"/CharStrings")
        .map(|off| pos + off)
        .unwrap_or(decrypted.len());

    while pos < end_limit {
        let Some(dup_off) = find_bytes(&decrypted[pos..end_limit], b"dup ") else {
            break;
        };
        pos += dup_off + 4;
        let (idx, next1) = match parse_usize_token(decrypted, pos, end_limit) {
            Some(v) => v,
            None => continue,
        };
        let (len, next2) = match parse_usize_token(decrypted, next1, end_limit) {
            Some(v) => v,
            None => continue,
        };
        let Some(data_start) = skip_rd_token(decrypted, next2, end_limit) else {
            continue;
        };
        let Some(data_end) = data_start.checked_add(len) else {
            break;
        };
        if data_end > end_limit || idx >= MAX_T1_SUBRS {
            pos = data_start;
            continue;
        }
        if subrs.len() <= idx {
            subrs.resize(idx + 1, None);
        }
        subrs[idx] = Some(decrypt_charstring(&decrypted[data_start..data_end], len_iv));
        pos = data_end;
    }
    subrs
}

fn parse_charstrings(decrypted: &[u8], len_iv: usize) -> BTreeMap<String, Vec<u8>> {
    let mut map = BTreeMap::new();
    let Some(start) = find_bytes(decrypted, b"/CharStrings") else {
        return map;
    };
    let mut pos = start + 12;
    // Skip until `begin`
    if let Some(begin_off) = find_bytes(&decrypted[pos..], b"begin") {
        pos += begin_off + 5;
    }

    while pos < decrypted.len() && map.len() < MAX_T1_CHARSTRINGS {
        while pos < decrypted.len() && decrypted[pos].is_ascii_whitespace() {
            pos += 1;
        }
        if pos >= decrypted.len() {
            break;
        }
        if decrypted[pos..].starts_with(b"end") {
            break;
        }
        if decrypted[pos] != b'/' {
            pos += 1;
            continue;
        }
        pos += 1;
        let name_start = pos;
        while pos < decrypted.len() && !decrypted[pos].is_ascii_whitespace() {
            pos += 1;
        }
        let Ok(name) = std::str::from_utf8(&decrypted[name_start..pos]) else {
            continue;
        };
        let name = name.to_owned();
        let (len, next) = match parse_usize_token(decrypted, pos, decrypted.len()) {
            Some(v) => v,
            None => continue,
        };
        let Some(data_start) = skip_rd_token(decrypted, next, decrypted.len()) else {
            continue;
        };
        let Some(data_end) = data_start.checked_add(len) else {
            break;
        };
        if data_end > decrypted.len() {
            break;
        }
        map.insert(
            name,
            decrypt_charstring(&decrypted[data_start..data_end], len_iv),
        );
        pos = data_end;
        // Skip trailing `ND` / `|-` / `noaccess def` token
        while pos < decrypted.len() && decrypted[pos].is_ascii_whitespace() {
            pos += 1;
        }
        while pos < decrypted.len() && !decrypted[pos].is_ascii_whitespace() {
            pos += 1;
        }
    }
    map
}

fn parse_usize_token(data: &[u8], mut pos: usize, limit: usize) -> Option<(usize, usize)> {
    while pos < limit && data[pos].is_ascii_whitespace() {
        pos += 1;
    }
    let start = pos;
    while pos < limit && data[pos].is_ascii_digit() {
        pos += 1;
    }
    if pos == start {
        return None;
    }
    let val = std::str::from_utf8(&data[start..pos])
        .ok()?
        .parse::<usize>()
        .ok()?;
    Some((val, pos))
}

/// Skip `RD` or `-|` (or any custom binary-read operator token) plus the single separating byte.
fn skip_rd_token(data: &[u8], mut pos: usize, limit: usize) -> Option<usize> {
    while pos < limit && data[pos].is_ascii_whitespace() {
        pos += 1;
    }
    let start = pos;
    while pos < limit && !data[pos].is_ascii_whitespace() {
        pos += 1;
    }
    if pos == start || pos >= limit {
        return None;
    }
    // Exactly one delimiter byte follows `RD` / `-|` before binary CharString data begins.
    Some(pos + 1)
}

fn skip_ws(data: &[u8]) -> &[u8] {
    let mut i = 0;
    while i < data.len() && data[i].is_ascii_whitespace() {
        i += 1;
    }
    &data[i..]
}

fn find_bytes(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack.windows(needle.len()).position(|w| w == needle)
}

struct Type1Vm<'a> {
    font: &'a Type1Font,
    stack: Vec<f64>,
    postscript_stack: Vec<f64>,
    path: String,
    x: f64,
    y: f64,
    sbx: f64,
    width: f64,
    steps: usize,
    seac_depth: usize,
    in_flex: bool,
    flex_pts: Vec<(f64, f64)>,
}

impl<'a> Type1Vm<'a> {
    fn new(font: &'a Type1Font) -> Self {
        Self {
            font,
            stack: Vec::with_capacity(32),
            postscript_stack: Vec::with_capacity(8),
            path: String::new(),
            x: 0.0,
            y: 0.0,
            sbx: 0.0,
            width: 500.0,
            steps: 0,
            seac_depth: 0,
            in_flex: false,
            flex_pts: Vec::new(),
        }
    }

    fn sx(&self, x: f64) -> f64 {
        x * self.font.scale_x
    }

    fn sy(&self, y: f64) -> f64 {
        y * self.font.scale_y
    }

    fn move_to(&mut self, x: f64, y: f64) {
        self.x = x;
        self.y = y;
        if self.path.len() < MAX_T1_PATH_BYTES {
            let _ = write!(self.path, "M{:.1} {:.1} ", self.sx(x), self.sy(y));
        }
    }

    fn line_to(&mut self, x: f64, y: f64) {
        self.x = x;
        self.y = y;
        if self.path.len() < MAX_T1_PATH_BYTES {
            let _ = write!(self.path, "L{:.1} {:.1} ", self.sx(x), self.sy(y));
        }
    }

    fn curve_to(&mut self, x1: f64, y1: f64, x2: f64, y2: f64, x3: f64, y3: f64) {
        self.x = x3;
        self.y = y3;
        if self.path.len() < MAX_T1_PATH_BYTES {
            let _ = write!(
                self.path,
                "C{:.1} {:.1} {:.1} {:.1} {:.1} {:.1} ",
                self.sx(x1),
                self.sy(y1),
                self.sx(x2),
                self.sy(y2),
                self.sx(x3),
                self.sy(y3)
            );
        }
    }

    fn run(&mut self, code: &[u8], depth: usize) -> Option<()> {
        if depth > MAX_T1_CALL_DEPTH || self.path.len() >= MAX_T1_PATH_BYTES {
            return None;
        }
        let mut i = 0usize;
        while i < code.len() {
            self.steps += 1;
            if self.steps > MAX_T1_STEPS || self.path.len() >= MAX_T1_PATH_BYTES {
                return None;
            }
            let b0 = code[i];
            i += 1;
            match b0 {
                // Operands (Type 1 CharString number encoding)
                32..=246 => self.stack.push(f64::from(i32::from(b0) - 139)),
                247..=250 => {
                    let b1 = *code.get(i)?;
                    i += 1;
                    self.stack
                        .push(f64::from((i32::from(b0) - 247) * 256 + i32::from(b1) + 108));
                }
                251..=254 => {
                    let b1 = *code.get(i)?;
                    i += 1;
                    self.stack.push(f64::from(
                        -(i32::from(b0) - 251) * 256 - i32::from(b1) - 108,
                    ));
                }
                255 => {
                    if i + 4 > code.len() {
                        return None;
                    }
                    let v = i32::from_be_bytes([code[i], code[i + 1], code[i + 2], code[i + 3]]);
                    i += 4;
                    self.stack.push(f64::from(v));
                }
                // 1-byte operators
                1 | 3 => {
                    // hstem / vstem
                    self.stack.clear();
                }
                4 => {
                    // vmoveto
                    if let Some(&dy) = self.stack.last() {
                        if self.in_flex {
                            self.y += dy;
                            self.flex_pts.push((self.x, self.y));
                        } else {
                            self.move_to(self.x, self.y + dy);
                        }
                    }
                    self.stack.clear();
                }
                5 => {
                    // rlineto
                    if self.stack.len() >= 2 {
                        let dx = self.stack[0];
                        let dy = self.stack[1];
                        self.line_to(self.x + dx, self.y + dy);
                    }
                    self.stack.clear();
                }
                6 => {
                    // hlineto
                    if let Some(&dx) = self.stack.first() {
                        self.line_to(self.x + dx, self.y);
                    }
                    self.stack.clear();
                }
                7 => {
                    // vlineto
                    if let Some(&dy) = self.stack.first() {
                        self.line_to(self.x, self.y + dy);
                    }
                    self.stack.clear();
                }
                8 => {
                    // rrcurveto
                    if self.stack.len() >= 6 {
                        let x1 = self.x + self.stack[0];
                        let y1 = self.y + self.stack[1];
                        let x2 = x1 + self.stack[2];
                        let y2 = y1 + self.stack[3];
                        let x3 = x2 + self.stack[4];
                        let y3 = y2 + self.stack[5];
                        self.curve_to(x1, y1, x2, y2, x3, y3);
                    }
                    self.stack.clear();
                }
                9 => {
                    // closepath
                    self.path.push_str("Z ");
                    self.stack.clear();
                }
                10 => {
                    // callsubr
                    if let Some(n) = self.stack.pop() {
                        let idx = n as usize;
                        if let Some(Some(subr)) = self.font.subrs.get(idx) {
                            self.run(subr, depth + 1)?;
                        }
                    }
                }
                11 => {
                    // return
                    return Some(());
                }
                13 => {
                    // hsbw: sbx wx
                    if self.stack.len() >= 2 {
                        self.sbx = self.stack[0];
                        self.width = self.stack[1];
                        self.x = self.sbx;
                        self.y = 0.0;
                    }
                    self.stack.clear();
                }
                14 => {
                    // endchar
                    self.stack.clear();
                    return Some(());
                }
                21 => {
                    // rmoveto
                    if self.stack.len() >= 2 {
                        let dx = self.stack[0];
                        let dy = self.stack[1];
                        if self.in_flex {
                            self.x += dx;
                            self.y += dy;
                            self.flex_pts.push((self.x, self.y));
                        } else {
                            self.move_to(self.x + dx, self.y + dy);
                        }
                    }
                    self.stack.clear();
                }
                22 => {
                    // hmoveto
                    if let Some(&dx) = self.stack.last() {
                        if self.in_flex {
                            self.x += dx;
                            self.flex_pts.push((self.x, self.y));
                        } else {
                            self.move_to(self.x + dx, self.y);
                        }
                    }
                    self.stack.clear();
                }
                30 => {
                    // vhcurveto: dy1 dx2 dy2 dx3
                    if self.stack.len() >= 4 {
                        let x1 = self.x;
                        let y1 = self.y + self.stack[0];
                        let x2 = x1 + self.stack[1];
                        let y2 = y1 + self.stack[2];
                        let x3 = x2 + self.stack[3];
                        let y3 = y2;
                        self.curve_to(x1, y1, x2, y2, x3, y3);
                    }
                    self.stack.clear();
                }
                31 => {
                    // hvcurveto: dx1 dx2 dy2 dy3
                    if self.stack.len() >= 4 {
                        let x1 = self.x + self.stack[0];
                        let y1 = self.y;
                        let x2 = x1 + self.stack[1];
                        let y2 = y1 + self.stack[2];
                        let x3 = x2;
                        let y3 = y2 + self.stack[3];
                        self.curve_to(x1, y1, x2, y2, x3, y3);
                    }
                    self.stack.clear();
                }
                12 => {
                    let b1 = *code.get(i)?;
                    i += 1;
                    match b1 {
                        0..=2 => {
                            // dotsection / vstem3 / hstem3
                            self.stack.clear();
                        }
                        6 => {
                            // seac: asb adx ady bchar achar
                            if self.seac_depth >= MAX_T1_SEAC_DEPTH {
                                return None;
                            }
                            if self.stack.len() >= 5 {
                                let asb = self.stack[0];
                                let adx = self.stack[1];
                                let ady = self.stack[2];
                                let bchar = self.stack[3] as u8;
                                let achar = self.stack[4] as u8;
                                self.stack.clear();
                                let saved_width = self.width;
                                let saved_sbx = self.sbx;
                                self.seac_depth += 1;
                                if let Some(bname) = standard_encoding_name(bchar)
                                    && let Some(bcs) = self.font.charstrings.get(bname)
                                    && self.run(bcs, depth + 1).is_none()
                                {
                                    self.seac_depth -= 1;
                                    return None;
                                }
                                if self.steps <= MAX_T1_STEPS
                                    && self.path.len() < MAX_T1_PATH_BYTES
                                    && let Some(aname) = standard_encoding_name(achar)
                                    && let Some(acs) = self.font.charstrings.get(aname)
                                {
                                    let mut sub = Type1Vm::new(self.font);
                                    sub.steps = self.steps;
                                    sub.seac_depth = self.seac_depth;
                                    let ok = sub.run(acs, depth + 1).is_some();
                                    self.steps = sub.steps;
                                    if !ok {
                                        self.seac_depth -= 1;
                                        return None;
                                    }
                                    let ox = adx + saved_sbx - asb;
                                    let oy = ady;
                                    let shifted =
                                        translate_svg_path(&sub.path, self.sx(ox), self.sy(oy));
                                    if self.path.len().saturating_add(shifted.len())
                                        > MAX_T1_PATH_BYTES
                                    {
                                        self.seac_depth -= 1;
                                        return None;
                                    }
                                    self.path.push_str(&shifted);
                                }
                                self.seac_depth -= 1;
                                self.width = saved_width;
                                if self.steps > MAX_T1_STEPS || self.path.len() > MAX_T1_PATH_BYTES
                                {
                                    return None;
                                }
                            }
                            return Some(());
                        }
                        7 => {
                            // sbw: sbx sby wx wy
                            if self.stack.len() >= 4 {
                                self.sbx = self.stack[0];
                                self.x = self.stack[0];
                                self.y = self.stack[1];
                                self.width = self.stack[2];
                            }
                            self.stack.clear();
                        }
                        12 => {
                            // div
                            if self.stack.len() >= 2 {
                                let num2 = self.stack.pop().unwrap_or(1.0);
                                let num1 = self.stack.pop().unwrap_or(0.0);
                                self.stack
                                    .push(if num2.abs() > 1e-12 { num1 / num2 } else { 0.0 });
                            }
                        }
                        16 => {
                            // callothersubr: arg1 .. argN n othersubr#
                            let other = self.stack.pop().unwrap_or(-1.0) as i32;
                            let n = (self.stack.pop().unwrap_or(0.0).max(0.0) as usize)
                                .min(self.stack.len())
                                .min(64);
                            let mut args = Vec::with_capacity(n);
                            for _ in 0..n {
                                if let Some(v) = self.stack.pop() {
                                    args.push(v);
                                }
                            }
                            match other {
                                1 => {
                                    // Begin Flex sequence
                                    self.in_flex = true;
                                    self.flex_pts.clear();
                                }
                                2 => {
                                    // Record Flex point (already captured in rmoveto/hmoveto/vmoveto)
                                }
                                0 => {
                                    // End Flex: emit 2 cubic curves from 7 collected points
                                    self.in_flex = false;
                                    let p = std::mem::take(&mut self.flex_pts);
                                    if p.len() >= 7 {
                                        self.curve_to(
                                            p[1].0, p[1].1, p[2].0, p[2].1, p[3].0, p[3].1,
                                        );
                                        self.curve_to(
                                            p[4].0, p[4].1, p[5].0, p[5].1, p[6].0, p[6].1,
                                        );
                                    }
                                    // Push final (x, y) onto PS stack for subsequent `pop pop`
                                    self.postscript_stack.push(self.y);
                                    self.postscript_stack.push(self.x);
                                }
                                3 => {
                                    // Hint replacement: return subr index to PS stack
                                    if let Some(&hint_subr) = args.last() {
                                        self.postscript_stack.push(hint_subr);
                                    }
                                }
                                _ => {
                                    for a in args {
                                        self.postscript_stack.push(a);
                                    }
                                }
                            }
                        }
                        17 => {
                            // pop from PostScript stack onto Type 1 stack
                            let v = self.postscript_stack.pop().unwrap_or(0.0);
                            self.stack.push(v);
                        }
                        33 => {
                            // setcurrentpoint
                            if self.stack.len() >= 2 {
                                self.x = self.stack[0];
                                self.y = self.stack[1];
                            }
                            self.stack.clear();
                        }
                        _ => {
                            self.stack.clear();
                        }
                    }
                }
                _ => {
                    self.stack.clear();
                }
            }
        }
        Some(())
    }
}

/// Translate numeric coordinate pairs inside an SVG path string (`M`/`L`/`C`/`Z`) by `(dx, dy)`.
fn translate_svg_path(path: &str, dx: f64, dy: f64) -> String {
    let mut out = String::with_capacity(path.len());
    let mut tokens = path.split_whitespace();
    while let Some(tok) = tokens.next() {
        if tok == "Z" {
            out.push_str("Z ");
            continue;
        }
        let mut chars = tok.chars();
        let Some(cmd) = chars.next() else { continue };
        let rest = chars.as_str();
        let pairs = match cmd {
            'M' | 'L' => 1,
            'C' => 3,
            _ => continue,
        };
        out.push(cmd);
        for p in 0..pairs {
            let x_str = if p == 0 {
                rest
            } else {
                match tokens.next() {
                    Some(t) => t,
                    None => break,
                }
            };
            let Some(y_str) = tokens.next() else { break };
            let x = x_str.parse::<f64>().unwrap_or(0.0) + dx;
            let y = y_str.parse::<f64>().unwrap_or(0.0) + dy;
            let _ = write!(out, "{x:.1} {y:.1} ");
        }
    }
    out
}

/// Standard Adobe Type 1 encoding (ASCII subset + common accented glyphs for `seac`).
fn standard_encoding_name(code: u8) -> Option<&'static str> {
    Some(match code {
        32 => "space",
        33 => "exclam",
        34 => "quotedbl",
        35 => "numbersign",
        36 => "dollar",
        37 => "percent",
        38 => "ampersand",
        39 => "quoteright",
        40 => "parenleft",
        41 => "parenright",
        42 => "asterisk",
        43 => "plus",
        44 => "comma",
        45 => "hyphen",
        46 => "period",
        47 => "slash",
        48 => "zero",
        49 => "one",
        50 => "two",
        51 => "three",
        52 => "four",
        53 => "five",
        54 => "six",
        55 => "seven",
        56 => "eight",
        57 => "nine",
        58 => "colon",
        59 => "semicolon",
        60 => "less",
        61 => "equal",
        62 => "greater",
        63 => "question",
        64 => "at",
        65 => "A",
        66 => "B",
        67 => "C",
        68 => "D",
        69 => "E",
        70 => "F",
        71 => "G",
        72 => "H",
        73 => "I",
        74 => "J",
        75 => "K",
        76 => "L",
        77 => "M",
        78 => "N",
        79 => "O",
        80 => "P",
        81 => "Q",
        82 => "R",
        83 => "S",
        84 => "T",
        85 => "U",
        86 => "V",
        87 => "W",
        88 => "X",
        89 => "Y",
        90 => "Z",
        91 => "bracketleft",
        92 => "backslash",
        93 => "bracketright",
        94 => "asciicircum",
        95 => "underscore",
        96 => "quoteleft",
        97 => "a",
        98 => "b",
        99 => "c",
        100 => "d",
        101 => "e",
        102 => "f",
        103 => "g",
        104 => "h",
        105 => "i",
        106 => "j",
        107 => "k",
        108 => "l",
        109 => "m",
        110 => "n",
        111 => "o",
        112 => "p",
        113 => "q",
        114 => "r",
        115 => "s",
        116 => "t",
        117 => "u",
        118 => "v",
        119 => "w",
        120 => "x",
        121 => "y",
        122 => "z",
        123 => "braceleft",
        124 => "bar",
        125 => "braceright",
        126 => "asciitilde",
        193 => "grave",
        194 => "acute",
        195 => "circumflex",
        196 => "tilde",
        197 => "macron",
        198 => "breve",
        199 => "dotaccent",
        200 => "dieresis",
        202 => "ring",
        203 => "cedilla",
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn encrypt_type1(plain: &[u8], init_r: u16, salt_len: usize) -> Vec<u8> {
        let mut r = init_r;
        let mut out = Vec::with_capacity(salt_len + plain.len());
        for &p in std::iter::repeat_n(&0x55u8, salt_len).chain(plain.iter()) {
            let c = p ^ (r >> 8) as u8;
            r = (u16::from(c).wrapping_add(r))
                .wrapping_mul(52845)
                .wrapping_add(22719);
            out.push(c);
        }
        out
    }

    pub(crate) fn build_minimal_test_type1_pfb() -> Vec<u8> {
        // CharString for 'A': hsbw(0, 600), rmoveto(0, 0), rlineto(300, 700), rlineto(300, -700), closepath, endchar
        let cs_plain: Vec<u8> = vec![
            139, // 0
            248, 236, // 600 = (248-247)*256 + 236 + 108
            13,  // hsbw
            139, 139, 21, // rmoveto(0, 0)
            247, 192, // 300 = 0*256 + 192 + 108
            249, 80, // 700 = 2*256 + 80 + 108
            5,  // rlineto
            247, 192, // 300
            253, 80, // -700 = -2*256 - 80 - 108
            5,  // rlineto
            9,  // closepath
            14, // endchar
        ];
        let cs_enc = encrypt_type1(&cs_plain, 4330, 4);
        let mut priv_plain = Vec::new();
        priv_plain.extend_from_slice(
            b"dup /Private 8 dict dup begin\n/lenIV 4 def\n/CharStrings 1 dict dup begin\n/A ",
        );
        priv_plain.extend_from_slice(cs_enc.len().to_string().as_bytes());
        priv_plain.extend_from_slice(b" RD ");
        priv_plain.extend_from_slice(&cs_enc);
        priv_plain.extend_from_slice(b" ND\nend\nend\n");
        let eexec_bin = encrypt_type1(&priv_plain, 55665, 4);

        let ascii = b"%!PS-AdobeFont-1.0: TestT1 001.000\n/FontMatrix [0.001 0 0 0.001 0 0] readonly def\n/Encoding 256 array\ndup 65 /A put\nreadonly def\ncurrentfile eexec\n";
        let mut pfb = Vec::new();
        pfb.extend_from_slice(&[0x80, 0x01]);
        pfb.extend_from_slice(&(ascii.len() as u32).to_le_bytes());
        pfb.extend_from_slice(ascii);
        pfb.extend_from_slice(&[0x80, 0x02]);
        pfb.extend_from_slice(&(eexec_bin.len() as u32).to_le_bytes());
        pfb.extend_from_slice(&eexec_bin);
        pfb.extend_from_slice(&[0x80, 0x03]);
        pfb
    }

    #[test]
    fn parses_pfb_type1_eexec_and_renders_triangle_outline() {
        let pfb = build_minimal_test_type1_pfb();
        let font = Type1Font::parse(&pfb).expect("parse Type 1 PFB");
        let gid = font.resolve_gid(65, None).expect("resolve 'A'");
        let glyph = font.render_gid(gid).expect("render 'A'");
        assert!((glyph.width - 600.0).abs() < 0.01, "w={}", glyph.width);
        assert!(glyph.path_d.contains("M0.0 0.0"), "path={}", glyph.path_d);
        assert!(glyph.path_d.contains("L300.0 700.0"));
        assert!(glyph.path_d.contains("L600.0 0.0"));
        assert!(glyph.path_d.contains('Z'));
    }

    #[test]
    fn callothersubr_huge_arg_count_and_self_referential_seac_do_not_oom_or_hang() {
        let mut charstrings = BTreeMap::new();
        // 255 <i32::MAX> (n), 139 (other=0), 12 16 (callothersubr), 14 (endchar)
        charstrings.insert(
            "A".to_owned(),
            vec![255, 0x3F, 0xFF, 0xFF, 0xFF, 139, 12, 16, 14],
        );
        // Self-referential seac: B calls seac(0, 10, 0, bchar=66 'B', achar=66 'B')
        // 66 encoded as 139 + 66 = 205; 0 -> 139; 10 -> 149; seac -> 12 6
        charstrings.insert("B".to_owned(), vec![139, 149, 139, 205, 205, 12, 6]);
        let font = Type1Font {
            scale_x: 1.0,
            scale_y: 1.0,
            encoding: BTreeMap::from([(65, "A".to_owned()), (66, "B".to_owned())]),
            subrs: Vec::new(),
            charstrings,
            glyph_names: vec!["A".to_owned(), "B".to_owned()],
            name_to_gid: BTreeMap::from([("A".to_owned(), 0), ("B".to_owned(), 1)]),
        };

        // Must complete immediately without attempting a multi-GiB Vec::with_capacity allocation.
        let _ = font.render_gid(0);
        // Self-referential seac must abort cleanly within bounded steps/depth.
        assert!(font.render_gid(1).is_none());
    }
}
